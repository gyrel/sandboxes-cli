package command

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

const templateUsage = `Usage: bourn template COMMAND

Commands:
  ls [--format table|json|yaml]   list built-in agent template images
  inspect NAME [--json]            show the pinned image and status

save SANDBOX TAG [--output PATH]  capture a sandbox into a template image
  load FILE [NAME]                  import a template archive
  rm [-f] NAME                      remove a recorded template
  export NAME PATH                  write a docker-save archive
  (template management requires daemon template support, API 0.0.33+)
`

const templateListUsage = `usage: bourn template ls [--format table|json|yaml] [--json]

List built-in agent template images.
`

const templateInspectUsage = `usage: bourn template inspect NAME [--json]

Show the pinned image, command and status for one template.
`

type templateOutput struct {
	Name    string `json:"name" yaml:"name"`
	Image   string `json:"image,omitempty" yaml:"image,omitempty"`
	Command string `json:"command,omitempty" yaml:"command,omitempty"`
	Status  string `json:"status" yaml:"status"`
	Docker  bool   `json:"docker,omitempty" yaml:"docker,omitempty"`
	Auth    string `json:"auth,omitempty" yaml:"auth,omitempty"`
	Notes   string `json:"notes,omitempty" yaml:"notes,omitempty"`
}

func (r *Runner) template(ctx context.Context, args []string) int {
	args, code, done := r.prepareFamilyArgs(templateCommand, args)
	if done {
		return code
	}
	if len(args) == 0 {
		_, _ = fmt.Fprint(r.Err, templateUsage)
		return 2
	}
	switch args[0] {
	case helpCommand, helpShort, helpFlag:
		return r.showCommandHelp(templateHelp())
	case "ls":
		return r.templateList(args[1:])
	case commandInspect:
		return r.templateInspect(args[1:])
	case "save":
		return r.templateSave(ctx, args[1:])
	case "load":
		return r.templateLoad(ctx, args[1:])
	case "rm", "remove":
		return r.templateRemove(ctx, args[1:])
	case "export":
		return r.templateExport(ctx, args[1:])
	default:
		_, _ = fmt.Fprintf(r.Err, "bourn template: unknown subcommand %q\n", args[0])
		return 2
	}
}

func (r *Runner) templateList(args []string) int {
	args = reorderFlagArgs(args, map[string]bool{formatFlag: true})
	fs := r.newFlagSet("template ls")
	fs.SetOutput(io.Discard)
	fs.Usage = func() { r.showCommandHelp(templateListHelp()) }
	format := fs.String("format", listFormatTable, "output format: table, json or yaml")
	jsonOutput := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return r.flagParseFailure("template ls", err)
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprint(r.Err, templateListUsage)
		return 2
	}
	selected, err := resolveOperationFormat(*format, *jsonOutput)
	if err != nil {
		r.error(err)
		return 2
	}
	rows, err := templateRows()
	if err != nil {
		r.error(err)
		return 1
	}
	switch selected {
	case listFormatTable:
		tw := tabwriter.NewWriter(r.Out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "NAME\tIMAGE\tSTATUS\tDOCKER")
		for _, row := range rows {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%t\n", row.Name, row.Image, row.Status, row.Docker)
		}
		if err := tw.Flush(); err != nil {
			r.error(err)
			return 1
		}
		return 0
	case listFormatYAML:
		data, err := yaml.Marshal(rows)
		if err != nil {
			r.error(err)
			return 1
		}
		_, _ = r.Out.Write(data)
		return 0
	default:
		encoder := json.NewEncoder(r.Out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(rows); err != nil {
			r.error(err)
			return 1
		}
		return 0
	}
}

func (r *Runner) templateInspect(args []string) int {
	args = reorderFlagArgs(args, nil)
	fs := r.newFlagSet("template inspect")
	fs.SetOutput(io.Discard)
	fs.Usage = func() { r.showCommandHelp(templateInspectHelp()) }
	jsonOutput := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return r.flagParseFailure("template inspect", err)
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprint(r.Err, templateInspectUsage)
		return 2
	}
	rows, err := templateRows()
	if err != nil {
		r.error(err)
		return 1
	}
	for _, row := range rows {
		if row.Name != fs.Arg(0) {
			continue
		}
		if *jsonOutput {
			encoder := json.NewEncoder(r.Out)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(row); err != nil {
				r.error(err)
				return 1
			}
			return 0
		}
		_, _ = fmt.Fprintf(r.Out, "name: %s\nimage: %s\ncommand: %s\nstatus: %s\ndocker: %t\nauth: %s\nnotes: %s\n", row.Name, row.Image, row.Command, row.Status, row.Docker, row.Auth, row.Notes)
		return 0
	}
	r.error(fmt.Errorf("unknown template %q", fs.Arg(0)))
	return 1
}

func templateRows() ([]templateOutput, error) {
	registry, err := agentRegistry()
	if err != nil {
		return nil, err
	}
	out := make([]templateOutput, 0, len(registry.Names()))
	for _, name := range registry.Names() {
		spec, _ := registry.Lookup(name)
		out = append(out, templateOutput{
			Name: name, Image: spec.Image, Command: strings.Join(spec.Command, " "),
			Status: string(spec.Status), Docker: spec.Docker, Auth: spec.Auth, Notes: spec.Notes,
		})
	}
	return out, nil
}
