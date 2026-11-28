package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	sdk "github.com/gyrel/sandboxes-go-sdk"
)

const cpUsage = `usage: bourn cp SRC... DST

Copy files or directories between the host and a sandbox. Exactly one side
must be SANDBOX:PATH with an absolute guest path; host-to-sandbox copies may list
multiple sources. The destination is the exact target path; an existing host
directory is used as a directory container. Symbolic links, hard links and
special files are rejected by default. -L follows a top-level source symlink
(nested links remain rejected). Directory trees and regular files are supported.`

const cpDisclosureSourceLimit = 8

type copySpec struct {
	sandbox string
	path    string
}

func parseCopySpec(value string) (copySpec, bool) {
	index := strings.IndexByte(value, ':')
	if index <= 0 || index == len(value)-1 {
		return copySpec{}, false
	}
	// A single ASCII letter before the first colon is a Windows drive letter
	// (C:\... or C:/...), not a sandbox reference. Without this, a host path
	// like C:\Users\me\a.txt would be misparsed as SANDBOX:PATH and cp would
	// reject the valid host→guest direction.
	if index == 1 {
		drive := value[0]
		if (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z') {
			return copySpec{}, false
		}
	}
	return copySpec{sandbox: value[:index], path: value[index+1:]}, true
}

func (r *Runner) cp(ctx context.Context, args []string) int {
	fs := r.newFlagSet("cp")
	fs.SetOutput(io.Discard)
	follow := fs.Bool("L", false, "follow a top-level source symbolic link")
	fs.BoolVar(follow, "follow-link", false, "follow a top-level source symbolic link")
	format := fs.String("format", listFormatTable, "output format: table, json or yaml")
	jsonOutput := fs.Bool("json", false, "output in JSON format")
	fs.Usage = func() { r.showCommandHelp(cpHelp()) }
	if err := fs.Parse(reorderFlagArgs(args, map[string]bool{formatFlag: true})); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return r.flagParseFailure("cp", err)
	}
	if fs.NArg() < 2 {
		_, _ = fmt.Fprintln(r.Err, cpUsage)
		return 2
	}
	selectedFormat, err := resolveOperationFormat(*format, *jsonOutput)
	if err != nil {
		r.error(err)
		return 2
	}
	plan, ok := resolveCpPlan(fs.Args())
	if !ok {
		_, _ = fmt.Fprintln(r.Err, "exactly one of SRC or DST must be SANDBOX:PATH")
		return 2
	}
	client, err := r.client()
	if err != nil {
		r.error(err)
		return 1
	}
	defer func() { _ = client.Close() }()
	workspaces, err := r.executeCpPlan(ctx, client, plan, *follow)
	if err != nil {
		r.error(explainCopyError(err, workspaces))
		return 1
	}
	if selectedFormat != listFormatTable {
		return r.renderCpResult(selectedFormat, plan)
	}
	return 0
}

func (r *Runner) executeCpPlan(ctx context.Context, client sdk.Client, plan cpPlan, follow bool) ([]sdk.Workspace, error) {
	spec := plan.sandbox()
	id, err := findExecSandbox(ctx, client, spec.sandbox)
	if err != nil {
		return nil, err
	}
	if plan.srcGuest {
		return nil, copyGuestToHost(ctx, client, id, plan.src.path, plan.destination, follow)
	}
	sb, err := client.Sandboxes().Get(ctx, id)
	if err != nil {
		return nil, err
	}
	workspaces := sb.Workspaces
	sandboxName := spec.sandbox
	if sb.Name != "" {
		sandboxName = sb.Name
	}
	r.printHostCopyDisclosure(sandboxName, plan.sources)
	if !hostSourceCopySupported {
		// Fail closed before any session state exists: the disclosure note is
		// emitted first, then the typed unsupported refusal (AGENTS section 5).
		return workspaces, errors.New("source hard link validation is unsupported on this platform")
	}
	for _, source := range plan.sources {
		if err := copyHostToGuest(ctx, client, id, source, plan.dst.path, workspaces, follow); err != nil {
			return workspaces, err
		}
	}
	return workspaces, nil
}

func (r *Runner) renderCpResult(format string, plan cpPlan) int {
	result := copyResult{}
	if !plan.srcGuest {
		result.HostSourceBasename = strings.Join(copySourceBasenames(plan.sources), ", ")
	}
	if err := renderCopyResult(r.Out, format, result); err != nil {
		r.error(err)
		return 1
	}
	return 0
}

type cpPlan struct {
	dst         copySpec
	src         copySpec
	srcGuest    bool
	sources     []string
	destination string
}

func (p cpPlan) sandbox() copySpec {
	if p.srcGuest {
		return p.src
	}
	return p.dst
}

// resolveCpPlan accepts multiple host sources only when the destination is a
// guest path. Guest-to-host copies keep their single-source shape.
func resolveCpPlan(positionals []string) (cpPlan, bool) {
	destination := positionals[len(positionals)-1]
	dst, dstGuest := parseCopySpec(destination)
	sources := positionals[:len(positionals)-1]
	if dstGuest {
		for _, source := range sources {
			if _, guest := parseCopySpec(source); guest {
				return cpPlan{}, false
			}
		}
		return cpPlan{dst: dst, sources: sources, destination: destination}, true
	}
	if len(sources) != 1 {
		return cpPlan{}, false
	}
	src, srcGuest := parseCopySpec(sources[0])
	if !srcGuest {
		return cpPlan{}, false
	}
	return cpPlan{src: src, srcGuest: true, sources: sources, destination: destination}, true
}

// copyResult is the structured cp success record. The disclosure basename is
// host-only: guest-to-host and local paths never populate it.
type copyResult struct {
	HostSourceBasename string `json:"host_source_basename,omitempty" yaml:"host_source_basename,omitempty"`
}

func renderCopyResult(out io.Writer, format string, result copyResult) error {
	switch format {
	case listFormatJSON:
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	case listFormatYAML:
		data, err := yaml.Marshal(result)
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	default:
		return nil
	}
}

func copySourceBasenames(sources []string) []string {
	basenames := make([]string, 0, len(sources))
	for _, source := range sources {
		basenames = append(basenames, filepath.Base(filepath.Clean(source)))
	}
	return basenames
}

// printHostCopyDisclosure names only the copied basenames. Absolute host paths
// stay out of terminal output so the audit trail remains X-3 hygiene clean.
func (r *Runner) printHostCopyDisclosure(sandboxName string, sources []string) {
	basenames := copySourceBasenames(sources)
	shown := basenames
	if len(shown) > cpDisclosureSourceLimit {
		shown = shown[:cpDisclosureSourceLimit]
	}
	listing := strings.Join(shown, ", ")
	if remaining := len(basenames) - len(shown); remaining > 0 {
		listing += fmt.Sprintf(", +%d more", remaining)
	}
	_, _ = fmt.Fprintf(r.Err, "note: copying host content into sandbox %s: %s (the daemon user can read this path)\n",
		sanitizeTerminalText(sandboxName), sanitizeTerminalText(listing))
}

// explainCopyError adds workspace context to raw os.Root escape failures so
// refusals read like the Docker sbx baseline instead of syscall text.
func explainCopyError(err error, workspaces []sdk.Workspace) error {
	if !strings.Contains(err.Error(), "escapes from parent") {
		return err
	}
	paths := make([]string, 0, len(workspaces))
	for i := range workspaces {
		paths = append(paths, workspaces[i].Path)
	}
	if len(paths) == 0 {
		return err
	}
	return fmt.Errorf("%w (sandbox workspaces: %s; copy sources and -L link targets must stay inside a mounted workspace)", err, strings.Join(paths, ", "))
}

func copyHostToGuest(ctx context.Context, client sdk.Client, sandboxID, hostSource, guestTarget string, workspaces []sdk.Workspace, followLink bool) error {
	source, err := filepath.Abs(hostSource)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(source); err != nil {
		return err
	}
	root, rootedSource, err := copyWorkspaceRoot(source, workspaces)
	if err != nil {
		return err
	}
	if root != nil {
		defer func() { _ = root.Close() }()
	}
	if root == nil {
		source, err = resolveCopySource(source, workspaces, followLink)
		if err != nil {
			return err
		}
	}
	target, err := resolveHostCopyTarget(ctx, client, sandboxID, guestTarget, source)
	if err != nil {
		return err
	}
	base, parent := path.Base(target), path.Dir(target)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	session, err := sdk.Sessions(client).OpenSession(ctx, sdk.SessionRequest{
		SandboxID: sandboxID,
		Argv:      []string{shellPath, "-c", `mkdir -p "$1" && exec tar -xf - -C "$1"`, "gyrel-cp", parent},
	})
	if err != nil {
		return err
	}
	writerDone := make(chan error, 1)
	go func() {
		err := writeHostCopy(copySessionWriter{session: session}, root, rootedSource, source, base, workspaces, followLink)
		closeErr := session.CloseInput()
		writerDone <- errors.Join(err, closeErr)
		if err != nil {
			cancel()
		}
	}()
	stderr, code, err := receiveCopyOutput(session, io.Discard)
	cancel()
	if err != nil {
		if writerErr := <-writerDone; writerErr != nil {
			return writerErr
		}
		return err
	}
	if err := <-writerDone; err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("guest tar failed with exit %d: %s", code, strings.TrimSpace(stderr))
	}
	return nil
}

func writeHostCopy(w io.Writer, root *os.Root, rootedSource, source, base string, workspaces []sdk.Workspace, follow bool) error {
	switch {
	case root != nil:
		return writeRootedCopyTar(w, root, rootedSource, base, follow)
	case follow:
		return writeCopyTarFollow(w, source, base, workspaces)
	default:
		return writeCopyTar(w, source, base)
	}
}

func resolveCopySource(source string, workspaces []sdk.Workspace, follow bool) (string, error) {
	if !follow {
		return source, nil
	}
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil {
		return "", err
	}
	if err := ensureFollowInsideWorkspace(source, resolved, workspaces); err != nil {
		return "", err
	}
	return resolved, nil
}

func copyWorkspaceRoot(source string, workspaces []sdk.Workspace) (*os.Root, string, error) {
	parent, parentErr := filepath.EvalSymlinks(filepath.Dir(source))
	for _, workspace := range workspaces {
		workspacePath, err := filepath.Abs(workspace.Path)
		if err != nil {
			return nil, "", err
		}
		candidate := source
		if !pathWithin(workspacePath, candidate) && parentErr == nil {
			workspacePath, err = filepath.EvalSymlinks(workspacePath)
			if err != nil {
				return nil, "", err
			}
			candidate = filepath.Join(parent, filepath.Base(source))
		}
		if !pathWithin(workspacePath, candidate) {
			continue
		}
		relative, err := filepath.Rel(workspacePath, candidate)
		if err != nil {
			return nil, "", err
		}
		root, err := os.OpenRoot(workspacePath)
		return root, relative, err
	}
	return nil, "", nil
}

func copyGuestToHost(ctx context.Context, client sdk.Client, sandboxID, guestSource, hostTarget string, followLink bool) error {
	source, err := cleanGuestPath(guestSource)
	if err != nil {
		return err
	}
	base, parent := path.Base(source), path.Dir(source)
	if strings.HasPrefix(base, "-") {
		return errors.New("guest source basename must not start with '-'")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tarArgs := []string{"tar"}
	if followLink {
		tarArgs = append(tarArgs, "-h")
	}
	tarArgs = append(tarArgs, "-cf", "-", "-C", parent, base)
	session, err := sdk.Sessions(client).OpenSession(ctx, sdk.SessionRequest{
		SandboxID: sandboxID,
		Argv:      tarArgs,
	})
	if err != nil {
		return err
	}
	if err := session.CloseInput(); err != nil {
		return err
	}
	reader, writer := io.Pipe()
	extractDone := make(chan error, 1)
	go func() {
		err := extractCopyTar(reader, hostTarget, base)
		if err == nil {
			err = drainCopyArchiveTail(reader)
		}
		_ = reader.CloseWithError(err)
		extractDone <- err
		if err != nil {
			cancel()
		}
	}()
	stderr, code, err := receiveCopyOutput(session, writer)
	cancel()
	if err != nil {
		_ = writer.CloseWithError(err)
		extractErr := <-extractDone
		return errors.Join(err, extractErr)
	}
	if err := writer.Close(); err != nil {
		extractErr := <-extractDone
		return errors.Join(err, extractErr)
	}
	if err := <-extractDone; err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("guest tar failed with exit %d: %s", code, strings.TrimSpace(stderr))
	}
	return nil
}

// GNU tar pads its archive to a record boundary after the end markers. Drain
// that bounded tail before closing the pipe so the streaming sender can finish.
func drainCopyArchiveTail(r io.Reader) error {
	const maxTail = 1 << 20
	n, err := io.Copy(io.Discard, io.LimitReader(r, maxTail+1))
	if err != nil {
		return err
	}
	if n > maxTail {
		return errors.New("archive trailing data exceeds limit")
	}
	return nil
}

func receiveCopyOutput(session sdk.ExecSession, stdout io.Writer) (string, int, error) {
	var stderr bytes.Buffer
	for {
		frame, err := session.Receive()
		if err != nil {
			return "", 0, err
		}
		if len(frame.Stdout) > 0 {
			n, err := stdout.Write(frame.Stdout)
			if err != nil {
				return "", 0, err
			}
			if n != len(frame.Stdout) {
				return "", 0, io.ErrShortWrite
			}
		}
		if len(frame.Stderr) > 0 && stderr.Len() < 8192 {
			_, _ = stderr.Write(frame.Stderr[:min(len(frame.Stderr), 8192-stderr.Len())])
		}
		if frame.ExitCode != nil {
			return stderr.String(), *frame.ExitCode, nil
		}
	}
}

func resolveHostCopyTarget(ctx context.Context, client sdk.Client, sandboxID, guestTarget, source string) (string, error) {
	target, err := hostCopyTarget(guestTarget, source, false)
	if err != nil || strings.HasSuffix(guestTarget, "/") {
		return target, err
	}
	isDir, err := guestDirectoryExists(ctx, client, sandboxID, target)
	if err != nil || !isDir {
		return target, err
	}
	return hostCopyTarget(guestTarget, source, true)
}

func hostCopyTarget(guestTarget, source string, destinationIsDir bool) (string, error) {
	directory := destinationIsDir || strings.HasSuffix(guestTarget, "/")
	target, err := cleanGuestPath(guestTarget)
	if err != nil {
		return "", err
	}
	if directory {
		target = path.Join(target, filepath.Base(source))
	}
	return target, nil
}

func guestDirectoryExists(ctx context.Context, client sdk.Client, sandboxID, guestPath string) (bool, error) {
	var stderr bytes.Buffer
	code, err := sdk.ExecService(client).Exec(ctx, sdk.ExecRequest{
		SandboxID: sandboxID,
		Argv:      []string{shellPath, "-c", `test -d "$1"`, "gyrel-cp", guestPath},
		Stdout:    io.Discard,
		Stderr:    &stderr,
	})
	if err != nil {
		return false, err
	}
	switch code {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, fmt.Errorf("inspect guest destination: exit %d: %s", code, strings.TrimSpace(stderr.String()))
	}
}

func cleanGuestPath(value string) (string, error) {
	if value == "" || strings.ContainsRune(value, '\x00') {
		return "", errors.New("guest path is invalid")
	}
	clean := path.Clean(value)
	if !path.IsAbs(clean) || clean == "/" || clean == "." {
		return "", errors.New("guest path must be an absolute path other than /")
	}
	return clean, nil
}

type copySessionWriter struct{ session sdk.ExecSession }

func (w copySessionWriter) Write(p []byte) (int, error) {
	if err := w.session.SendInput(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func ensureFollowInsideWorkspace(source, target string, workspaces []sdk.Workspace) error {
	sourceReal, err := filepath.EvalSymlinks(source)
	if err != nil {
		return err
	}
	targetReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	sourceDir, err := filepath.EvalSymlinks(filepath.Dir(source))
	if err != nil {
		return err
	}
	sourceLocation := filepath.Join(sourceDir, filepath.Base(source))
	for i := range workspaces {
		workspaceReal, err := filepath.EvalSymlinks(workspaces[i].Path)
		if err != nil {
			return fmt.Errorf("resolve workspace %s: %w", workspaces[i].Path, err)
		}
		if !pathWithin(workspaceReal, sourceLocation) && !pathWithin(workspaces[i].Path, source) && !pathWithin(workspaceReal, sourceReal) {
			continue
		}
		if !pathWithin(workspaceReal, targetReal) {
			return fmt.Errorf("symbolic link target %s escapes sandbox workspace %s", target, workspaces[i].Path)
		}
		return nil
	}
	return nil
}

func pathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}
