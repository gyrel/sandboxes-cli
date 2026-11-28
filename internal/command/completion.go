package command

import (
	"fmt"
	"sort"
	"strings"
)

// completionTree maps each command to its flags. Subcommand-bearing commands
// list their subcommands in completionSubcommands.
var completionTree = map[string][]string{
	commandRun:        {nameFlag, detachShort, detachFlag, imageFlag, templateShort, templateFlag, publishShort, publishFlag, allowFlag, denyFlag, cpusFlag, memoryShort, memoryFlag, envShort, envFlag, envFileFlag, kitFlag, kitArgFlag, kitArgsFileFlag, skillsFlag, removeFlag, newFlag, helpShort, helpFlag},
	commandCreate:     {nameFlag, publishShort, publishFlag, allowFlag, denyFlag, templateShort, templateFlag, imageFlag, policyProfileFlag, dockerFlag, "--clone", kitFlag, kitArgFlag, kitArgsFileFlag, denyWriteFlag, cpusFlag, memoryShort, memoryFlag, "--idempotency-key", envShort, envFlag, envFileFlag, skillsFlag, helpShort, helpFlag},
	commandExec:       {"-i", interactiveFlag, "-t", ttyFlag, "-w", workdirFlag, envShort, envFlag, envFileFlag, "-u", userFlag, detachShort, detachFlag, detachKeysFlag, privilegedFlag, helpShort, helpFlag},
	"cp":              {"-L", "--follow-link"},
	"ls":              {formatFlag, jsonFlag, "-q", quietLongFlag, limitFlag},
	"ports":           {formatFlag, jsonFlag, publishFlag, "--unpublish"},
	policyCommand:     {formatFlag, jsonFlag, sandboxFlag, protocolFlag, logTypeFlag, limitFlag, "--write", forceFlag, helpShort, helpFlag},
	stopCommand:       {graceFlag, formatFlag, jsonFlag},
	"rm":              {"-f", forceFlag, allFlag, formatFlag, jsonFlag},
	"prune":           {dryRunFlag, "-f", forceFlag, "--filter", allFlag, "--allow-unknown-skip", formatFlag, jsonFlag},
	"diagnose":        {jsonFlag, formatFlag},
	"attach":          {"--shell", helpShort, helpFlag},
	"login":           {usernameFlag, passwordStdinFlag},
	"logout":          {"-f", forceFlag},
	secretCommand:     {registryFlag, usernameFlag, passwordStdinFlag, allSandboxesFlag, allFlag, dryRunFlag, sandboxFlag, oauthFlag, tokenFlag, "-t", forceFlag, "-f", refFlag, commandFlag, globalFlag, "-g", serviceFlag, "--quiet", "-q", formatFlag, jsonFlag, helpFlag, helpShort},
	mcpCommand:        {commandFlag, mcpArgsFlagName, "--dir", formatFlag, jsonFlag, quietLongFlag, forceFlag, helpFlag, helpShort, sandboxFlag, scopeFlag, allFlag, "--no-scope", "--verbose", "--callback-port", "--client-id", resourceFlag, "--oauth-authorization-server", "--disable-http2", "--skip-auth"},
	versionCommand:    {formatFlag, jsonFlag, debugShortFlag, debugFlag},
	commandAgents:     {formatFlag, jsonFlag},
	daemonCommand:     {jsonFlag, helpShort, helpFlag},
	envCommand:        {nameFlag, envArgFlag, envArgsFileFlag, "-f", forceFlag, skipHostCommandsFlag, pruneBindingsFlag, detachShort, detachFlag, detachKeysFlag, privilegedFlag, envShort, envFlag, envFileFlag, "-i", interactiveFlag, "-t", ttyFlag, "-u", userFlag, "-w", workdirFlag, helpShort, helpFlag},
	kitCommand:        {formatFlag, jsonFlag, kitArgFlag, kitArgsFileFlag, "--offline", kitOutputFlag, kitOutputShortFlag, helpShort, helpFlag},
	"reset":           {"-f", forceFlag, formatFlag, jsonFlag, helpShort, helpFlag},
	settingsCommand:   {formatFlag, jsonFlag, helpShort, helpFlag},
	templateCommand:   {formatFlag, jsonFlag, helpShort, helpFlag},
	"tui":             {refreshFlag, helpShort, helpFlag},
	setupCommand:      {formatFlag, jsonFlag, helpShort, helpFlag},
	moveCommand:       {},
	ttlCommand:        {},
	volumeCommand:     {},
	skillsCommand:     {formatFlag, jsonFlag, "-q", quietLongFlag, forceFlag, "-f", "--skill", "-s"},
	completionCommand: {},
	"help":            {},
}

var completionSubcommands = map[string][]string{
	policyCommand:     {"ls", commandInspect, actionAllow, actionDeny, "rm", "check", networkKeyword, filesystemKeyword, "init", helpNameProfile, "log", "refresh", commandReset, orgScope},
	secretCommand:     {"import", "ls", commandList, commandSet, "rm", commandRemove, commandDelete, commandUnset},
	completionCommand: {"bash", "zsh", "fish", "powershell"},
	commandAgents:     {"ls", commandList},
	mcpCommand:        {"ls", "add", commandAuth, "call", commandInspect, commandLoad, "rm", commandUnload},
	daemonCommand:     {daemonStatusCommand, startCommand, stopCommand, daemonRestartCommand, daemonLogLevelCommand},
	envCommand:        {"plan", commandCreate, commandRun, commandExec, "rm"},
	kitCommand:        {commandInspect, "ls", commandPack, commandValidate},
	settingsCommand:   {"ls", commandGet, commandSet, commandUnset},
	templateCommand:   {"ls", commandInspect},
	skillsCommand:     {helpNameAdd, "ls", commandList, commandImport, "rm", commandRemove, "update"},
}

func completionCommands() []string {
	commands := make([]string, 0, len(completionTree))
	for name := range completionTree {
		commands = append(commands, name)
	}
	sort.Strings(commands)
	return commands
}

func (r *Runner) completion(args []string) int {
	filtered, err := r.extractGlobalFlags(args, nil)
	if err != nil {
		if message, ok := r.takeDebugFlagError(); ok {
			return r.commandError(completionCommand, message)
		}
		r.error(err)
		return 2
	}
	args = filtered
	if len(args) == 1 && (args[0] == helpCommand || args[0] == helpShort || args[0] == helpFlag) {
		return r.showCommandHelp(completionHelp())
	}
	if len(args) != 1 {
		_, _ = fmt.Fprintln(r.Err, "usage: bourn completion bash|zsh|fish|powershell")
		return 2
	}
	script, err := completionScript(args[0])
	if err != nil {
		r.error(err)
		return 2
	}
	_, _ = fmt.Fprint(r.Out, script)
	return 0
}

func completionScript(shell string) (string, error) {
	switch shell {
	case "bash":
		return bashCompletionScript(), nil
	case "zsh":
		return zshCompletionScript(), nil
	case "fish":
		return fishCompletionScript(), nil
	case "powershell":
		return powershellCompletionScript(), nil
	default:
		return "", fmt.Errorf("unsupported shell %q; supported shells: bash, zsh, fish, powershell", shell)
	}
}

// completionTopLevelWords adds the global flags accepted before a command.
func completionTopLevelWords() []string {
	words := completionCommands()
	return append(words, debugShortFlag, debugFlag, socketFlag, helpFlag, helpShort)
}

func bashCompletionScript() string {
	var b strings.Builder
	b.WriteString(`# bash completion for bourn
_bourn_completion() {
  local cur prev cmd
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmd=""
  local i
  for ((i=1; i < COMP_CWORD; i++)); do
    case "${COMP_WORDS[i]}" in
      -*) ;;
      *) cmd="${COMP_WORDS[i]}"; break ;;
    esac
  done
  case "$prev" in
`)
	valueFlags := map[string]bool{}
	for _, name := range sortedKeys(completionTree) {
		for _, flag := range flagsTakingValue(completionTree[name]) {
			valueFlags[flag] = true
		}
	}
	var flags []string
	for flag := range valueFlags {
		flags = append(flags, flag)
	}
	sort.Strings(flags)
	fmt.Fprintf(&b, "    %s) COMPREPLY=(); return ;;\n", strings.Join(flags, "|"))
	b.WriteString(`  esac
  if [ -z "$cmd" ]; then
    COMPREPLY=( $(compgen -W "` + strings.Join(completionTopLevelWords(), " ") + `" -- "$cur") )
    return
  fi
  case "$cmd" in
`)
	for _, name := range sortedKeys(completionTree) {
		flags := completionTree[name]
		subs := completionSubcommands[name]
		words := append(append([]string{}, flags...), subs...)
		fmt.Fprintf(&b, "    %s) COMPREPLY=( $(compgen -W %q -- \"$cur\") );;\n", name, strings.Join(words, " "))
	}
	b.WriteString(`    *) COMPREPLY=() ;;
  esac
}
complete -F _bourn_completion bourn
`)
	return b.String()
}

func zshCompletionScript() string {
	var b strings.Builder
	b.WriteString("#compdef bourn\n\n_bourn() {\n  local -a commands\n  commands=(")
	b.WriteString(strings.Join(completionCommands(), " "))
	b.WriteString(")\n\n  local cmd\n  cmd=\"${words[2]}\"\n\n  case \"$cmd\" in\n")
	for _, name := range sortedKeys(completionTree) {
		words := make([]string, 0, len(completionTree[name])+len(completionSubcommands[name]))
		words = append(words, completionTree[name]...)
		words = append(words, completionSubcommands[name]...)
		if len(words) == 0 {
			fmt.Fprintf(&b, "    %s) _message 'no arguments' ;;\n", name)
			continue
		}
		fmt.Fprintf(&b, "    %s) _arguments '*: :(%s)' ;;\n", name, strings.Join(words, " "))
	}
	b.WriteString("    *) _arguments '1: :(" + strings.Join(completionTopLevelWords(), " ") + ")' ;;\n")
	b.WriteString(`  esac
}

compdef _bourn bourn
`)
	return b.String()
}

func fishCompletionScript() string {
	var b strings.Builder
	b.WriteString("complete -c bourn -f\n")
	b.WriteString("complete -c bourn -l debug -s D\n")
	b.WriteString("complete -c bourn -l socket -r\n")
	b.WriteString("complete -c bourn -l help -s h\n")
	for _, name := range completionCommands() {
		fmt.Fprintf(&b, "complete -c bourn -n '__fish_use_subcommand' -a %s\n", name)
	}
	for _, name := range sortedKeys(completionTree) {
		for _, flag := range completionTree[name] {
			if strings.HasPrefix(flag, "--") {
				fmt.Fprintf(&b, "complete -c bourn -n '__fish_seen_subcommand_from %s' -l %s\n", name, strings.TrimPrefix(flag, "--"))
			} else if len(flag) == 2 && strings.HasPrefix(flag, "-") {
				fmt.Fprintf(&b, "complete -c bourn -n '__fish_seen_subcommand_from %s' -s %s\n", name, strings.TrimPrefix(flag, "-"))
			}
		}
		for _, sub := range completionSubcommands[name] {
			fmt.Fprintf(&b, "complete -c bourn -n '__fish_seen_subcommand_from %s' -a %s\n", name, sub)
		}
	}
	return b.String()
}

func powershellCompletionScript() string {
	var b strings.Builder
	b.WriteString("Register-ArgumentCompleter -Native -CommandName bourn -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n")
	b.WriteString("  $commands = @(")
	b.WriteString(strings.Join(quotedCommands(), ", "))
	b.WriteString(")\n")
	b.WriteString(`  $command = $commandAst.CommandElements[1].Value
  $words = $commands
  if ($commands -contains $command) {
    $words = switch ($command) {
`)
	for _, name := range sortedKeys(completionTree) {
		words := append(append([]string{}, completionTree[name]...), completionSubcommands[name]...)
		if len(words) == 0 {
			continue
		}
		quoted := make([]string, len(words))
		for i, w := range words {
			quoted[i] = fmt.Sprintf("%q", w)
		}
		fmt.Fprintf(&b, "      %q { @(%s) }\n", name, strings.Join(quoted, ", "))
	}
	b.WriteString(`      default { $commands }
    }
  }
  $words | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`)
	return b.String()
}

func sortedKeys(tree map[string][]string) []string {
	keys := make([]string, 0, len(tree))
	for key := range tree {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func quotedCommands() []string {
	commands := completionCommands()
	quoted := make([]string, len(commands))
	for i, command := range commands {
		quoted[i] = fmt.Sprintf("%q", command)
	}
	return quoted
}

// flagsTakingValue reports which flags of a command consume the next word.
func flagsTakingValue(flags []string) []string {
	valueFlags := map[string]bool{
		nameFlag: true, imageFlag: true, templateShort: true, templateFlag: true,
		publishShort: true, publishFlag: true, allowFlag: true, denyFlag: true,
		cpusFlag: true, memoryShort: true, memoryFlag: true, envShort: true, envFlag: true,
		envFileFlag: true, "--idempotency-key": true, policyProfileFlag: true,
		kitFlag: true, kitArgFlag: true, kitArgsFileFlag: true, denyWriteFlag: true, protocolFlag: true, logTypeFlag: true,
		"-w": true, workdirFlag: true, "-u": true, userFlag: true,
		formatFlag: true, "--limit": true, graceFlag: true, "--filter": true,
		usernameFlag: true, registryFlag: true, sandboxFlag: true,
		socketFlag: true, envArgFlag: true, envArgsFileFlag: true, refreshFlag: true,
		serviceFlag: true, refFlag: true, commandFlag: true, tokenFlag: true,
		detachKeysFlag: true,
	}
	out := make([]string, 0, len(flags))
	for _, flag := range flags {
		if valueFlags[flag] {
			out = append(out, flag)
		}
	}
	return out
}
