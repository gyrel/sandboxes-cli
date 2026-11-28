# sandboxes-cli

<img src="docs/assets/gyrel-shark.png" alt="Gyrel shark logo" width="180">


Status: pre-alpha.

## Import path migration

The canonical Go module path is now `github.com/gyrel/sandboxes-cli` (previously `github.com/rheic/sandboxes-cli`, and before that `github.com/quoiner/sandboxes-cli`). Update imports and `go.mod` requirements when moving to a release that includes this change. The old module paths are not kept as compatibility aliases. Gyrel reads settings from `~/.config/rheic/settings.toml` (or `$XDG_CONFIG_HOME/rheic/settings.toml`); the pre-rename `rheic` config directory is retained for data-migration safety. Gyrel uses its own `com.gyrel.*` keychain services.

Command-line and terminal client. Uses sandboxes-go-sdk for sandbox operations
and the sandboxes-api contract directly for the read-only organization policy
view; it never imports daemon internals. The read-only dashboard uses
`github.com/gdamore/tcell/v3` as its terminal runtime. Bubble Tea is not used.
TUI remains a thin view/input layer; non-interactive commands retain stable text
and JSON output.

## Install (macOS/Linux, no manual approval)

```sh
curl -fsSL https://raw.githubusercontent.com/gyrel/sandboxes-cli/main/scripts/install.sh | bash
```

The installer downloads the release asset for the current OS/architecture,
verifies it against `SHA256SUMS` and its SLSA build provenance (when `gh` is
available), ad-hoc signs it on macOS, removes the quarantine attribute so
Gatekeeper does not prompt, and installs `bourn` with a transitional `rsbx`
alias to `~/.local/bin` (override with `RSBX_INSTALL_DIR`). Pin a version with
`--version vX.Y.Z`; `--file PATH`
installs a local asset for offline/air-gapped use. Verification can only be
disabled explicitly with `RSBX_NO_VERIFY=1` only when installing a local
`--file` for offline testing; it cannot disable checks for downloaded releases.

## Migrating from `qsbx` and `rsbx`

The canonical executable is now named `bourn`. Update scripts, aliases, CI
jobs, and package-manager references to `bourn`, then regenerate shell
completions with `bourn completion <shell>`. The `rsbx` name remains a
transitional alias: invoking the binary under that name keeps working and
prints one deprecation notice per invocation. The daemon socket and sandbox
data are unchanged. No `qsbx` compatibility binary or Docker-owned `sbx` alias
is installed.

## Environment files

`bourn env plan [PATH...]` renders a read-only, redacted preview. `bourn env
create [PATH...]` applies the currently supported local subset and creates a
sandbox without attaching. The subset includes agent, name, workspace mounts,
ports, environment variables, and CPU/memory options. The command asks for
approval on a terminal; non-interactive use must pass `--force`, which approves
only that invocation. Environment values are sent to the local daemon but are
never printed by the CLI.

`bourn env run [PATH...] [-- ARG...]` creates a missing sandbox or attaches the
configured agent to an existing matching sandbox without re-provisioning it.
`--detach` starts the sandbox without attaching. `--force` approves the plan
for that invocation. `bourn env exec [flags] [PATH...] [-- COMMAND [ARG...]]`
runs a command in a matching existing environment sandbox and starts it if
stopped. Supported execution flags match `bourn exec`; without `--`, the config
comes from the current directory and positional arguments form the command.
Create a missing sandbox first.

`bourn env rm [PATH...]` removes only a sandbox whose name, agent, and workspace
match the environment file. It prompts on a terminal; `--force` skips the
prompt and allows deletion while the sandbox is in use. It leaves global
credential bindings untouched. Kits, credentials, host commands, and MCP
declarations remain unsupported and fail closed.
`env apply` and `env ls` are not Docker `sbx` commands; Gyrel keeps the upstream
`create` name for provisioning.

## Debug output

`-D`/`--debug` writes structured diagnostic events to stderr. It is accepted in
the global prefix and after a subcommand where that command's grammar defines
the flag; `--debug=false` disables it, and `--` keeps later arguments
positional. Debug records use the released `github.com/gyrel/slogx` logger with a
closed event and attribute allowlist. Arguments, environment values, workspace
paths, sandbox names, credentials, and raw error text are not logged. The flag
does not change daemon log levels. Debug event coverage is not full parity with
Docker `sbx`; only implemented events are emitted.

## Daemon lifecycle

`bourn daemon` mirrors the local `sbx daemon` grammar:

```sh
bourn daemon start --detach
bourn daemon status
bourn daemon status --json
bourn daemon log-level
bourn daemon log-level set general debug
bourn daemon log-level set all info
bourn daemon log-level warn       # shorthand for all categories
bourn daemon restart --detach
bourn daemon stop
```

`start` and `restart` accept `--detach`/`-d` and `--policy
allow-all|balanced|deny-all`. The daemon state directory and log path are
derived from `--socket`. Set `SANDBOXES_DAEMON_BINARY` when `sandboxesd` is not
on `PATH` or beside `bourn`. A foreground start runs until the daemon exits;
`--detach` writes output to `<state>/daemon.log`.

`status --json` uses the sbx field names `status`, `socket` and `logs`, and adds
`pid`, `version`, `api_version`, `sandboxes`, `running`, `stopped` and `error`
when available. `status` reports a live daemon as running, including one started
outside the CLI, and a stopped one as stopped. If the process is alive but its
endpoint is unreachable, status still reports running with the error and exits 1,
but omits version and API details. `version` and `api_version` come only from the
live daemon's version request; a stored record is never used as a substitute.
`status` exits 0 for running or stopped and 1 when the endpoint is unreachable
or ownership is ambiguous.

`stop` and `restart` never signal a PID whose identity is not proven. The CLI
first checks the daemon's installation identifier, state directory, socket and
process start identity. If the record is missing or stale, it can still stop an
externally started daemon after proving the live socket peer: the peer PID, its
process start identity, and a `sandboxesd` executable or matching `--socket`
argument must all agree. A reused PID, mismatched record, foreign installation
or unprovable live process fails closed with an actionable error instead of
reporting success. `log-level` accepts `general`, `proxy` and `all` targets and
`debug`, `info`, `warn`, `error` levels. Changes are persisted and picked up by
a running daemon without a restart.

## Commands

```sh
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" run shell .
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" run shell . /path/to/docs:ro
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" run --detach --name dev --cpus 2 --memory 2g --publish 8080:3000 shell .
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" run --name dev -- -c 'printf reattach'
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" run --rm --name dev -- -c 'exit 0'
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" exec -it dev /bin/sh
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" exec -e FOO=bar --env-file .env -u 1000:1001 dev env
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" cp ./file.txt dev:/tmp/file.txt
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" cp dev:/tmp/result.txt ./result.txt
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" create --name dev shell . /docs:ro --publish 8080:3000
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" create shell .   # auto-generated name
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" ports dev
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" ls
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" ls --format json
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" ls -q
bourn tui
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" stop one two
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" rm [--force] one two
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" rm --all --force
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" prune --dry-run
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" prune --dry-run --filter until=168h
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" prune --force
bourn --socket "$HOME/.sandboxes/sandboxesd.sock" diagnose
bourn daemon start --detach
bourn daemon status --json
bourn daemon log-level set general debug
bourn daemon restart --detach
bourn daemon stop
bourn setup                         # experimental read-only host check
bourn setup --format json
bourn completion bash > /tmp/bourn-completion.bash
source /tmp/bourn-completion.bash
bourn secret set --registry ghcr.io --username <registry-user>
bourn secret set openai --sandbox dev          # hidden prompt; value stays in host keychain
bourn secret set openai --oauth                # OpenAI account OAuth on the host
bourn secret import --all
bourn secret ls
bourn secret rm openai --sandbox dev
bourn secret rm openai --oauth
bourn settings ls
bourn settings set dns.upstream 1.1.1.1:53
bourn settings set policy.profile balanced
bourn attach dev
bourn kit inspect examples/kits/codex-go.yaml
bourn run --kit examples/kits/codex-go.yaml
bourn skills list
bourn skills import --dry-run
bourn skills import
bourn skills import ./my-skill
bourn skills add anthropics/skills --skill frontend-design
bourn skills update
bourn skills remove my-skill
```

The `bourn tui` dashboard draws the supplied blue shark logo directly in the
terminal using block characters, alongside the Gyrel name, brand colors, and
sandbox status. The README logo image is `docs/assets/gyrel-shark.png`.
`bourn completion bash|zsh|fish|powershell` prints a completion script generated
from the current command tree. `bourn setup` is experimental and read-only: it
reports the platform, daemon socket reachability, runtime assets, required
binaries, and Docker CLI availability, and supports `--format table|json|yaml`.
It never installs software or starts a VM; the presence of files alone is not
treated as proof that a sandbox can boot. It exits non-zero only when a required
host component is missing.


`bourn create` mirrors the Docker grammar `create AGENT [PATH...]` with optional
`--name NAME`; AGENT is required, a missing PATH creates a mountless sandbox,
and PATHs accept the `:ro` suffix. `bourn run` creates a sandbox (or reuses `--name`), starts it if needed, and
attaches an interactive shell. Without `--name`, the name is
`<agent>-<workspace-basename>`, using the current directory when PATH is
omitted; it is reused only when the agent, image, and workspaces match.
Reusing a `--name` sandbox with a different agent is refused unless `--replace`
deletes and recreates it, while a different image keeps the existing image with
a warning. The default workspace is the current directory;
multiple PATH arguments may follow the agent, with an optional `:ro` suffix.
`--deny-write PATH` adds a read-only subpath mount, so a writable parent can
hold a protected child. `--detach` creates and starts without attaching
and prints the sandbox ID. `--cpus`/`--memory` apply only when creating;
reusing an existing sandbox warns and keeps its resources. `-e/--env` and
`--env-file` add session env overrides. `--rm` removes the sandbox after the
session (rejected with `--detach`). `kimi` retains its existing Gyrel extension
path. The Docker v0.50.1 built-in set is exposed through
`bourn agents list`: `claude`, `codex`, `copilot`, `cursor`, `devin`,
`docker-agent`, `droid`, `gemini`, `kiro`, `opencode`, and `shell`. The nine
entries use Docker's published multi-platform images pinned by manifest digest
and select the dedicated guest Docker profile. Their status remains preview
until per-agent authentication and VM lifecycle acceptance passes. `bourn run`
accepts preview agents and preserves Docker's argument rule:
agent flags after `--` extend the default command, while a bare subcommand or
prompt replaces it. `dsh` remains a Gyrel preview extension; `cline` is
unsupported. The embedded registry is `internal/agent/registry.yaml`. Multiple
workspaces are supported; a
`:ro` suffix mounts a directory read-only. `--publish [[HOST_IP:]HOST_PORT:]GUEST[/tcp|udp|tcp4|udp4|tcp6|udp6]`
may be repeated when creating, with `HOST_IP` defaulting to loopback `127.0.0.1`
or `::1` (IPv6 uses brackets, e.g. `[::1]:8080:80/tcp6`); a specific
non-loopback `HOST_IP` requires a `network.publish.allowedCIDRs` server-side
allowlist entry. `bourn ports SANDBOX`
lists the stored bindings; `ports --publish ...` / `--unpublish ...` change them
live; omitting `HOST_PORT` allocates an ephemeral host port on the selected
loopback IP.
Custom agents are loaded from `~/.config/rheic/agents.yaml` (honoring
`XDG_CONFIG_HOME`, or `GYREL_AGENTS_FILE`; the `rheic` directory is retained for
data-migration safety). A custom entry cannot shadow a
built-in name; `preview` entries may use a mutable tag, while `available`
entries must pin `@sha256:`. The file must be a regular, non-group/world-writable
file. Example:

```yaml
agents:
  - name: hermes
    image: gyrel/hermes-sandbox:local
    command: ["hermes"]
    status: preview
    notes: local custom image
```

`bourn agents ls` lists custom agents alongside built-ins, and `bourn run hermes`
resolves the configured image and command. Custom images are host-owned input;
Gyrel does not build or authenticate them.

`--allow-network CIDR[:PORT]` and `--deny-network CIDR[:PORT]` (optional `udp:`
prefix) add create-time IPv4 egress rules.
`--policy-profile allow-all|balanced|deny-all|sbx-compat` selects an egress
preset (balanced: 80/443 + DNS; allow-all and its sbx-compat alias: all IPv4
network); the global default is `allow-all`, matching the Docker sbx baseline,
and settings can change it. `bourn policy ls [SANDBOX]` lists global
and sandbox rules. It filters by `--type network|filesystem`,
`--source local|org|kit`, `--decision allow|deny`,
`--created-via default|added|provisioned` and `--protocol tcp|udp`; `--wide`
shows rule-level rows with `RULE_ID` and resources, and `-q/--quiet` prints
only rule IDs. `--json` and `--format json|yaml` emit Docker `sbx`'s
`{"rules":[...]}` schema with rule id, name, policy id, scope, applies-to,
resource type, decision, resources, origin, status, provenance and actions;
when the daemon has an organization bundle loaded, its rules are appended with
origin `org`. Filtering by HTTP policy (`--type http`), governance
`--profile`/`--include-inactive`, or `--created-via approval` is rejected
explicitly instead of being silently ignored.
`bourn policy org [--format table|json|yaml]` shows the effective organization
policy: organization, bundle schema version and
revision, payload fingerprint, enforcement state, load/expiry times, and every
network rule marked `enforced` or `advisory`. A missing bundle prints an empty
state. The command never returns signatures, tokens or other secret material.
`policy allow|deny network [--sandbox NAME] TARGET` accepts an IPv4 CIDR or
a domain (`example.com`, `*.example.com`, `**.example.com`, single-label
`?`/`[]` globs), with an optional `:PORT`; deny wins across scopes and global
changes are applied live to running sandboxes. `policy rm network` accepts the
same positional target for compatibility and also supports the reference
selectors `--id RULE_ID` and `--resource RESOURCE[,RESOURCE...]`, with
`--force` for non-interactive removal; all selectors are resolved before any
rule is removed. HTTP `--method`/`--path`/`--query` selectors are rejected
explicitly until HTTP policy rules are implemented. Domain rules require a DNS
upstream and resolve only allowlisted names; a domain rule is enforced after a
DNS answer is bound to its IPs. `policy check network` evaluates CIDR or domain
targets (exit 0 allow, 1 deny). `check network --json|--format yaml` emits
sbx's verdict fields (`action`, `allowed`, `context`, `governance`,
`resource_type`, `resource_value`, `target`, `type`). `policy refresh` and
`policy reset` are implemented, and `policy check filesystem` evaluates
workspace paths. Approval-gated operations are not implemented, and HTTP
method/path/query conditions are not exposed by the `bourn` policy surface yet
(the gateway policy layer validates them). TCP and UDP are supported with explicit
or ephemeral host ports; an occupied host port is rejected at create and
dynamic updates reconcile gvproxy's forwarders without restarting the VM.
Loopback IPv4/IPv6 bindings are supported; non-loopback bindings require a
`network.publish.allowedCIDRs` server-side allowlist entry.
Local kits (`--kit FILE_OR_DIR`) can set agent, image, profile and mounts. A
Docker Kits v2 directory is read from `spec.yaml` (or `spec.yml`). Its sandbox
envelope and OAuth declaration fields are accepted for
the implemented subset; unrecognized fields, mixins, remote references,
signatures and unsupported runtime features still fail closed. A
`workspace.seed` git URL is cloned once into the host cache with hooks disabled
and mounted as the workspace; signatures and MCP allowlists still fail closed. Reusing a `--name` with an
explicitly different workspace set/mode fails instead of silently ignoring the
mounts.
`bourn exec -i/-t/-it` supports stdin, separate stdout/stderr, terminal size and
resize, and returns the guest exit status. Missing commands exit 127, non-executable
paths 126, sandbox/runtime errors 125, and signal exits use 128+signal
(`137` SIGKILL, `143` SIGTERM). Host-to-guest interactive signal forwarding is
not implemented. `-e/--env KEY=VALUE` and repeated
`--env-file FILE` add explicit environment overrides; `-e NAME` copies exactly
that one host variable when set (unset names are skipped). No other host
variables are read. The last duplicate wins. `-u/--user` accepts
numeric `uid[:gid]` or a guest user/group name (`root`, `nobody:nogroup`); a
bare uid keeps the image/process GID. Names are resolved by a short root probe
inside the guest using `id` and `/etc/group`, and unknown names fail closed.
`--privileged` is parsed for reference surface parity, but the local
daemon/runtime API has no per-exec privilege escalation, so it fails closed with
exit 125 instead of silently ignoring the request. `--detach-keys` is accepted
for parity; the reference applies it only to an interactive cloud exec, and
local exec has no detach sequence. Environment values
can be visible in host process arguments when passed with `-e`; do not put
secrets in argv (prefer a bounded, permission-restricted env file).

`bourn attach [--shell] SANDBOX` starts a stopped sandbox and opens its agent
session. `bourn settings ls|get|set|unset` manages
`~/.config/rheic/settings.toml` (`dns.upstream`, `policy.profile`,
`defaults.cpus`, `defaults.memory_mib`, `sandbox.disk.dockerVolume`, and
`mcp.remote.allowedHosts`; the `rheic` directory is retained for data-migration
safety). `settings ls --format json|yaml` and
`settings get --json` use sbx's typed record fields: `key`, `value`, `type`,
`source`, `default`, `env_var` when defined, and `requires_restart` when a
daemon restart is needed. Booleans and integers are emitted as JSON booleans
and numbers, not strings. The remote MCP setting is a comma-separated exact
DNS host allowlist (no wildcard or IP-literal entries); an empty value disables
remote MCP. DNS and daemon-owned consumers need a daemon restart. `bourn secret` stores service API
keys and registry credentials in the host keychain. Service secret values are
not written to SQLite, logs or argv. `${secret:service}` environment references
are rejected because guest processes can read environment values. Migrate
scripts to a supported host proxy route; the proxy keeps the real credential on
the host and adds it only to requests sent to a fixed provider host.

`bourn skills` is experimental. It manages a host-side store under
`~/.config/rheic/skills` (or `$XDG_CONFIG_HOME/rheic/skills`; the `rheic`
directory is retained for data-migration safety) and never writes
inside a sandbox workspace or Docker state. `bourn run --skills=readonly` and
`bourn create --skills=readonly` expose that store to a new sandbox; the default
is `off` until the Linux runtime path is qualified. Read-only mode links each
store entry into the agent's own skills directory at start, so existing agent
files stay untouched, edits to existing skills are visible immediately, new
store entries appear after the next start, and removing an entry stops the
link from resolving. These live semantics are Linux-only; the macOS fallback
uses a private snapshot taken at creation, so host changes appear only after the
sandbox is recreated. The mode applies only when a sandbox is created; reuse
keeps the stored mode. `readwrite` is rejected until a per-agent mount target
can be established safely. `bourn skills import` scans the
supported local agent skill directories in priority order; `--dry-run` previews
their entries without copying them. `bourn skills import PATH` imports one skill.
Each skill requires a `SKILL.md` with YAML frontmatter containing `name` and
`description`; the name must match the skill directory. A top-level skill link
requires a separate `--allow-link NAME=ABSOLUTE_TARGET` for its exact canonical
target; `--force` does not grant that approval. Source-directory links, nested
links, hard links, special files and oversized trees are rejected. Import may
stop after importing earlier skills if a later skill fails. Identical re-imports are
no-ops, `--force` replaces only content Gyrel previously imported, and
unmanaged directories are never overwritten. `bourn skills list` supports table,
JSON, YAML and quiet output. `bourn skills remove NAME` prompts unless `--force`
and removes only skills recorded in Gyrel's registry. `bourn skills add
REPOSITORY` clones an https URL, an `owner/repository` GitHub shorthand or a
local directory into a private temporary directory and imports its skills under
the same rules as import. URLs with credentials or query strings are refused,
and a symlinked skill in the repository is refused. `bourn skills update [NAME]`
re-clones the recorded repository and refreshes skills whose installed copy is
unchanged; a skill edited locally is refused. Guest VM delivery is not
implemented. Import currently fails closed on platforms without safe source and
hard-link checks.

Remote MCP servers can be registered with `bourn mcp add NAME --url
https://HOST/mcp`. All remote headers must use host-vault references. Use
`--secret-header 'X-API-Key: ${PLACEHOLDER}'`, or Docker-compatible `--header`
with the same placeholder syntax. Both flags reject literal values; header
templates are sent through the vault-backed API field and resolved by the
daemon for each request. Store values with
`bourn secret set mcp:NAME:PLACEHOLDER`. The daemon requires the exact host to be
in `mcp.remote.allowedHosts`.

`bourn cp` copies regular files and directory trees in either direction; exactly
one side is `SANDBOX:PATH` with an absolute guest path. A guest destination
ending in `/` or an existing guest directory, and an existing host directory,
are used as containers.
Archives are streamed through an exec session; guest-to-host extraction uses
`os.Root`, rejects traversal/symlink/hardlink/special entries, and bounds entry
count (100000) and size (4 GiB). Source symlinks are rejected by default; `-L/--follow-link` follows source
symlinks, including nested file and directory links. If the local source is
inside a sandbox workspace, no followed link may escape that workspace
(including when the workspace itself is reached through a symlink); cycles and
special files fail closed.

`bourn diagnose` grades installation, platform, storage and daemon connection
checks. `--json`/`--format json|yaml` emit sbx's flat `version`, `checks[]`
(`name`, `status`, `message`, `detail`, `hint`) and `summary` schema, and
`--format github-issue` prints a Markdown issue body with the JSON report
embedded. `--bundle` writes a redacted archive; in its daemon log tail,
absolute paths with three or more segments are hashed as
`path_sha256:<12 hex>` so the same path stays comparable across logs without
revealing user topology (short paths and `scheme://` URLs are not rewritten).
Warnings and skipped checks exit 0; a signed-out daemon is a warning
because the installation is unconfigured rather than broken. Only failed
checks, such as an unreachable daemon or an unwritable state directory, exit 1.
`bourn stop`, `rm` and `prune` accept `--format table|json|yaml` and
`--json`. `rm`, `stop` and actual `prune` removals emit the sbx action records
`{action, resource, name}`; `prune --dry-run` emits the sbx envelope
`{"would_remove":[{name,agent,stopped_at,workspaces}],"skipped_unknown_stop":[]}`.
`bourn ls` retrieves all pages; `--limit N` caps the number of returned
sandboxes (1-1000), and every sandbox is listed without it. `--format`
accepts `table`, `json` or `yaml`; `--json` is the JSON shorthand, and `-q`
prints names only. JSON/YAML use the sbx schema: `name`, `id`, `agent`,
`status`, `last_used_at`, `workspaces` and `created_at`. The table is
Docker-like: `SANDBOX AGENT STATUS PORTS WORKSPACE CREATED`.
The local store may not record an agent yet, so `agent` can be empty.
`stop`/`rm` accept multiple names; `rm --all --force` removes every
sandbox after the explicit force flag. `rm` and `prune` require a
terminal confirmation unless `--force` is passed; `prune` removes stopped
sandboxes only, with `--dry-run` to preview and `--filter until=TIMESTAMP|DURATION`
to select sandboxes stopped before that point (RFC 3339, Unix seconds or a
non-negative Go duration relative to now).

`bourn secret set --registry` prompts for the password without echo. For automation, pipe a
token through stdin with `--password-stdin`; never pass it as an argument or
environment variable. Credentials are stored in the host OS credential vault
with host-only scope by default. `--all-sandboxes` and `--sandbox NAME` store
separate scoped entries. `bourn secret rm --registry` removes the selected entry.
Without `--all-sandboxes` or `--sandbox NAME`, it removes both host-only and
all-sandboxes entries for that registry. Registry removals prompt in a terminal;
pass `--force`/`-f` for automation. `secret rm` also accepts `remove`, `delete`,
and `unset`; `secret ls` accepts the `list` alias and Docker-style filters.
`bourn secret rm --all` removes all currently inventoried service secrets, registry
credentials, and Docker/OpenAI account tokens across scopes after confirmation
(or with `--force`). A failure during deletion can leave a partial result.
Custom-secret storage is not implemented and is excluded; the command prints
that limitation. Running `bourn secret rm` without a name opens an interactive
selector for currently inventoried service, registry, and Docker/OpenAI account
credentials; Enter removes the highlighted item and `q` cancels.
Like Docker `sbx`, `bourn secret rm openai` removes both the global OpenAI API
key and host OAuth session. Use `--oauth` to remove only OAuth; `--sandbox`
removes only that sandbox's API key.

Setting a service secret uses an atomic create-only RPC and refuses to replace
an existing value. Pass `--force`/`-f` for an explicit overwrite. Older daemons
that lack this RPC fail closed with `Unimplemented`.
Omit the service name in an interactive terminal to choose from the supported
providers; noninteractive callers must name the service explicitly.

Service secrets can also use a host-side dynamic source:

```sh
bourn secret set anthropic --ref 'op://Work/Anthropic/credential'
bourn secret set openai --ref 'arn:aws:secretsmanager:us-west-2:123456789012:secret:openai-api-key' --refresh 30m
bourn secret set github --command 'gh auth token' --refresh on-demand
```

The authenticated `op` or `aws` CLI must be available to the daemon on the
host. Gyrel stores the reference or command in the host credential vault and
resolves it only while the host proxy needs the credential; the guest receives
only the existing proxy placeholder. Commands run through the host shell from a
fresh temporary directory, with a 30-second deadline, bounded output and
process-tree cleanup. They execute with the daemon user's host privileges and
are not confined from reading host files; use only commands you trust, and
keep helper files and the host temp directory outside writable sandbox mounts.
The daemon uses an environment allowlist; `OP_ACCOUNT` and `AWS_PROFILE` are
captured when the source is registered. The default cache duration is 55 minutes;
`--refresh on-demand` resolves for each proxied credential use. `--no-verify`
stores a source without resolving it during setup. `--show-error` can expose
provider stderr during initial verification and may print sensitive information.
Custom-secret placeholders remain unsupported.

Registry credentials previously managed with `bourn login --registry` and
`bourn logout --registry` are now managed with `bourn secret set --registry`,
`bourn secret ls` and `bourn secret rm --registry`; existing keychain entries do
not need to be moved, but entries created before the index was introduced are
not listed until they are re-saved.

`bourn secret set openai --oauth` starts the OpenAI/Codex PKCE flow on the host
and stores access, refresh, and ID tokens in the host credential vault. The
registered loopback callback uses `127.0.0.1:1455` with `1457` as a fallback.
Use `bourn secret rm openai --oauth` to remove the OAuth record and request
best-effort upstream revocation. For clients that accept a bearer token through
`OPENAI_API_KEY`, configure the explicit host broker reference when creating a
sandbox: `bourn run --env 'OPENAI_API_KEY=${oauth:openai}' ...`. The guest gets
only a placeholder; the daemon refreshes and injects the host token on requests
to the scoped ChatGPT Codex backend (`chatgpt.com/backend-api/codex/`). Paths
outside that prefix, unrelated domains and denied resolved addresses fail
closed before the credential is forwarded. Generic kit OAuth declarations are
represented in the API contract, but custom token-endpoint interception and
credential-file setup are not enabled by this daemon yet.

`bourn run codex` uses host credentials before starting the agent. An explicit
`OPENAI_API_KEY` or `OPENAI_BASE_URL` is left to the caller. Otherwise, the CLI
checks secret metadata (never secret values) and uses a stored OpenAI API key
through the service proxy when one applies to the selected sandbox. If no API
key applies, it checks the host OAuth account, starts login when needed, and
passes only the OAuth proxy reference into Codex. The attached session also
points Codex at the local broker and supplies a non-secret `CODEX_API_KEY`
placeholder; the guest never receives the host token. This selection is limited
to the built-in Codex run path; `create` does not start an interactive login.

A local kit can select the built-in OpenAI host OAuth flow:

```yaml
spec:
  credentials:
    - service: openai
      oauth:
        resourceHosts: [api.openai.com]
```

`bourn run --kit FILE` checks host credential status and starts the host login
flow if needed. The OpenAI issuer, token endpoint, and resource policy are fixed
by the daemon; a kit cannot override them. Generic Docker v2 OAuth declarations
are parsed and transported by CLI/API, but the daemon still rejects them until
host TLS interception, resource routing, guest credential-file setup, and
per-sandbox vault lifecycle are implemented.

`bourn login` and `bourn logout` are reserved for Docker account authentication,
using the same Docker public device-flow client as Docker CLI and Docker
Sandboxes. Login starts device authorization at Docker, opens the browser,
waits for approval, exchanges the grant for a Docker Hub PAT, and stores the
credentials in the native host vault. No Gyrel OAuth registration is needed.
For headless login, use `bourn login --username USER --password-stdin` and pipe a
Docker Hub password or personal access token into stdin. The daemon validates it
with Docker Hub before storing it; the token is never accepted as a command-line
argument, printed, or written into the OAuth account record.
Existing Docker Hub registry entries cause login to fail instead of being
overwritten. Authenticated sandbox registry pulls are not connected to the
guest network path yet.

`bourn logout` asks before stopping running local sandboxes. `--force`/`-f` skips
the prompt, stops only sandboxes owned by the selected local daemon, then removes
the OAuth-owned Docker Hub credentials and requests provider token revocation.
Registry credentials created separately with `bourn secret set` are preserved.
If the provider cannot revoke a refresh token, the CLI reports that local
credentials were removed but remote revocation did not complete.

Registry secret storage does not currently validate credentials with the
registry or enable authenticated pulls from a sandbox. Registry broker and
policy enforcement are still under implementation; the command says so on
success.

`SANDBOXES_SOCKET` can replace the `--socket` flag. Gyrel commands and examples use `bourn`; `sandboxes` is only the repository name. Docker Sandboxes commands are written as `sbx ...` only when explicitly discussing Docker's original product. A Gyrel `sbx` compatibility alias is not installed by default; it requires that `command -v sbx` be empty and explicit user consent.

## Development

Requires Go 1.27.

```sh
make test
make build
```

For local development with the sibling daemon checkout and `modules/go.work`,
`make dev-bundle` builds `dist/bourn` and `dist/sandboxesd`. Start the daemon
in a terminal with `dist/sandboxesd`, then use `dist/bourn` in another terminal.
This bundle currently starts the state-only daemon: it does not install a
service, configure a VM runtime, or provide account OAuth. It is not a release
package; releases must build against tagged dependencies.
