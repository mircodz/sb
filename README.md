# Tether

Tether is an experimental Rust sandbox for macOS and Linux. Commands start in a workspace with no direct network access. A trusted TOML policy can protect files, grant specific inputs and outputs, and opt into a per-run HTTP request broker.

## Try it on macOS or Linux

```sh
cargo build --locked
work=$(mktemp -d)
./target/debug/tether run --workspace "$work" --offline -- /bin/sh -c 'echo hello > example; cat example'
cargo test --locked
```

Without `--config`, the workspace is **writable**, including hidden files. Use disposable directories and trusted standard input, output and error streams; those are inherited. The launcher clears the environment, provides a system-only `PATH` and temporary `HOME` and `TMPDIR`, and waits for the foreground child. Use `--` before the command; Tether does not add a shell.

## Example policies

Use the files in [`examples/`](examples/) from the repository root with a **separate** workspace. The config itself must stay outside the workspace and all grants.

- [`review.toml`](examples/review.toml) keeps the workspace read-only and provides temporary storage in `TETHER_SCRATCH_0`. Read-only does not hide secrets.
- [`protected-edit.toml`](examples/protected-edit.toml) allows edits except to `.env`, `.git/config` and `private/`. All three must exist.
- [`profiles.toml`](examples/profiles.toml) protects the same paths in both `review` and `edit` modes. Select one with `--profile`.
- [`npm-metadata.toml`](examples/npm-metadata.toml) allows the broker to fetch TypeScript's latest metadata. It does not give `npm` direct network access.

```sh
work=$(mktemp -d) && work=$(realpath "$work") || exit 1
mkdir "$work/.git" "$work/private"
touch "$work/.env" "$work/.git/config"
./target/debug/tether validate --workspace "$work" --config examples/protected-edit.toml
./target/debug/tether explain --workspace "$work" --config examples/profiles.toml --profile review
./target/debug/tether run --workspace "$work" --config examples/review.toml --offline -- \
  /bin/sh -ec 'echo hello > "$TETHER_SCRATCH_0/report"; cat "$TETHER_SCRATCH_0/report"'
```

## Run with a read-only project and a writable output

```sh
tether=./target/debug/tether
root=$(mktemp -d) && root=$(realpath "$root") || exit 1
mkdir "$root/project" "$root/input" "$root/output"
echo hello > "$root/project/message"
echo world > "$root/input/name"
cat > "$root/policy.toml" <<EOF
[filesystem]
workspace = "read-only"
read = ["$root/input"]
write = ["$root/output"]
EOF

"$tether" validate --workspace "$root/project" --config "$root/policy.toml"
"$tether" explain --workspace "$root/project" --config "$root/policy.toml"
"$tether" run --workspace "$root/project" --config "$root/policy.toml" --offline -- \
  /bin/sh -ec 'cat message "$TETHER_READ_0/name" > "$TETHER_WRITE_0/result"'
cat "$root/output/result"
```

`validate` checks the policy and paths. `explain` also prints each host path and its location inside the sandbox. Neither starts a sandbox or checks whether the OS permits it. `run` resolves the policy again and requires exactly one of `--offline` or `--broker`, matching the policy. A bad policy exits with status 125 before starting the command; there is no fallback to the writable default.

- Select a trusted config explicitly, outside **all** granted directories. Tether does not search a checkout for policies. Keep the config and grant paths under trusted control between runs.
- Each `filesystem` table requires `workspace`, which accepts `"read-only"` or `"read-write"`. Optional `read` and `write` arrays grant read-only and read-write access respectively. Each entry must be an existing directory at a canonical absolute path. A leading `~/` uses the invoking account's home, not the `HOME` environment variable. No symlinks in these paths, environment expansion, or globs.
- Tether sets `TETHER_READ_0`, `TETHER_READ_1`, etc. and `TETHER_WRITE_0`, `TETHER_WRITE_1`, etc. in array order. These contain the canonical host paths on macOS and `/grants/READ_0`, `/grants/WRITE_0`, etc. on Linux. Use these variables rather than embedding host paths in commands.
- Directory grants include hidden files. Duplicate or nested grants, including grants inside the workspace, are rejected. Unknown keys fail validation. Do not grant directories containing secrets or hard links to sensitive files. Writable grants allow modifications and deletions that persist after exit.

## Protect files inside a writable workspace

```toml
[filesystem]
workspace = "read-write"
deny = [".env", ".git/config", "private"]
read_files = ["~/inputs/schema.json"]
write_files = ["~/outputs/report.txt"]
scratch = ["build", "cache"]
```

- `deny` entries are exact, existing workspace-relative paths, not patterns. A directory protects its entire tree. Linux mounts inaccessible placeholders; macOS denies reads, writes and execution through Seatbelt. Names may still be visible. Ancestors cannot be renamed while protected, but siblings remain usable. A missing target fails validation, as do symlinks, multiply linked files or special files in excluded trees. Validation walks those trees. Use stable host directories without overlapping mounts or other aliases.
- `read_files` and `write_files` grant existing, single-link regular files outside the other grants. Use `TETHER_READ_FILE_0` and `TETHER_WRITE_FILE_0` in the child. Write files can be updated in place, not unlinked or replaced. Do not expose an entire parent directory to grant one file.
- `scratch` creates fresh private directories such as `TETHER_SCRATCH_0` and `TETHER_SCRATCH_1`. Names accept ASCII letters, digits, `_` and `-`. These are under the private Linux tmpfs or the macOS temporary directory, not arbitrary host mount points.

## Named profiles

To use one trusted file for different jobs, replace the top-level `[filesystem]` table with separate profiles. For example, save this as `$root/profiles.toml` alongside the example above:

```toml
[profiles.review.filesystem]
workspace = "read-only"

[profiles.edit.filesystem]
workspace = "read-write"
```

```sh
"$tether" validate --workspace "$root/project" --config "$root/profiles.toml" --profile review
"$tether" explain --workspace "$root/project" --config "$root/profiles.toml" --profile edit
"$tether" run --workspace "$root/project" --config "$root/profiles.toml" --profile review --offline -- cat message
```

Each profile has its own `workspace`, `read` and `write` permissions. They never merge. A named config requires `--profile` even when it has only one profile. A missing or unknown name, mixing the two config formats, or using `--profile` without a named config stops the launch. Names are case-sensitive and start with an ASCII letter or digit; subsequent characters may also include `-` and `_`.

Tether checks the whole file's structure but resolves paths only for the chosen profile. To check all paths, run `validate` for each profile. The **trusted caller** chooses the profile and workspace; don't let an untrusted command choose its own permissions.

## Brokered requests and audit logging

This is an explicit request interface, **not a transparent proxy**. Save this example outside the workspace, for example at `$root/fetch.toml`:

```toml
[filesystem]
workspace = "read-only"

[network]
default = "deny"
allow = [{ host = "registry.npmjs.org", ports = [443] }]

[proxy]
default = "deny"
rules = [
  { host = "registry.npmjs.org", methods = ["GET"], path = "/typescript/latest", grpc = false, action = "allow" }
]
```

```sh
"$tether" explain --workspace "$root/project" --config "$root/fetch.toml"
"$tether" run --workspace "$root/project" --config "$root/fetch.toml" --broker \
  --log "$root/fetch.jsonl" -- /bin/sh -ec \
  '"$TETHER_CLIENT" request https://registry.npmjs.org/typescript/latest'
```

For a named profile use `[profiles.fetch.network]` and `[profiles.fetch.proxy]` alongside `[profiles.fetch.filesystem]`. Without a network grant or an explicit network default of `allow`, use `--offline`. An incompatible mode fails before running the command.

- Network grants require `ports` and either a `host` (exact ASCII DNS name or `*.example.org`) or a `cidr` (IPv4 or IPv6). A wildcard does not match the bare domain. The broker checks names before DNS and pins approved results for each request. Non-public addresses need an explicit CIDR grant, even with `default = "allow"`. For a local HTTP service on port 4141, use both `{ host = "localhost", ports = [4141] }` and `{ cidr = "127.0.0.1/32", ports = [4141] }` in `network.allow`. Only grant trusted services.
- `[proxy]` further restricts approved destinations. The first matching rule wins; all provided selectors must match. Both tables default to `deny` when present. Without `[proxy]`, only the network checks apply. Use exact paths or a trailing `/*`. Queries do not participate in matching. Use canonical URLs without credentials, fragments, percent-encoded paths or dot segments. Methods are `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`.
- `$TETHER_CLIENT request URL` returns the body on a 2xx response. Use `--method POST --stdin` for a body. `--grpc` selects framed HTTPS POST with gRPC headers over HTTP/2; this is not a gRPC library and does not interpret trailers. The broker sends no caller-supplied headers, follows no redirects, ignores ambient proxies, and validates upstream TLS with Rustls. Request and response bodies are limited to 8 MiB each. Use one request at a time per run. The child and its descendants share a private connection on descriptor 3; programs that close it cannot make requests. The helper exits when the launcher's control pipe closes.
- `--log` works in both modes. Supply a **new** file outside all grants, with no symlink components. Tether creates a private JSON-lines file with a run ID, timestamps, launch and exit records. The broker adds decisions, approved DNS results, HTTP status, body byte counts, elapsed time and a final summary on normal completion. Arguments, environment values, URLs, query strings, headers and bodies are omitted. Approved hostnames and addresses are logged, so protect the file. Counts describe brokered requests, not wire traffic or direct connection attempts.

### Differences from Go `sb`

Tether uses strict TOML, not the old YAML schema or observe-only default. Direct traffic stays blocked in both modes. There is no transparent DNS or HTTPS interception, certificate injection, CONNECT tunnel, raw TCP/UDP forwarding, standalone `sb-proxy`, or automatic support for package managers that open their own sockets. There are no cgroup/eBPF flow probes, syscall tracing or user-defined syscall policies. The existing fixed Linux socket guard remains part of sandbox isolation. Monitoring is opt-in and scoped to the launcher and broker, not kernel-wide or per-process tracing.

## Backend limitations

The macOS backend runs `/usr/bin/sandbox-exec` with a default-deny Seatbelt profile. It permits system runtime reads, the configured directory grants and private scratch storage. Grants are path-based, not pinned to open directories. Do not let other processes replace those paths during a run. It grants no direct network access, including loopback. Unsupported platforms and launch errors do not fall back to native execution.

The Linux backend runs as a non-root user on a recent ARM64 or x86-64 kernel. It uses user, mount, PID, network, IPC and UTS namespaces. The command starts as PID 1 in `/workspace`, a bind mount of the chosen directory. Tether pins the workspace and additional directories before building the private root, then remounts read-only grants accordingly. A private tmpfs provides `/home` and `/tmp`. System binaries and libraries are mounted read-only. The private root has no `/proc`, `/sys` or `/etc`. A seccomp filter blocks new sockets, including connections to services through workspace socket files.

Linux requires unprivileged user namespaces, seccomp, `openat2` and `close_range` with `CLOSE_RANGE_CLOEXEC`. If the system blocks namespace creation or ID mapping, Tether exits without launching the command. On Ubuntu 24.04 with restricted user namespaces, an administrator must authorize `userns` for the Tether binary in AppArmor. Do not disable the restriction globally.

The integration tests require Bash with `/dev/tcp`. For Colima, run the suite directly in the Linux VM as a normal user, not inside a container. With Rust installed in the VM and this checkout mounted read-only, use a guest-local target directory:

```sh
colima ssh -p "$PROFILE" -- cargo test --locked --manifest-path "$PWD/Cargo.toml" --target-dir /tmp/tether-target
```

This is not ready for unattended workloads. Apple's launcher is deprecated. There is no process-tree supervisor, resource budget or Bob integration yet. On macOS, descendants can outlive the foreground process. On Linux, PID 1 has special signal handling and must reap its children. Scratch cleanup is not a rollback of workspace changes.
