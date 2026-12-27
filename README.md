# Tether

An experimental Rust rewrite of `sb`. The original Linux Go implementation is still here for reference. Its YAML configuration and proxy are not part of the Rust runner yet.

## Try it on macOS or Linux

```sh
cargo build --locked
work=$(mktemp -d)
./target/debug/tether run --workspace "$work" --offline -- /bin/sh -c 'echo hello > example; cat example'
cargo test --locked
```

Only grant a disposable workspace. The command can **modify or delete its contents**, including hidden files. Use trusted standard input, output and error streams; those are inherited. The launcher clears the environment, provides a system-only `PATH` and temporary `HOME` and `TMPDIR`, and waits for the foreground child. Use `--` before the command; Tether does not add a shell.

The macOS backend runs `/usr/bin/sandbox-exec` with a default-deny Seatbelt profile. It permits system runtime reads, the specified workspace and private scratch storage. It grants no network access, including loopback. Unsupported platforms and launch errors do not fall back to native execution.

The Linux backend runs as a non-root user on a recent ARM64 or x86-64 kernel. It uses user, mount, PID, network, IPC and UTS namespaces. The command starts as PID 1 in `/workspace`, the writable bind mount of the chosen directory. A private tmpfs provides `/home` and `/tmp`. System binaries and libraries are mounted read-only. No host `/proc`, `/sys` or `/etc` is mounted. A seccomp filter blocks new sockets, including connections to services through workspace socket files.

Linux requires unprivileged user namespaces, seccomp, `openat2` and `close_range` with `CLOSE_RANGE_CLOEXEC`. If the system blocks namespace creation or ID mapping, Tether exits without launching the command. On Ubuntu 24.04 with restricted user namespaces, an administrator must authorize `userns` for the Tether binary in AppArmor. Do not disable the restriction globally.

The integration tests require Bash with `/dev/tcp`. For Colima, run the suite directly in the Linux VM as a normal user, not inside a container. With Rust installed in the VM and this checkout mounted read-only, use a guest-local target directory:

```sh
colima ssh -p "$PROFILE" -- cargo test --locked --manifest-path "$PWD/Cargo.toml" --target-dir /tmp/tether-target
```

This is not ready for unattended workloads. Apple's launcher is deprecated. There is no process-tree supervisor, resource budget, monitoring, network proxy or Bob integration yet. On macOS, descendants can outlive the foreground process. On Linux, PID 1 has special signal handling and must reap its children. Scratch cleanup is not a rollback of workspace changes.
