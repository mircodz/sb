package main

// Compile the BPF C into an object + Go bindings, embedded into the binary.
// Run `go generate ./...` to (re)generate. Requires clang + libbpf headers.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" -target amd64 syscalls ./bpf/syscalls.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -mcpu=v3" -target amd64 netmon ./bpf/netmon.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -mcpu=v3" -target amd64 netenforce ./bpf/netenforce.bpf.c

// This package is the privileged monitor. It stays separate from any future
// (unprivileged) launcher component so the two can have different privileges.
