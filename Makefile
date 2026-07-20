BINARY := sb

.PHONY: all generate build clean run

all: build

# Regenerate BPF bindings from bpf/*.bpf.c (needs clang + libbpf headers).
generate:
	go generate ./...

# Build the static binary (runs generate first).
build: generate
	go build -o $(BINARY) .

# Regenerate vmlinux.h from the running kernel's BTF (rarely needed).
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# Convenience: build then run a command under the sandbox, e.g.
#   make run CMD="curl -s https://example.com"
run: build
	sudo ./$(BINARY) $(CMD)

# Grant caps so the binary runs without sudo (kernel 5.8+).
# Note: launching into a cgroup also needs write access to the cgroup tree.
setcap: build
	sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep ./$(BINARY)

clean:
	rm -f $(BINARY) syscalls_*.o netmon_*.o
