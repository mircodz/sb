BINARY := sb

.PHONY: all generate build clean run vmlinux setcap

all: build

# Generate the CO-RE header from the running kernel's BTF if missing. It is
# gitignored (kernel-specific, ~6MB), so a fresh checkout regenerates it here.
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# Force-regenerate vmlinux.h (e.g. after a kernel upgrade).
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# Regenerate BPF bindings from bpf/*.bpf.c (needs clang + libbpf headers).
generate: bpf/vmlinux.h
	go generate ./...

# Build both binaries (runs generate first).
build: generate
	go build -o $(BINARY) .
	go build -o sb-proxy ./cmd/sb-proxy

# Convenience: build then run a command under the sandbox, e.g.
#   make run CMD="curl -s https://example.com"
run: build
	sudo ./$(BINARY) $(CMD)

# Grant caps so sb runs without sudo (kernel 5.8+). sb-proxy stays unprivileged.
# Note: launching into a cgroup also needs write access to the cgroup tree.
setcap: build
	sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep ./$(BINARY)

clean:
	rm -f $(BINARY) sb-proxy syscalls_*.o netmon_*.o netenforce_*.o
