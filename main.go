package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/mirco/sb/confine"
	"golang.org/x/sys/unix"
)

// jsonOut is a shared, mutex-guarded JSON encoder so all readers can write to
// stdout without interleaving partial lines.
type jsonOut struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (j *jsonOut) emit(v any) {
	j.mu.Lock()
	j.enc.Encode(v)
	j.mu.Unlock()
}

// monitor bundles the loaded BPF objects and links so main can attach, run,
// and tear down cleanly.
type monitor struct {
	sobjs syscallsObjects
	nobjs netmonObjects
	links []link.Link
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sb [flags] -- <command> [args...]")
	fmt.Fprintln(os.Stderr, "       sb [flags] <command> [args...]")
	flag.PrintDefaults()
}

func main() {
	// If this process is a confine re-exec child, apply the mount sandbox and
	// exec the real command — this never returns in that case. Must be first.
	confine.MaybeChildSetup()

	configPath := flag.String("config", "", "path to sandbox.yaml policy (optional)")
	logPath := flag.String("log", "", "write event stream (JSON lines) to this file instead of stdout")
	flag.Usage = usage
	flag.Parse()
	cmdArgs := flag.Args()
	if len(cmdArgs) == 0 {
		usage()
		os.Exit(2)
	}

	// Load policy: from -config if given, else observe-only defaults.
	var cfg *Config
	if *configPath != "" {
		c, err := loadConfig(*configPath)
		if err != nil {
			fatal("config", err)
		}
		cfg = c
		fmt.Fprintf(os.Stderr, "loaded config %q (%s)\n", *configPath, cfg.Name)
		cfg.warnUnenforced()
	} else {
		cfg = defaultConfig()
	}

	flowInterval := 2 * time.Second

	if err := rlimit.RemoveMemlock(); err != nil {
		fatal("remove memlock", err)
	}

	// When the binary carries file capabilities (setcap), the kernel marks the
	// process non-dumpable, which makes /proc/self/mem unreadable — and
	// cilium/ebpf reads it to detect the kernel version for kprobe loading.
	// Re-enabling dumpable restores that read without giving up the caps.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "warning: PR_SET_DUMPABLE failed: %v\n", err)
	}

	// 1. Create a transient cgroup v2 to scope the whole process tree.
	//    We name it by our own pid so concurrent runs don't collide.
	cg, err := newCgroup(fmt.Sprintf("run-%d", os.Getpid()))
	if err != nil {
		fatal("create cgroup", err)
	}
	defer cg.remove()
	fmt.Fprintf(os.Stderr, "cgroup %s id=%d\n", cg.path, cg.id)

	// 2. Load BPF and program the target cgroup id into both filters BEFORE
	//    launching, so no event is missed.
	m := &monitor{}
	if err := loadSyscallsObjects(&m.sobjs, nil); err != nil {
		fatal("load syscall objects", err)
	}
	defer m.sobjs.Close()
	if err := m.sobjs.TargetCgroup.Update(uint32(0), cg.id, ebpf.UpdateAny); err != nil {
		fatal("set syscall target cgroup", err)
	}
	if err := loadNetmonObjects(&m.nobjs, nil); err != nil {
		fatal("load netmon objects", err)
	}
	defer m.nobjs.Close()
	if err := m.nobjs.NetTargetCgroup.Update(uint32(0), cg.id, ebpf.UpdateAny); err != nil {
		fatal("set net target cgroup", err)
	}

	// 3. Attach all monitoring probes.
	m.attach()
	defer m.detach()

	// 3b. Network enforcement (cgroup/connect) if the policy calls for it.
	//     Runs in the parent's cap_net_admin context; covers the whole tree.
	ne, err := setupNetEnforce(cfg, cg.path)
	if err != nil {
		fatal("network enforcement", err)
	}
	if ne != nil {
		defer ne.Close()
		fmt.Fprintf(os.Stderr, "network enforcement active (default=%s, %d rules)\n",
			cfg.Network.Default, len(cfg.Network.Allow))
	}

	// 4. Ring buffer readers.
	srd, err := ringbuf.NewReader(m.sobjs.Events)
	if err != nil {
		fatal("open syscall ringbuf", err)
	}
	defer srd.Close()
	nrd, err := ringbuf.NewReader(m.nobjs.NetEvents)
	if err != nil {
		fatal("open net ringbuf", err)
	}
	defer nrd.Close()

	// Event sink: a file (if -log) or stdout. Writing to a file keeps the
	// terminal clean so the sandboxed program (e.g. Claude Code) can run
	// interactively while all events are captured separately.
	var eventW io.Writer = os.Stdout
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fatal("open log file", err)
		}
		defer f.Close()
		eventW = f
		fmt.Fprintf(os.Stderr, "events → %s\n", *logPath)
	}
	out := &jsonOut{enc: json.NewEncoder(eventW)}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); readSyscalls(srd, out) }()
	go func() { defer wg.Done(); readNet(nrd, out) }()

	// Periodic flow-update poller: walks the flows map every -interval and
	// emits snapshots for changed connections (see flowpoll.go).
	poller := newFlowPoller(m.nobjs.Flows, out)
	pollStop := make(chan struct{})
	var pollWg sync.WaitGroup
	pollWg.Add(1)
	go func() { defer pollWg.Done(); poller.run(flowInterval, pollStop) }()

	// DNS proxy: if the policy has host rules and enforcement is active, start
	// a per-sandbox proxy on an ephemeral port and tell the eBPF connect hook
	// to redirect this cgroup's :53 traffic to it. This resolves hostnames to
	// IPs and allowlists exactly those IPs — parallel-safe (unique port each).
	if ne != nil {
		if proxy := newDNSProxy(cfg, ne, out); proxy != nil {
			if err := proxy.Start(); err != nil {
				fatal("dns proxy", err)
			}
			defer proxy.Stop()
			if err := ne.SetDNSRedirectPort(proxy.Port()); err != nil {
				fatal("set dns redirect port", err)
			}
			fmt.Fprintf(os.Stderr, "dns proxy on 127.0.0.1:%d (host rules enforced)\n", proxy.Port())
		}
	}

	// MITM HTTPS proxy: if --proxy is set and enforcement is active, spawn the
	// unprivileged sb-proxy in transparent mode, redirect the cgroup's :443
	// traffic to it via eBPF, and inject its CA into the sandbox so the app
	// trusts the intercepted certs. Returns the CA path to bind into confine.
	var proxyCAPath string
	if cfg.Proxy.Enabled && ne != nil {
		mitm, err := startMITMProxy(cg.id, cfg)
		if err != nil {
			fatal("mitm proxy", err)
		}
		defer mitm.stop()
		if err := ne.SetHTTPSRedirectPort(mitm.port); err != nil {
			fatal("set https redirect port", err)
		}
		proxyCAPath = mitm.caPath
		fmt.Fprintf(os.Stderr, "mitm proxy on 127.0.0.1:%d, CA %s (HTTPS intercepted, default=%s, %d rules)\n",
			mitm.port, mitm.caPath, cfg.Proxy.Default, len(cfg.Proxy.Rules))
	}

	// 5. Launch the command in the cgroup (so its first syscall is in scope).
	//    If the config declares filesystem rules, run it inside a native mount
	//    sandbox (confine) that re-execs this binary; otherwise launch directly.
	cgFD, err := os.Open(cg.path)
	if err != nil {
		fatal("open cgroup dir", err)
	}
	defer cgFD.Close()

	var cmd *exec.Cmd
	if len(cfg.Filesystem.Allow) > 0 || len(cfg.Filesystem.Tmpfs) > 0 {
		spec := confine.NewSpec()
		for _, mnt := range cfg.Filesystem.Allow {
			mode := confine.RO
			if mnt.Mode == "rw" {
				mode = confine.RW
			}
			if err := spec.AddMount(expandHome(mnt.Path), mode); err != nil {
				fatal("filesystem mount", err)
			}
		}
		for _, t := range cfg.Filesystem.Tmpfs {
			spec.AddTmpfs(t)
		}
		// Syscall enforcement via seccomp, compiled from the config.
		if sc := buildSeccomp(cfg); sc != nil {
			spec.Seccomp = sc
			fmt.Fprintf(os.Stderr, "seccomp: mode=%s, %d syscalls, on_violation=%s\n",
				cfg.Syscalls.Default, len(sc.Syscalls), cfg.Syscalls.OnViolation)
		}
		// If MITM proxy is active, bind its CA into the sandbox (read-only) so
		// the app can trust the intercepted certs.
		if proxyCAPath != "" {
			if err := spec.AddMount(proxyCAPath, confine.RO); err != nil {
				fatal("bind proxy CA", err)
			}
		}
		prep, err := spec.PrepareCmd(cmdArgs)
		if err != nil {
			fatal("prepare confine", err)
		}
		defer prep.Cleanup()
		// Merge the cgroup placement into confine's namespace SysProcAttr.
		prep.SysProcAttr.UseCgroupFD = true
		prep.SysProcAttr.CgroupFD = int(cgFD.Fd())
		env := prep.Env
		if proxyCAPath != "" {
			env = append(env, caEnvForSandbox(proxyCAPath)...)
		}
		cmd = &exec.Cmd{Path: prep.Path, Args: prep.Args, Env: env, SysProcAttr: prep.SysProcAttr}
		fmt.Fprintf(os.Stderr, "filesystem sandbox: %d mounts\n", len(cfg.Filesystem.Allow))
	} else {
		cmd = exec.Command(cmdArgs[0], cmdArgs[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			UseCgroupFD: true,
			CgroupFD:    int(cgFD.Fd()),
		}
		if proxyCAPath != "" {
			cmd.Env = append(os.Environ(), caEnvForSandbox(proxyCAPath)...)
		}
	}
	// Child stdio: if events go to a file, the child can own the real stdout;
	// otherwise events use stdout so the child's stdout is redirected to stderr
	// to avoid interleaving with the JSON stream.
	if *logPath != "" {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	} else {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	}

	// Ctrl-C forwards to teardown by unblocking the run below is unnecessary;
	// signal handling stops the readers if the user interrupts.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	fmt.Fprintf(os.Stderr, "launching: %v\n", cmdArgs)
	runErr := cmd.Run()

	// 6. Command exited (or signal): stop the poller (final snapshot), then
	//    stop readers and drain.
	signal.Stop(stop)
	close(pollStop)
	pollWg.Wait()

	srd.Close()
	nrd.Close()
	wg.Wait()

	if runErr != nil {
		fmt.Fprintf(os.Stderr, "command exited: %v\n", runErr)
	}
}

func (m *monitor) attach() {
	// Raw tracepoint: attaches via bpf() directly, so it needs only file
	// capabilities (cap_bpf/cap_perfmon) — NOT tracefs read access (which is
	// root-only). This is what lets the syscall monitor run rootless.
	stp, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sys_enter",
		Program: m.sobjs.HandleSysEnter,
	})
	if err != nil {
		fatal("attach sys_enter raw tracepoint", err)
	}
	m.links = append(m.links, stp)

	kprobes := []struct {
		sym  string
		prog *ebpf.Program
		ret  bool
	}{
		{"tcp_connect", m.nobjs.HandleTcpConnect, false},
		{"tcp_sendmsg", m.nobjs.HandleTcpSendmsg, false},
		{"tcp_recvmsg", m.nobjs.HandleTcpRecvmsgEntry, false},
		{"tcp_recvmsg", m.nobjs.HandleTcpRecvmsg, true},
		{"tcp_close", m.nobjs.HandleTcpClose, false},
	}
	for _, k := range kprobes {
		var l link.Link
		var err error
		if k.ret {
			l, err = link.Kretprobe(k.sym, k.prog, nil)
		} else {
			l, err = link.Kprobe(k.sym, k.prog, nil)
		}
		if err != nil {
			fatal("attach "+k.sym, err)
		}
		m.links = append(m.links, l)
	}
}

func (m *monitor) detach() {
	for _, l := range m.links {
		l.Close()
	}
}

func readSyscalls(rd *ringbuf.Reader, out *jsonOut) {
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		if len(rec.RawSample) < 32 {
			continue
		}
		nr := binary.LittleEndian.Uint64(rec.RawSample[8:16])
		out.emit(map[string]any{
			"type":    "syscall",
			"pid":     binary.LittleEndian.Uint32(rec.RawSample[0:4]),
			"tgid":    binary.LittleEndian.Uint32(rec.RawSample[4:8]),
			"syscall": nr,
			"name":    syscallName(nr),
			"comm":    cstr(rec.RawSample[16:32]),
		})
	}
}

func readNet(rd *ringbuf.Reader, out *jsonOut) {
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		// struct net_event layout (little-endian, 8-byte aligned):
		//   kind(1) _pad(7) sock(8) flow_id(8) pid(4) tgid(4) family(2)
		//   dport(2) daddr(16) _pad(4) tx(8) rx(8) comm(16)  = 88 bytes
		//   (4 bytes padding after daddr to 8-align tx)
		if len(rec.RawSample) < 88 {
			continue
		}
		b := rec.RawSample
		kind := b[0]
		sock := binary.LittleEndian.Uint64(b[8:16])
		flowID := binary.LittleEndian.Uint64(b[16:24])
		pid := binary.LittleEndian.Uint32(b[24:28])
		tgid := binary.LittleEndian.Uint32(b[28:32])
		family := binary.LittleEndian.Uint16(b[32:34])
		dport := binary.LittleEndian.Uint16(b[34:36])
		daddr := b[36:52]
		tx := binary.LittleEndian.Uint64(b[56:64])
		rx := binary.LittleEndian.Uint64(b[64:72])
		comm := cstr(b[72:88])

		var ip string
		switch family {
		case 2:
			ip = netip.AddrFrom4([4]byte(daddr[:4])).String()
		case 10:
			ip = netip.AddrFrom16([16]byte(daddr)).String()
		default:
			ip = "?"
		}

		ev := map[string]any{
			"pid":  pid,
			"tgid": tgid,
			"flow": flowID,
			"sock": fmt.Sprintf("0x%x", sock),
			"dst":  ip,
			"port": dport,
			"comm": comm,
		}
		if kind == 0 {
			ev["type"] = "connect"
		} else {
			ev["type"] = "flow"
			ev["closed"] = true
			ev["tx"] = tx
			ev["rx"] = rx
		}
		out.emit(ev)
	}
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// buildSeccomp compiles the config's syscall policy into a confine.SeccompPolicy,
// resolving syscall names → x86_64 numbers. Returns nil if there's nothing to
// enforce (default allow with no deny list). Unknown syscall names are warned
// and skipped so a portable config doesn't hard-fail.
func buildSeccomp(cfg *Config) *confine.SeccompPolicy {
	names := cfg.Syscalls.Deny
	mode := confine.DefaultAllow
	if cfg.Syscalls.Default == "deny" {
		names = cfg.Syscalls.Allow
		mode = confine.DefaultDeny
	}
	if mode == confine.DefaultAllow && len(names) == 0 {
		return nil // nothing to enforce
	}

	var nums []uint32
	for _, n := range names {
		if nr, ok := syscallNumber(n); ok {
			nums = append(nums, nr)
		} else {
			fmt.Fprintf(os.Stderr, "seccomp: unknown syscall %q, skipping\n", n)
		}
	}

	viol := confine.ViolationErrno
	switch cfg.Syscalls.OnViolation {
	case "kill":
		viol = confine.ViolationKill
	case "log":
		viol = confine.ViolationLog
	}
	return &confine.SeccompPolicy{Mode: mode, Syscalls: nums, Violation: viol}
}

// expandHome resolves a leading "~" to the invoking user's home directory.
// Under sudo it prefers SUDO_USER's home so `~/.claude` points at the real
// user's config, not root's.
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home := os.Getenv("HOME")
	if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
		if u, err := user.Lookup(sudoUser); err == nil {
			home = u.HomeDir
		}
	}
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "fatal: %s: %v\n", msg, err)
	os.Exit(1)
}
