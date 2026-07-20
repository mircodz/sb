// Command sb-proxy is a standalone MITM HTTPS proxy for sb. In this minimal
// form it runs as an HTTP CONNECT forward proxy so it can be tested directly
// with `curl -x http://127.0.0.1:PORT` and a trusted CA — no eBPF required.
//
//	sb-proxy -listen 127.0.0.1:8080 -ca /tmp/sbca.pem
//	curl -x http://127.0.0.1:8080 --cacert /tmp/sbca.pem https://example.com
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/mirco/sb/proxy"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "proxy listen address")
	mode := flag.String("mode", "connect", "interception mode: connect | transparent")
	caOut := flag.String("ca", "", "write the generated CA cert PEM to this path")
	rulesPath := flag.String("rules", "", "JSON file of L7 rules to enforce (from sb)")
	logPath := flag.String("log", "", "append L7 events (JSON lines) to this file instead of stdout")
	flag.Parse()

	ca, err := proxy.NewCA()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ca:", err)
		os.Exit(1)
	}
	if *caOut != "" {
		if err := ca.WriteCertPEM(*caOut); err != nil {
			fmt.Fprintln(os.Stderr, "write ca:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wrote CA cert to %s\n", *caOut)
	}

	// Log sink: file (if -log) or stdout, guarded by a mutex.
	var w *bufio.Writer
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, "open log:", err)
			os.Exit(1)
		}
		defer f.Close()
		w = bufio.NewWriter(f)
		fmt.Fprintf(os.Stderr, "logging L7 events to %s\n", *logPath)
	} else {
		w = bufio.NewWriter(os.Stdout)
	}
	defer w.Flush()

	var mu sync.Mutex
	enc := json.NewEncoder(w)
	logFn := func(ev map[string]any) {
		mu.Lock()
		enc.Encode(ev)
		w.Flush()
		mu.Unlock()
	}
	p := proxy.New(ca, logFn)

	// Install L7 enforcement rules if provided.
	if *rulesPath != "" {
		pol, err := proxy.LoadRulePolicyFile(*rulesPath, logFn)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load rules:", err)
			os.Exit(1)
		}
		p.SetPolicy(pol)
		fmt.Fprintf(os.Stderr, "L7 policy loaded: default=%s, %d rules\n", pol.Default, len(pol.Rules))
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "sb-proxy listening on %s (mode=%s)\n", *listen, *mode)

	switch *mode {
	case "transparent":
		err = p.ServeTransparent(ln)
	default:
		err = p.ServeConnect(ln)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
}
