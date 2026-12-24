// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/proxy"
)

// doctorSetup writes a config and starts a gateway for it. stop shuts the
// gateway down.
func doctorSetup(t *testing.T, exposed ...func() error) (path string, stop func()) {
	t.Helper()
	dir := t.TempDir()
	authority, _, err := ca.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "agents"), 0o700)
	os.WriteFile(filepath.Join(dir, "agents", "a.token"), []byte("tok-a\n"), 0o600)
	path = filepath.Join(dir, "kryptcode.yaml")
	cfg := fmt.Sprintf("listen: %s\nhome: %s\nrequire_agent_auth: true\nagents:\n  - name: a\n    token_file: agents/a.token\n"+
		"secrets:\n  - name: gh\n    from_env: DOCTOR_TEST_TOKEN\n    placeholder: kcp_gh\n    hosts: [api.github.com]\n"+
		"rules:\n  - hosts: [api.github.com]\n    action: allow\n", ln.Addr(), dir)
	os.WriteFile(path, []byte(cfg), 0o600)
	c, err := config.Load(path, func(k string) string {
		if k == "DOCTOR_TEST_TOKEN" {
			return "ghp_doctor_test_value_1234"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	o := proxy.Options{Config: c, CA: authority, Audit: audit.New(io.Discard, c.Secrets.RedactString)}
	if len(exposed) > 0 {
		o.Exposed = exposed[0]
	}
	srv := proxy.New(o)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.ListenAndServe(ctx, ln); close(done) }()
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return path, stop
}

func statuses(checks []check) string {
	var b strings.Builder
	for _, c := range checks {
		fmt.Fprintf(&b, "%s=%s ", c.Name, c.Status)
	}
	return strings.TrimSpace(b.String())
}

func TestDoctor(t *testing.T) {
	path, stop := doctorSetup(t)
	if got := statuses(doctor(path, "", 5*time.Second)); got != "config=ok ca=ok gateway=ok agent a=ok secret gh=ok" {
		t.Fatalf("healthy setup: %s", got)
	}
	tok := filepath.Join(filepath.Dir(path), "agents", "a.token")
	os.WriteFile(tok, []byte("wrong\n"), 0o600)
	checks := doctor(path, "a", 5*time.Second)
	if last := checks[len(checks)-1]; last.Status != "fail" || !strings.Contains(last.Detail, "refused this agent's token") {
		t.Fatalf("wrong token: %+v", last)
	}
	os.WriteFile(tok, []byte("tok-a\n"), 0o600)
	if got := statuses(doctor(path, "nobody", 5*time.Second)); !strings.HasSuffix(got, "agent nobody=fail") {
		t.Fatalf("unknown agent: %s", got)
	}
	stop()
	if got := statuses(doctor(path, "", time.Second)); got != "config=ok ca=ok gateway=fail" {
		t.Fatalf("gateway down: %s", got)
	}
	c, err := config.LoadAgentSide(path, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		t.Fatal(err)
	}
	other := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello") }), ReadHeaderTimeout: time.Second}
	defer other.Close()
	go func() { _ = other.Serve(ln) }()
	checks = doctor(path, "", time.Second)
	if last := checks[len(checks)-1]; last.Name != "gateway" || last.Status != "fail" || !strings.Contains(last.Detail, "not KryptCode") {
		t.Fatalf("another program on the port: %+v", last)
	}
	if got := statuses(doctor(filepath.Join(t.TempDir(), "none.yaml"), "", time.Second)); got != "config=fail" {
		t.Fatalf("no config: %s", got)
	}
}

func TestHelpAndTypos(t *testing.T) {
	if code := runMain("check", []string{"--help"}); code != 0 {
		t.Fatalf("check --help exit %d", code)
	}
	if code := runMain("help", []string{"login"}); code != 0 {
		t.Fatalf("help login exit %d", code)
	}
	for _, a := range [][]string{{"help", "help"}, {"help", "--help"}, {"help", "-h"}, {"--help", "--help"}, {"-h", "-h"}, {"help", "version"}, {"version", "--help"}} {
		if code := runMain(a[0], a[1:]); code != 0 {
			t.Fatalf("%q exit %d", a, code)
		}
	}
	if code := runMain("help", []string{"chek"}); code != 2 {
		t.Fatalf("help for an unknown command exit %d", code)
	}
	if code := runMain("check", []string{"--no-such-flag"}); code != 2 {
		t.Fatalf("bad flag exit %d", code)
	}
	if code := runMain("chek", nil); code != 2 {
		t.Fatalf("unknown command exit %d", code)
	}
	for in, want := range map[string]string{"chek": "check", "doctr": "doctor", "loign": "login", "zzzzzz": ""} {
		if got := suggest(in); got != want {
			t.Errorf("suggest(%q) = %q, want %q", in, got, want)
		}
	}
}
