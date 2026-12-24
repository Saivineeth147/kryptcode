// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/lock"
	"github.com/Saivineeth147/kryptcode/internal/proxy"
)

// check is one line of doctor output.
type check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn or fail
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

func cmdDoctor(args []string) error {
	fs, path := flags("doctor")
	agent := fs.String("agent", "", "agent to check (default: every agent in the config)")
	asJSON := fs.Bool("json", false, "print the results as JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "how long to wait for the gateway")
	if err := parse(fs, args); err != nil {
		return err
	}
	checks := doctor(*path, *agent, *timeout)
	failed := false
	for _, c := range checks {
		failed = failed || c.Status == "fail"
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(checks); err != nil {
			return err
		}
	} else {
		mark := map[string]string{"ok": "ok  ", "warn": "warn", "fail": "FAIL"}
		for _, c := range checks {
			fmt.Printf("[%s] %s: %s\n", mark[c.Status], c.Name, c.Detail)
			if c.Fix != "" {
				fmt.Printf("       fix: %s\n", c.Fix)
			}
		}
		if failed {
			fmt.Println("\nSome checks failed. Troubleshooting: https://kryptcode.com/docs/troubleshooting")
		} else {
			fmt.Println("\nAll checks passed.")
		}
	}
	if failed {
		return exitError(1)
	}
	return nil
}

func doctor(path, only string, timeout time.Duration) []check {
	var out []check
	add := func(name, status, detail, fix string) { out = append(out, check{name, status, detail, fix}) }

	c, err := readConfig(path, config.Options{AgentSide: true})
	if err != nil {
		switch {
		case lock.Inside():
			add("config", "fail", missingConfig(path).Error(), "")
		case configGone(path, err):
			add("config", "fail", "no config at "+path, "kryptcode init")
		default:
			add("config", "fail", err.Error(), "kryptcode check")
		}
		return out
	}
	add("config", "ok", fmt.Sprintf("%s (%d secrets, %d agents)", path, c.Secrets.Len(), len(c.Agents)), "")
	for _, w := range c.Warnings {
		add("config", "warn", w, "")
	}

	dir := filepath.Dir(c.Path)
	pool, caErr := caPool(ca.CertPath(dir))
	switch {
	case caErr != nil:
		add("ca", "fail", caErr.Error(), "kryptcode init")
	default:
		add("ca", "ok", ca.CertPath(dir), "")
		if c, err := ca.Load(dir); err == nil {
			if soon := ca.ExpiresSoon(c.Cert, time.Now()); soon != "" {
				add("ca", "warn", soon, "")
			}
		}
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(ca.KeyPath(dir)); err == nil && fi.Mode().Perm()&0o077 != 0 {
			add("ca key", "fail", fmt.Sprintf("%s is readable by other users (%v)", ca.KeyPath(dir), fi.Mode().Perm()), "chmod 600 "+ca.KeyPath(dir))
		}
	}

	if ca.NoSystemRoots() {
		add("system", "warn", noRoots, "")
	}
	hc := &http.Client{Timeout: timeout}
	addr := dialAddr(c.Listen)
	resp, err := getCtx(hc, "http://"+addr+"/__kryptcode/health")
	if err != nil {
		add("gateway", "fail", "nothing answers at "+addr, "start it in another terminal: kryptcode run")
		return out
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"ok":true}` {
		add("gateway", "fail", fmt.Sprintf("the program at %s is not KryptCode (it answered %s)", addr, resp.Status), "stop it, or set another port under listen: in the config")
		return out
	}
	add("gateway", "ok", "running at "+addr, "")
	if caErr != nil {
		return out
	}

	names := []string{only}
	if only == "" {
		names = names[:0]
		for n := range c.Agents {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) == 0 {
			names = []string{"unknown"}
		}
	}
	seen := map[string]bool{}
	for _, name := range names {
		chk, rep := doctorAgent(c, name, pool, timeout)
		out = append(out, chk)
		if rep == nil {
			continue
		}
		for _, s := range rep.Secrets {
			if seen[s.Name] {
				continue
			}
			seen[s.Name] = true
			out = append(out, secretCheck(c, s))
		}
	}
	return out
}

func secretCheck(c *config.Config, s proxy.DoctorSecret) check {
	label := "secret " + s.Name
	where := fmt.Sprintf("agents send %s; KryptCode sends the real value only to %s", s.Placeholder, strings.Join(s.Hosts, ", "))
	switch {
	case s.OAuth:
		if _, err := os.Stat(filepath.Join(grantsDir(c), s.Name+".json")); err != nil {
			return check{label, "fail", "not signed in", "kryptcode login " + s.Name}
		}
		return check{label, "ok", "signed in; " + where, ""}
	case s.Loaded:
		return check{label, "ok", where, ""}
	}
	return check{label, "fail", "the running gateway has no value for it", "set it in the shell that runs kryptcode run, then restart"}
}

// doctorAgent sends one request through the gateway as the agent, to a name
// the gateway answers itself, and reports what the gateway says.
func doctorAgent(c *config.Config, name string, pool *x509.CertPool, timeout time.Duration) (check, *proxy.DoctorReport) {
	label := "agent " + name
	env, err := agentEnv(c, name)
	if err != nil {
		return check{label, "fail", err.Error(), ""}, nil
	}
	pu, err := url.Parse(env["HTTPS_PROXY"])
	if err != nil {
		return check{label, "fail", err.Error(), ""}, nil
	}
	rep, err := askGateway(pu, pool, timeout)
	switch {
	case err == nil:
	case errors.Is(err, errTokenRefused):
		return check{label, "fail", "the gateway refused this agent's token", "restart kryptcode run after changing agents or tokens"}, nil
	case errors.Is(err, errCheckRefused):
		return check{label, "fail", "the gateway refused the check; it may be an older version", "restart kryptcode run with this version"}, nil
	case errors.Is(err, errOtherCA):
		return check{label, "fail", "the gateway's certificate is not from the CA in " + filepath.Dir(c.Path), "restart kryptcode run with this config"}, nil
	case errors.Is(err, errBadAnswer):
		return check{label, "fail", err.Error(), "restart kryptcode run with this version"}, nil
	default:
		return check{label, "fail", err.Error(), ""}, nil
	}
	names := make([]string, 0, len(rep.Secrets))
	for _, s := range rep.Secrets {
		names = append(names, s.Name)
	}
	detail := "token accepted, TLS through the KryptCode CA works"
	if len(names) > 0 {
		detail += "; may use " + strings.Join(names, ", ")
	}
	return check{label, "ok", detail, ""}, rep
}

// Why askGateway got no report.
var (
	errTokenRefused = errors.New("the gateway refused the token")
	errCheckRefused = errors.New("the gateway refused the check")
	errOtherCA      = errors.New("the certificate is not from the expected CA")
	errBadAnswer    = errors.New("the gateway gave an unexpected answer")
)

// askGateway sends one request through the proxy at pu, to a name KryptCode
// answers itself, and returns the report. Only a gateway holding the key of
// a CA in pool can answer it.
func askGateway(pu *url.URL, pool *x509.CertPool, timeout time.Duration) (*proxy.DoctorReport, error) {
	return askGatewayFor[proxy.DoctorReport]("/", pu, pool, timeout)
}

func askGatewayFor[T any](path string, pu *url.URL, pool *x509.CertPool, timeout time.Duration) (*T, error) {
	hc := &http.Client{Timeout: timeout, Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}
	resp, err := getCtx(hc, "https://"+proxy.DoctorHost+path)
	if err != nil {
		var ua x509.UnknownAuthorityError
		switch {
		case errors.As(err, &ua):
			return nil, errOtherCA
		case strings.Contains(err.Error(), http.StatusText(http.StatusProxyAuthRequired)):
			return nil, errTokenRefused
		case strings.Contains(err.Error(), http.StatusText(http.StatusForbidden)):
			return nil, errCheckRefused
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%w: %s: %s", errBadAnswer, resp.Status, b)
	}
	var rep T
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rep); err != nil {
		return nil, fmt.Errorf("%w: %w", errBadAnswer, err)
	}
	return &rep, nil
}

func getCtx(hc *http.Client, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	return hc.Do(req)
}

func caPool(certPath string) (*x509.CertPool, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("no CA at %s", certPath)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s is not a PEM certificate", certPath)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certPath, err)
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("the CA in %s expired on %s", certPath, cert.NotAfter.Format("2006-01-02"))
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}
