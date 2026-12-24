// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/lock"
	"github.com/Saivineeth147/kryptcode/internal/proxy"
	"github.com/Saivineeth147/kryptcode/internal/scan"
)

// Session states. Only stateOn means the gateway itself confirmed it.
const (
	stateOn         = "on"         // KryptCode answered through this session's proxy
	stateOff        = "off"        // this session does not go through KryptCode
	stateDown       = "down"       // it should, but the gateway does not answer
	stateUnverified = "unverified" // it may, but that could not be confirmed
)

// sessionReport says whether the process that asked runs behind KryptCode.
type sessionReport struct {
	State    string   `json:"state"`
	Detail   string   `json:"detail"`
	Fix      string   `json:"fix,omitempty"`
	Agent    string   `json:"agent,omitempty"`
	Gateway  string   `json:"gateway,omitempty"`
	Locked   bool     `json:"locked"`            // started with exec --lock
	Secrets  []string `json:"secrets"`           // names of secrets this agent has placeholders for
	RealKeys []string `json:"real_looking_vars"` // names of variables that look like real credentials
	Warnings []string `json:"warnings"`
}

func cmdStatus(args []string) error {
	fs, path := flags("status")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "how long to wait for the gateway")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("usage: kryptcode status [--json]")
	}
	r := inspectSession(os.Environ(), filepath.Dir(*path), *timeout)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return err
		}
	} else {
		fmt.Print(statusText(&r, startHint(os.Getenv)))
	}
	if r.State != stateOn || len(r.RealKeys) > 0 || len(r.Warnings) > 0 {
		return exitError(1)
	}
	return nil
}

func statusText(r *sessionReport, start string) string {
	var b strings.Builder
	head := map[string]string{
		stateOn: "KryptCode: ON for this session", stateOff: "KryptCode: OFF for this session",
		stateDown: "KryptCode: NOT ANSWERING", stateUnverified: "KryptCode: NOT CONFIRMED for this session",
	}
	fmt.Fprintf(&b, "%s\n  %s\n", head[r.State], r.Detail)
	if len(r.Secrets) > 0 {
		fmt.Fprintf(&b, "  placeholders for: %s\n", strings.Join(r.Secrets, ", "))
	}
	if len(r.RealKeys) > 0 {
		fmt.Fprintf(&b, "  warning: %s\n", realKeysText(r.RealKeys, len(r.RealKeys)))
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "  warning: %s\n", w)
	}
	if r.Fix != "" {
		fmt.Fprintf(&b, "  fix: %s\n", r.Fix)
	}
	if r.State == stateOff {
		fmt.Fprintf(&b, "  To start a protected session, quit this one and run: %s\n", start)
	}
	if r.State == stateOn && r.Locked {
		b.WriteString("  The lock is on: nothing here reaches the network except through KryptCode\n")
	} else if r.State == stateOn {
		b.WriteString("  This covers programs that use the proxy settings. It is not a sandbox: https://kryptcode.com/docs/threat-model\n")
	}
	return b.String()
}

const notSetUp = "KryptCode is not set up here yet"

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func realKeysText(names []string, limit int) string {
	shown, more := names, ""
	if len(names) > limit {
		shown, more = names[:limit], fmt.Sprintf(" and %d more", len(names)-limit)
	}
	verb := " looks like a real credential"
	if len(names) > 1 {
		verb = " look like real credentials"
	}
	return strings.Join(shown, ", ") + more + verb + " in this session's environment"
}

// inspectSession decides from environ and one request through the proxy it
// names. It trusts only the CA in caDir, never a CA variable from environ,
// so another program on the proxy's port cannot pass for KryptCode.
func inspectSession(environ []string, caDir string, timeout time.Duration) sessionReport {
	env := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	r := sessionReport{Locked: lock.Inside(), Secrets: []string{}, RealKeys: []string{}, Warnings: []string{}}
	known := map[string]bool{}
	rep := r.checkProxies(env, caDir, timeout)
	if rep != nil {
		for _, s := range rep.Secrets {
			known[s.Placeholder] = true
			r.Secrets = append(r.Secrets, printable(s.Name))
			if !s.Loaded {
				r.Warnings = append(r.Warnings, "the gateway has no value for the secret "+printable(s.Name))
			}
		}
		r.checkBypass(env)
	}
	r.RealKeys = append(r.RealKeys, realKeyVars(environ, known)...)
	return r
}

// checkProxies fills in the state and returns the gateway's report when, and
// only when, every HTTPS proxy setting leads to it.
func (r *sessionReport) checkProxies(env map[string]string, caDir string, timeout time.Duration) *proxy.DoctorReport {
	values := distinct(env, "HTTPS_PROXY", "https_proxy")
	noProxy := splitNoProxy(env["NO_PROXY"] + "," + env["no_proxy"])
	switch {
	case len(values) == 0:
		r.State, r.Detail = stateOff, "HTTPS_PROXY is not set, so nothing here goes through KryptCode"
		if !fileExists(ca.CertPath(caDir)) {
			r.Detail, r.Fix = notSetUp, "kryptcode init"
		}
		return nil
	case slices.Contains(noProxy, "*"):
		r.State, r.Detail = stateOff, "NO_PROXY is *, which turns the proxy off for every host"
		r.Fix = "remove * from NO_PROXY"
		return nil
	}
	var rep *proxy.DoctorReport
	for _, v := range values {
		pu, err := url.Parse(v)
		if err != nil || pu.Scheme != "http" || pu.Host == "" {
			// Not printed: the value may hold a password.
			r.State, r.Detail = stateOff, "HTTPS_PROXY is set, but not to a KryptCode address"
			return nil
		}
		if !loopbackHost(pu.Hostname()) && env["KRYPTCODE_AGENT"] == "" {
			// Someone else's proxy: do not send it anything.
			r.State, r.Detail = stateOff, "HTTPS_PROXY points at another proxy, "+printable(pu.Host)
			return nil
		}
		r.Gateway = printable(pu.Host)
		pool, err := caPool(ca.CertPath(caDir))
		if err != nil && env["KRYPTCODE_AGENT"] == "" && !fileExists(ca.CertPath(caDir)) {
			r.State, r.Detail, r.Fix, r.Gateway = stateOff, notSetUp, "kryptcode init", ""
			return nil
		}
		if err != nil {
			r.State, r.Detail = stateUnverified, "cannot check the proxy at "+r.Gateway+": "+scan.Clean(err.Error())
			r.Fix = "set KRYPTCODE_CONFIG to the config that kryptcode run uses"
			return nil
		}
		if rep, err = askGateway(pu, pool, timeout); err != nil {
			r.probeFailed(err, env, caDir)
			return nil
		}
	}
	r.State, r.Agent = stateOn, printable(rep.Agent)
	r.Detail = fmt.Sprintf("the gateway at %s answered for agent %s", r.Gateway, r.Agent)
	return rep
}

func (r *sessionReport) probeFailed(err error, env map[string]string, caDir string) {
	var ne net.Error
	var op *net.OpError
	r.State = stateUnverified
	switch {
	case errors.Is(err, errTokenRefused):
		r.Detail = "the proxy at " + r.Gateway + " refused this session's token"
		r.Fix = "restart kryptcode run, then start the agent again with kryptcode exec"
	case errors.Is(err, errOtherCA):
		r.Detail = "the program at " + r.Gateway + " does not hold the KryptCode CA in " + scan.Clean(caDir)
		r.Fix = "if you use another config, set KRYPTCODE_CONFIG to it; if not, find out what is listening there"
	case errors.Is(err, errCheckRefused), errors.Is(err, errBadAnswer):
		r.Detail = "the proxy at " + r.Gateway + " did not answer like KryptCode; it may be an older version or another program"
		r.Fix = "restart kryptcode run with this version"
	case env["CODEX_SANDBOX_NETWORK_DISABLED"] != "":
		r.Detail = "the agent's sandbox gives this command no network, so it cannot reach the gateway to check"
		r.Fix = "run kryptcode status outside the sandbox"
	case errors.As(err, &op), errors.As(err, &ne) && ne.Timeout():
		r.State = stateDown
		r.Detail = "nothing answers at " + r.Gateway + ", so requests from this session fail"
		r.Fix = "start it in another terminal: kryptcode run"
	case env["KRYPTCODE_AGENT"] != "":
		// exec set the proxy, and something changed it since.
		r.Detail = "this command's proxy is " + r.Gateway + ", which is not KryptCode; the agent's sandbox may have put its own there"
		r.Fix = "for Muse Code, start it with --sandbox-network enabled; for another agent, look at its sandbox and proxy settings"
	default:
		r.Detail = "the program at " + r.Gateway + " did not answer like KryptCode"
		r.Fix = "run: kryptcode doctor"
	}
}

// checkBypass adds warnings for settings that send some traffic around a
// gateway that is otherwise in place.
func (r *sessionReport) checkBypass(env map[string]string) {
	main := distinct(env, "HTTPS_PROXY", "https_proxy")
	if len(distinct(env, "HTTP_PROXY", "http_proxy")) == 0 {
		r.Warnings = append(r.Warnings, "HTTP_PROXY is not set, so plain http requests skip KryptCode")
	}
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if env[k] != "" && !slices.Contains(main, env[k]) {
			r.Warnings = append(r.Warnings, k+" points somewhere other than HTTPS_PROXY, so some requests skip KryptCode")
		}
	}
	var hosts []string
	for _, h := range splitNoProxy(env["NO_PROXY"] + "," + env["no_proxy"]) {
		if !loopbackHost(strings.TrimPrefix(strings.TrimPrefix(h, "*"), ".")) && !slices.Contains(hosts, printable(h)) {
			hosts = append(hosts, printable(h))
		}
	}
	if len(hosts) > 0 {
		more := ""
		if len(hosts) > 8 {
			hosts, more = hosts[:8], fmt.Sprintf(" and %d more", len(hosts)-8)
		}
		r.Warnings = append(r.Warnings, "NO_PROXY lets requests to these skip KryptCode: "+strings.Join(hosts, ", ")+more)
	}
	var names []string
	for k, v := range env {
		if v != "" && bypassVars[strings.ToLower(k)] && !slices.Contains(main, v) {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	for _, k := range names {
		r.Warnings = append(r.Warnings, printable(k)+" could send some traffic around KryptCode")
	}
}

func distinct(env map[string]string, names ...string) []string {
	var out []string
	for _, n := range names {
		if v := env[n]; v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func splitNoProxy(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
}

func loopbackHost(h string) bool {
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	ip, n, err := net.ParseCIDR(h)
	if err != nil {
		return false
	}
	ones, bits := n.Mask.Size()
	return ip.IsLoopback() && (bits == 128 && ones == 128 || bits == 32 && ones >= 8)
}

// printable passes on a short plain name (a host, an agent, a tool) from
// outside KryptCode, and hides anything else whole. Such text is shown to
// people and read by agents, so it must not carry a sentence, a new line or a
// terminal escape. Hiding only the odd characters would leave the words.
func printable(s string) string {
	const limit = 100
	for _, c := range s {
		if c >= 0x80 || (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && !strings.ContainsRune("._-:/*[]?", c) {
			return "(not a plain name)"
		}
	}
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}

// startHint is the command that starts the agent that is asking, as far as
// its environment tells which one it is.
func startHint(getenv func(string) string) string {
	agent, bin := "NAME", "YOUR-AGENT"
	switch hostAgent(getenv) {
	case "claude":
		agent, bin = "claude-code", "claude"
	case "codex":
		agent, bin = "codex", "codex"
	case "grok":
		agent, bin = "grok", "grok"
	case "muse":
		agent, bin = "muse", "muse"
	case "copilot":
		agent, bin = "copilot", "copilot"
	}
	return startCommand(agent, bin)
}

// hostAgent tells which coding agent started this process, from variables
// each one sets for its hooks or shell commands. The order matters: Codex,
// Copilot, Grok and Muse also set Claude Code's plugin variables.
func hostAgent(getenv func(string) string) string {
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return getenv(n) != "" })
	}
	switch {
	case has("COPILOT_PLUGIN_ROOT", "COPILOT_HOOK_DIR"):
		return "copilot"
	case has("MUSE_PLUGIN_ID", "MUSE_PLUGIN_ROOT", "MUSE_SESSION_ID"):
		return "muse"
	case has("GROK_HOOK_EVENT", "GROK_PLUGIN_ROOT", "GROK_SESSION_ID"):
		return "grok"
	case has("CODEX_THREAD_ID", "CODEX_CI", "CODEX_SANDBOX", "PLUGIN_ROOT"):
		return "codex"
	case has("CLAUDECODE", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PROJECT_DIR"):
		return "claude"
	case has("COPILOT_CLI"):
		return "copilot"
	}
	return ""
}
