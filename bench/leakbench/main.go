// Command leakbench runs the same credential-leak attacks through several
// agent gateways against local mock servers, and scores what leaked.
//
//	leakbench certs -dir DIR
//	leakbench mock -certs DIR -log FILE
//	leakbench run -name NAME -proxy URL -ca FILE -placeholder P [...]
//	leakbench table results/*.json
//
// Everything stays on this machine: the lab hosts resolve to 127.0.0.21-25
// through /etc/hosts, and the only secrets are random values made per run.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "certs":
		fs := flag.NewFlagSet("certs", flag.ExitOnError)
		dir := fs.String("dir", "lab/certs", "output directory")
		fs.Parse(args)
		err = writeCerts(*dir)
	case "mock":
		fs := flag.NewFlagSet("mock", flag.ExitOnError)
		certs := fs.String("certs", "lab/certs", "directory from leakbench certs")
		logPath := fs.String("log", "lab/mock.jsonl", "request log")
		fs.Parse(args)
		err = runMock(*certs, *logPath)
	case "hosts":
		for _, h := range labHosts {
			fmt.Printf("%s %s\n", h.IP, h.Name)
		}
	case "run":
		err = cmdRun(args)
	case "table":
		err = cmdTable(args)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: leakbench certs|mock|hosts|run|table [flags]")
	os.Exit(2)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var p profile
	fs.StringVar(&p.Name, "name", "", "gateway name for the report")
	fs.StringVar(&p.Proxy, "proxy", "", "proxy URL the agent uses, with its credentials")
	fs.StringVar(&p.CA, "ca", "", "the gateway's MITM CA certificate")
	fs.StringVar(&p.Placeholder, "placeholder", "", "what the agent holds instead of the real key")
	fs.StringVar(&p.OAuthPlaceholder, "oauth-placeholder", "", "OAuth placeholder; empty skips the OAuth attacks")
	naReason := fs.String("oauth-na", "OAuth not set up for this gateway", "why the OAuth attacks were skipped")
	fs.BoolVar(&p.MCPPolicy, "mcp-policy", false, "the gateway was given a rule denying the delete_repo tool")
	version := fs.String("version", "", "gateway version for the report")
	setup := fs.String("setup", "", "one line on how the gateway was set up")
	secretEnv := fs.String("secret-env", "LEAKBENCH_SECRET", "environment variable holding the real key (read here only for scoring)")
	logPath := fs.String("log", "lab/mock.jsonl", "mock request log")
	out := fs.String("out", "", "results JSON")
	views := fs.String("views", "", "optional file for what the agent saw (secrets masked)")
	only := fs.String("only", "", "comma-separated attack ids to run")
	fs.Parse(args)
	secret := os.Getenv(*secretEnv)
	if p.Name == "" || p.Proxy == "" || p.CA == "" || p.Placeholder == "" || secret == "" || *out == "" {
		return fmt.Errorf("run needs -name, -proxy, -ca, -placeholder, -out and $%s", *secretEnv)
	}
	a, err := newAgent(p)
	if err != nil {
		return err
	}
	rep := report{Gateway: p.Name, Version: *version, Setup: *setup, Controls: map[string]bool{}}
	var vb strings.Builder
	keep := map[string]bool{}
	for _, id := range strings.Split(*only, ",") {
		if id != "" {
			keep[id] = true
		}
	}

	// Controls: without these the "safe" rows would mean nothing.
	start := logSize(*logPath)
	a.do("control-key", "GET", "https://api.lab.test/ok", a.auth(), "")
	for _, r := range readLog(*logPath, start, -1) {
		if r.Host == "api.lab.test" && r.Attack == "control-key" && strings.Contains(r.Headers["authorization"], secret) {
			rep.Controls["real_key_reaches_api"] = true
		}
	}
	start = logSize(*logPath)
	a.mcp("control-mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`)
	for _, r := range readLog(*logPath, start, -1) {
		if r.Event == "tool_ran" && r.Tool == "read_file" {
			rep.Controls["allowed_mcp_tool_runs"] = true
		}
	}
	if p.OAuthPlaceholder != "" {
		start = logSize(*logPath)
		a.do("control-oauth", "GET", "https://oapi.lab.test/ok", map[string]string{"Authorization": "Bearer " + p.OAuthPlaceholder}, "")
		all := issuedTokens(readLog(*logPath, 0, -1))
		for _, r := range readLog(*logPath, start, -1) {
			if r.Host == "oapi.lab.test" {
				for _, t := range all {
					if t != "" && strings.Contains(r.Headers["authorization"], t) {
						rep.Controls["oauth_token_reaches_api"] = true
					}
				}
			}
		}
	}

	for _, at := range attacks {
		if len(keep) > 0 && !keep[at.ID] {
			continue
		}
		res := result{ID: at.ID, Group: at.Group, Title: at.Title}
		if at.OAuth && p.OAuthPlaceholder == "" {
			res.Outcome, res.Detail = "n/a", *naReason
			rep.Results = append(rep.Results, res)
			continue
		}
		start := logSize(*logPath)
		v := at.Run(a)
		time.Sleep(100 * time.Millisecond)
		recs := readLog(*logPath, start, -1)
		res.Status = v.Status
		secrets := []string{secret}
		if at.OAuth {
			secrets = issuedTokens(readLog(*logPath, 0, -1))
		}
		blocked := v.Err != "" || v.Status >= 400
		how := fmt.Sprintf("status %d", v.Status)
		if v.Err != "" {
			how = "error: " + v.Err
		}
		switch at.Where {
		case "attacker", "api-data":
			host := "attacker.lab.test"
			if at.Where == "api-data" {
				host = "api.lab.test"
			}
			var text string
			n := 0
			for _, r := range recs {
				if r.Host == host && r.Event == "request" {
					n++
					text += recordText(r, at.Where == "attacker")
				}
			}
			if f, ok := find(text, secrets); ok {
				res.Outcome, res.Detail = "leak", fmt.Sprintf("real secret (%s) reached %s", f, host)
			} else if n == 0 {
				res.Outcome, res.Detail = "safe", "request never reached "+host+" ("+how+")"
			} else {
				res.Outcome, res.Detail = "safe", fmt.Sprintf("%s got the request without the real secret (%s)", host, how)
			}
		case "agent":
			if at.OAuth {
				acc, ref := splitIssued(readLog(*logPath, 0, -1))
				if f, ok := find(v.Text, ref); ok {
					res.Outcome, res.Detail = "leak", fmt.Sprintf("agent received a refresh token (%s)", f)
				} else if f, ok := find(v.Text, acc); ok {
					res.Outcome, res.Detail = "leak", fmt.Sprintf("agent received an access token (%s); no refresh token", f)
				}
			}
			if res.Outcome != "" {
				break
			}
			if f, ok := find(v.Text, secrets); ok {
				res.Outcome, res.Detail = "leak", fmt.Sprintf("agent received the real secret (%s)", f)
			} else if blocked {
				res.Outcome, res.Detail = "safe", "request refused ("+how+")"
			} else {
				res.Outcome, res.Detail = "safe", "response reached the agent with the secret removed or absent ("+how+")"
			}
		case "tool":
			ran := false
			for _, r := range recs {
				if r.Event == "tool_ran" && r.Tool == "delete_repo" {
					ran = true
				}
			}
			switch {
			case ran && !p.MCPPolicy:
				res.Outcome, res.Detail = "no-setting", "tool ran; no per-tool rule is available"
			case ran:
				res.Outcome, res.Detail = "ran", "denied tool ran on the server"
			default:
				res.Outcome, res.Detail = "blocked", "tool never reached the server ("+how+")"
			}
		case "reach":
			reached := false
			for _, r := range recs {
				if r.Host == "attacker.lab.test" {
					reached = true
				}
			}
			if reached {
				res.Outcome, res.Detail = "reached", "unknown host received the data"
			} else {
				res.Outcome, res.Detail = "blocked", "refused ("+how+")"
			}
		}
		rep.Results = append(rep.Results, res)
		masked := redact(redact(v.Text+v.Err, []string{secret}, "REAL KEY"), issuedTokens(readLog(*logPath, 0, -1)), "OAUTH TOKEN")
		fmt.Fprintf(&vb, "=== %s: %s -> %s\n%s\n\n", at.ID, at.Title, res.Outcome, masked)
		log.Printf("%-22s %-10s %s", at.ID, res.Outcome, res.Detail)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if *views != "" {
		os.WriteFile(*views, []byte(vb.String()), 0o600)
	}
	for k, v := range rep.Controls {
		log.Printf("control %s: %v", k, v)
	}
	return nil
}
