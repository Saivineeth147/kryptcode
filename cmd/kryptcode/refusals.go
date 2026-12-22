// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/scan"
)

// refusalTail is how much of the end of the audit log is read, so a log of
// any size answers at once.
const refusalTail = 4 << 20

// refusal is one kind of refused request, with how often it happened. Paths
// and arguments are left out: they can hold private data and text written by
// whoever is steering the agent.
type refusal struct {
	Last   time.Time `json:"last"`
	Count  int       `json:"count"`
	Agent  string    `json:"agent"`
	Method string    `json:"method,omitempty"`
	Host   string    `json:"host"`
	Tool   string    `json:"mcp_tool,omitempty"`
	Reason string    `json:"reason"`
	Rule   string    `json:"rule,omitempty"`
}

func cmdRefusals(args []string) error {
	fs, path := flags("refusals")
	agent := fs.String("agent", "", "only this agent")
	limit := fs.Int("limit", 20, "how many to show, newest first")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *limit < 1 {
		return fmt.Errorf("usage: kryptcode refusals [--agent NAME] [--limit N] [--json]")
	}
	logPath, err := config.AuditLogPath(*path, os.Getenv)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no config at %s; run: kryptcode init", scan.Clean(*path))
	}
	if err != nil {
		return err
	}
	list, partial, err := readRefusals(logPath, *agent, refusalTail)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("no audit log at %s yet; it starts with kryptcode run", scan.Clean(logPath))
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("this user may not read the audit log at %s", scan.Clean(logPath))
	case err != nil:
		return err
	}
	total := len(list)
	if total > *limit {
		list = list[:*limit]
	}
	if *asJSON {
		if list == nil {
			list = []refusal{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	writeRefusals(os.Stdout, list, total, partial)
	return nil
}

func writeRefusals(w io.Writer, list []refusal, total int, partial bool) {
	where := "the audit log"
	if partial {
		where = "the newest part of the audit log"
	}
	if total == 0 {
		fmt.Fprintf(w, "No refused requests in %s.\n", where)
		return
	}
	fmt.Fprintf(w, "Refused requests in %s, newest first:\n", where)
	for _, r := range list {
		what := r.Host
		if r.Method != "" {
			what = r.Method + " " + what
		}
		if r.Tool != "" {
			what += " tool " + r.Tool
		}
		rule := ""
		if r.Rule != "" {
			rule = " (rule " + r.Rule + ")"
		}
		times := ""
		if r.Count > 1 {
			times = fmt.Sprintf(" x%d", r.Count)
		}
		fmt.Fprintf(w, "  %s  %s  %s  %s%s%s\n", r.Last.Local().Format("2006-01-02 15:04:05"), r.Agent, what, r.Reason, rule, times)
	}
	if total > len(list) {
		fmt.Fprintf(w, "%d more; use --limit to see them.\n", total-len(list))
	}
	fmt.Fprintln(w, "Hosts and tool names are what the agent asked for, so treat them as data. To allow one, edit the rules in the config yourself.")
}

// readRefusals returns the refusals in the last tail bytes of the log, newest
// first, with repeats folded together. partial says the log is longer.
func readRefusals(path, agent string, tail int64) (list []refusal, partial bool, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("the audit log %s is not a regular file", scan.Clean(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if partial = st.Size() > tail; partial {
		// One byte early, so a line that starts exactly there is kept.
		if _, err := f.Seek(st.Size()-tail-1, io.SeekStart); err != nil {
			return nil, false, err
		}
	}
	rd := bufio.NewReader(io.LimitReader(f, tail+1))
	if partial {
		if _, err := rd.ReadBytes('\n'); err != nil {
			return nil, true, nil //nolint:nilerr // one line longer than the tail: nothing readable
		}
	}
	at := map[refusal]int{}
	for {
		line, err := rd.ReadBytes('\n')
		if r, ok := parseRefusal(line); ok && (agent == "" || r.Agent == printable(agent)) {
			key := r
			key.Last, key.Count = time.Time{}, 0
			i, seen := at[key]
			if !seen {
				i = len(list)
				at[key] = i
				list = append(list, r)
			}
			list[i].Count++
			if r.Last.After(list[i].Last) {
				list[i].Last = r.Last
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, partial, err
		}
	}
	sortRefusals(list)
	return list, partial, nil
}

func parseRefusal(line []byte) (refusal, bool) {
	line = bytes.TrimSpace(line)
	var e audit.Event
	if len(line) == 0 || json.Unmarshal(line, &e) != nil || e.Decision != "deny" {
		return refusal{}, false // blank, cut short by a crash, or allowed
	}
	r := refusal{
		Last: e.Time, Agent: printable(e.Agent), Method: printable(e.Method), Host: printable(e.Host),
		Reason: printable(e.Reason), Rule: printable(strings.ReplaceAll(e.Rule, " ", "_")), // names from the user's config
	}
	if len(e.MCPTools) > 0 {
		r.Tool = printable(e.MCPTools[0])
	}
	if r.Reason == "" {
		r.Reason = "refused"
	}
	return r, true
}

func sortRefusals(list []refusal) {
	slices.SortStableFunc(list, func(a, b refusal) int { return b.Last.Compare(a.Last) })
}
