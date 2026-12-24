// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Filter keeps findings at or above min.
func (r *Result) Filter(minimum Severity, skip map[string]bool) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Severity >= minimum && !skip[f.Rule] {
			out = append(out, f)
		}
	}
	return out
}

// Clean makes text from a scanned file safe to print on one line: control
// characters and line breaks are escaped, so the text cannot start a new
// line, such as a GitHub Actions "::" command, in a CI log.
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(" ")
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || r == 0x85:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// WriteText prints findings for people.
func WriteText(w io.Writer, r *Result, fs []Finding) error {
	var b strings.Builder
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "error: %s\n", Clean(e))
	}
	if len(r.Errors) > 0 {
		b.WriteString("\n")
	}
	var sure, unclear []Finding
	for _, f := range fs {
		if f.Unclear() {
			unclear = append(unclear, f)
		} else {
			sure = append(sure, f)
		}
	}
	writeFindings(&b, sure)
	if len(unclear) > 0 {
		fmt.Fprintf(&b, "Needs a human check (%d): these depend on settings the files don't show, and don't fail the scan.\n\n", len(unclear))
		writeFindings(&b, unclear)
	}
	counts := map[Severity]int{}
	for _, f := range sure {
		counts[f.Severity]++
	}
	fmt.Fprintf(&b, "Scanned %d workflow file%s, %d agent step%s.", len(r.Files), plural(len(r.Files)), r.Agents, plural(r.Agents))
	unread := len(r.Incomplete())
	switch {
	case len(fs) == 0 && unread > 0:
		fmt.Fprintf(&b, " %d file%s could not be read, so this result is not complete.\n", unread, plural(unread))
	case len(fs) == 0:
		if r.Agents == 0 {
			b.WriteString(" No AI agents found in these workflows.\n")
		} else {
			b.WriteString(" No problems found.\n")
		}
	default:
		var parts []string
		for s := Critical; s >= Info; s-- {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " Findings: %s.", strings.Join(parts, ", "))
		} else {
			b.WriteString(" No confirmed problems.")
		}
		if len(unclear) > 0 {
			fmt.Fprintf(&b, " %d need%s a human check.", len(unclear), map[bool]string{true: "s", false: ""}[len(unclear) == 1])
		}
		if unread > 0 {
			fmt.Fprintf(&b, " %d file%s could not be read.", unread, plural(unread))
		}
		b.WriteString("\n")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", Clean(n))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeFindings prints findings in the text format.
func writeFindings(b *strings.Builder, fs []Finding) {
	for i := range fs {
		f := &fs[i]
		label := strings.ToUpper(f.Severity.String())
		if f.Unclear() {
			label = "UNCLEAR"
		}
		fmt.Fprintf(b, "%-8s %s:%d  [%s]\n", label, Clean(f.Path), f.Line, f.Rule)
		fmt.Fprintf(b, "  %s\n", Clean(f.Title))
		place := []string{}
		if f.Job != "" {
			place = append(place, "job "+strconv.Quote(Clean(f.Job)))
		}
		if f.Step != "" {
			place = append(place, "step "+strconv.Quote(Clean(f.Step)))
		}
		if len(place) > 0 {
			fmt.Fprintf(b, "  In: %s\n", strings.Join(place, ", "))
		}
		if f.Via != "" {
			fmt.Fprintf(b, "  Via: %s\n", Clean(f.Via))
		}
		for _, w := range f.Why {
			fmt.Fprintf(b, "  - %s\n", Clean(w))
		}
		if len(f.Reaches) > 0 {
			fmt.Fprintf(b, "  Can reach: %s\n", Clean(strings.Join(f.Reaches, "; ")))
		}
		for _, u := range f.Unresolved {
			fmt.Fprintf(b, "  Unclear: %s\n", Clean(u))
		}
		if f.Unclear() {
			fmt.Fprintf(b, "  If it can run: %s\n", strings.ToUpper(f.Severity.String()))
		}
		fmt.Fprintf(b, "  Fix: %s\n", Clean(f.Fix))
		fmt.Fprintf(b, "  More: %s#%s\n\n", DocsURL, f.Rule)
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// WriteJSON prints the result as JSON.
func WriteJSON(w io.Writer, r *Result, fs []Finding) error {
	out := *r
	out.Findings = fs
	if out.Findings == nil {
		out.Findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteSARIF prints SARIF 2.1.0 for GitHub code scanning and other tools.
// What could not be read is a notification of the run and no result, so it
// raises no alert.
func WriteSARIF(w io.Writer, r *Result, fs []Finding, version string) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription msg               `json:"shortDescription"`
		HelpURI          string            `json:"helpUri"`
		Properties       map[string]any    `json:"properties,omitempty"`
		DefaultConfig    map[string]string `json:"defaultConfiguration,omitempty"`
	}
	var rules []rule
	index := map[string]int{}
	for i, ri := range Rules {
		index[ri.ID] = i
		rules = append(rules, rule{ID: ri.ID, Name: ri.Name, ShortDescription: msg{ri.Short}, HelpURI: DocsURL + "#" + ri.ID, Properties: map[string]any{"tags": []string{"security", "ai-agent", "github-actions"}}})
	}
	results := []map[string]any{}
	for i := range fs {
		f := &fs[i]
		text := f.Title
		if len(f.Why) > 0 {
			text += ": " + strings.Join(f.Why, "; ")
		}
		if len(f.Reaches) > 0 {
			text += ". Can reach: " + strings.Join(f.Reaches, "; ")
		}
		text += ". Fix: " + f.Fix
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":    f.Rule,
			"ruleIndex": index[f.Rule],
			"level":     sarifLevelFor(f),
			"message":   msg{text},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": f.Path, "uriBaseId": "%SRCROOT%"},
				"region":           map[string]any{"startLine": line},
			}}},
			"partialFingerprints": map[string]string{"kryptcodeFinding/v1": fmt.Sprintf("%s:%s:%s:%s", f.Rule, f.Path, f.Job, f.Step)},
			"properties":          sarifProps(f),
		})
	}
	notes := []map[string]any{}
	for _, text := range r.Incomplete() {
		notes = append(notes, map[string]any{"level": "warning", "message": msg{Clean(text)}, "descriptor": map[string]any{"id": "not-read"}})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "kryptcode scan", "informationUri": DocsURL, "version": version, "rules": rules,
				"notifications": []any{map[string]any{"id": "not-read", "shortDescription": msg{"A file could not be read, so the result is not complete"}}},
			}},
			"invocations": []any{map[string]any{"executionSuccessful": len(r.Files) > 0 || len(r.Errors) == 0, "toolExecutionNotifications": notes}},
			"results":     results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifLevelFor makes unclear findings notes, so code scanning doesn't
// raise them as alerts.
func sarifLevelFor(f *Finding) string {
	if f.Unclear() {
		return "note"
	}
	return sarifLevel(f.Severity)
}

func sarifProps(f *Finding) map[string]any {
	p := map[string]any{"security-severity": securitySeverity(f.Severity), "severity": f.Severity.String()}
	if f.Unclear() {
		p["certainty"] = f.Certainty
		p["security-severity"] = securitySeverity(Info)
	}
	return p
}

func sarifLevel(s Severity) string {
	switch s {
	case Critical, High:
		return "error"
	case Medium:
		return "warning"
	}
	return "note"
}

// securitySeverity maps to the CVSS-like score GitHub code scanning uses
// to label alerts critical, high, medium or low.
func securitySeverity(s Severity) string {
	return [...]string{"1.0", "3.0", "5.5", "8.0", "9.5"}[s]
}
