// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/scan"
)

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: text, json or sarif")
	failOn := fs.String("fail-on", "medium", "exit 1 if any finding is at least this severity (info, low, medium, high, critical) or none")
	minSev := fs.String("min-severity", "low", "hide findings below this severity")
	ignore := fs.String("ignore", "", "comma-separated rule ids to skip")
	complete := fs.Bool("fail-on-incomplete", false, "exit 2 if a file could not be read and nothing reached --fail-on")
	list := fs.Bool("list-rules", false, "print the rules and exit")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprint(out, "Usage: kryptcode scan [flags] [PATH ...]\n\n"+
			"Check GitHub Actions workflows for places where outsiders can steer an AI agent\n"+
			"that holds secrets. PATH is a repository checkout (default .) or workflow files.\n"+
			"Nothing is sent anywhere; the scan reads local files only.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprint(out, "\nExit status: 0 when nothing reaches --fail-on, 1 when something does, 2 on errors.\n"+
			"Files that could not be read are named, and change the exit status only with --fail-on-incomplete.\n"+
			"Findings marked unclear depend on settings the files don't show (an environment's reviewers,\n"+
			"a repository variable); they are listed apart, filtered by --min-severity like the rest,\n"+
			"and never change the exit status.\n\n"+
			"Examples:\n  kryptcode scan\n  kryptcode scan --format sarif > kryptcode.sarif\n  kryptcode scan --fail-on high .github/workflows/claude.yml\n")
	}
	// Flags may come after paths: kryptcode scan . --format json
	var paths []string
	rest := args
	for {
		if err := parse(fs, rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		paths = append(paths, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if *list {
		for _, r := range scan.Rules {
			fmt.Printf("%-28s %s\n", r.ID, r.Short)
		}
		return nil
	}
	minimum, err := scan.ParseSeverity(*minSev)
	if err != nil {
		return usageErr(err)
	}
	failAt := scan.Critical + 1
	if !strings.EqualFold(*failOn, "none") {
		if failAt, err = scan.ParseSeverity(*failOn); err != nil {
			return usageErr(err)
		}
	}
	skip := map[string]bool{}
	known := map[string]bool{}
	for _, r := range scan.Rules {
		known[r.ID] = true
	}
	for _, id := range strings.Split(*ignore, ",") {
		if id = strings.TrimSpace(id); id != "" {
			if !known[id] {
				return usageErr(fmt.Errorf("unknown rule %q (see kryptcode scan --list-rules)", id))
			}
			skip[id] = true
		}
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return usageErr(fmt.Errorf("unknown format %q (use text, json or sarif)", *format))
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}

	res, err := scanPaths(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kryptcode:", err)
		return exitError(2) // 1 means findings; a broken scan must not look like one
	}
	shown := res.Filter(minimum, skip)
	switch *format {
	case "json":
		err = scan.WriteJSON(os.Stdout, res, shown)
	case "sarif":
		err = scan.WriteSARIF(os.Stdout, res, shown, versionString())
	default:
		err = scan.WriteText(os.Stdout, res, shown)
	}
	if err != nil {
		return err
	}
	if *format != "text" {
		for _, e := range res.Errors {
			fmt.Fprintln(os.Stderr, "kryptcode: error:", scan.Clean(e))
		}
		if n := len(res.Incomplete()); n > 0 {
			fmt.Fprintf(os.Stderr, "kryptcode: warning: the scan is not complete, files that could not be read: %d (the output names them)\n", n)
		}
	}
	for _, f := range shown {
		if f.Severity >= failAt && !f.Unclear() {
			return exitError(1)
		}
	}
	if len(res.Errors) > 0 && len(res.Files) == 0 || *complete && len(res.Incomplete()) > 0 {
		return exitError(2)
	}
	return nil
}

func usageErr(err error) error {
	fmt.Fprintln(os.Stderr, "kryptcode scan:", err)
	return exitError(2)
}

// scanPaths scans directories as repositories and groups loose files.
func scanPaths(paths []string) (*scan.Result, error) {
	var total *scan.Result
	var files []string
	merge := func(r *scan.Result) {
		if total == nil {
			total = r
			return
		}
		total.Files = append(total.Files, r.Files...)
		total.Agents += r.Agents
		total.Findings = append(total.Findings, r.Findings...)
		total.Notes = append(total.Notes, r.Notes...)
		total.Errors = append(total.Errors, r.Errors...)
		total.Generated = append(total.Generated, r.Generated...)
		total.NotRead = append(total.NotRead, r.NotRead...)
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			r, err := scan.Repo(p)
			if err != nil {
				return nil, err
			}
			merge(r)
		} else {
			files = append(files, p)
		}
	}
	if len(files) > 0 {
		r, err := scan.Files(scan.RootOf(files[0]), files)
		if err != nil {
			return nil, err
		}
		merge(r)
	}
	return total, nil
}
