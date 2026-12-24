// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

// npm installs agents on Windows behind batch files, such as codex.cmd.
// Windows runs a batch file through cmd.exe, which reads the arguments by its
// own rules and not by those that os/exec quotes for: & | < > ^ and %NAME% in
// a prompt would change it, or run a part of it as a command. So the program
// behind npm's batch files is started without them, and any other batch file
// gets a command line made for cmd.exe, or none.

// agentCommand is exec.CommandContext for the user's agent.
func agentCommand(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // running the user's chosen agent is what exec is for
	if !runsBatch || cmd.Err != nil || !isBatch(cmd.Path) {
		return cmd, nil // Start reports cmd.Err
	}
	script, err := filepath.Abs(cmd.Path)
	if err != nil {
		return nil, err
	}
	if text, err := os.ReadFile(script); err == nil {
		if argv := behindShim(filepath.Dir(script), string(text)); argv != nil {
			return exec.CommandContext(ctx, argv[0], append(argv[1:], args...)...), nil //nolint:gosec // what the batch file would start
		}
	}
	line, err := batchLine(script, args)
	if err != nil {
		return nil, err
	}
	return cmd, throughShell(cmd, line)
}

// isBatch reports whether Windows runs path with cmd.exe. It ignores dots and
// spaces at the end of a name.
func isBatch(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimRight(path, " .")))
	return ext == ".cmd" || ext == ".bat"
}

// The lines of the batch files that npm writes (its cmd-shim package). They
// find their own folder, dp0, and node, and end in a line that starts the
// program with all arguments: a .exe, or node with a script.
var (
	shimLine = regexp.MustCompile(`(?i)^\s*(?:@ECHO off|GOTO start|:find_dp0|SET dp0=%~dp0|EXIT /b|:start|SETLOCAL|CALL :find_dp0|` +
		`IF EXIST "%dp0%\\node\.exe" \(|SET "_prog=%dp0%\\node\.exe"|\) ELSE \(|SET "_prog=node"|SET PATHEXT=%PATHEXT:;\.JS;=;%|\)|)$`)
	shimNode = regexp.MustCompile(`(?i)^(?:endLocal & goto #_undefined_# 2>NUL \|\| title %COMSPEC% & )?(?:set PATHEXT=%PATHEXT:;\.JS;=;% & )?` +
		`"%_prog%"((?: +--?[\w=./-]+)*) +"%dp0%\\([^"%]+)" +%\*$`)
	shimExe = regexp.MustCompile(`(?i)^"%dp0%\\([^"%]+\.exe)" +%\*$`)
)

// behindShim returns what a batch file of npm's in dir would start, without
// the arguments, or nil when it is anything else.
func behindShim(dir, text string) []string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	for _, l := range lines[:len(lines)-1] {
		if !shimLine.MatchString(l) {
			return nil
		}
	}
	there := func(name string) string {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if st, err := os.Stat(p); err != nil || st.IsDir() { //nolint:gosec // named by the batch file that the user starts
			return ""
		}
		return p
	}
	if m := shimExe.FindStringSubmatch(last); m != nil {
		if p := there(m[1]); p != "" {
			return []string{p}
		}
		return nil
	}
	m := shimNode.FindStringSubmatch(last)
	if m == nil {
		return nil
	}
	script, node := there(m[2]), there("node.exe")
	if node == "" {
		node, _ = exec.LookPath("node")
	}
	if script == "" || node == "" || isBatch(node) {
		return nil
	}
	return append(append([]string{node}, strings.Fields(m[1])...), script)
}

// maxShellLine is the longest command line that cmd.exe takes.
const maxShellLine = 8191

// batchLine returns the command line with which cmd.exe starts a batch file
// so that the program behind it gets args unchanged, or an error where that is
// not possible. The batch file passes them on with %*, so they have to survive
// being read by cmd.exe twice.
func batchLine(script string, args []string) (string, error) {
	name := filepath.Base(script)
	const instead = "Give the text to the agent on its standard input or in a file"
	line := batchArg(script, true)
	for _, a := range args {
		switch {
		case strings.ContainsAny(a, "\r\n"):
			return "", fmt.Errorf("%s is a batch file, and Windows cannot pass it text with a line break. %s", name, instead)
		case strings.ContainsRune(a, 0):
			return "", errors.New("an argument contains a NUL character")
		}
		line += " " + batchArg(a, false)
	}
	if special := outsideQuotes(line); special != "" {
		return "", fmt.Errorf("%s is a batch file, and Windows cannot safely pass it text that has both a double quote and %s. %s", name, special, instead)
	}
	// /d: no AutoRun commands from the registry. /e:ON is needed for noExpand.
	// /v:OFF: ! has no meaning. The outer quotes are cmd.exe's own.
	line = `cmd.exe /e:ON /v:OFF /d /c "` + line + `"`
	if len(utf16.Encode([]rune(line))) > maxShellLine {
		return "", fmt.Errorf("%s is a batch file, and Windows cannot pass it more than about %d characters. %s", name, maxShellLine, instead)
	}
	return line, nil
}

// outsideQuotes returns the first character of a command line that means
// something to cmd.exe where it stands. Inside quotes none does, but cmd.exe
// takes the \" for a quote inside an argument as the end of the quotes.
func outsideQuotes(line string) string {
	in := false
	for _, c := range line {
		switch {
		case c == '"':
			in = !in
		case !in && strings.ContainsRune("&|<>^()", c):
			return string(c)
		}
	}
	return ""
}

// plainArg needs no quotes, neither for cmd.exe nor for the program.
var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:@+\\-]+$`)

// noExpand goes in front of the rest of a variable's name: %cd:~,% is an empty
// part of the current folder's name, so no %NAME% is left to be replaced.
const noExpand = `%cd:~,%`

// batchArg quotes one argument the way programs read it, and keeps cmd.exe
// from replacing variables in it.
func batchArg(s string, quote bool) string {
	if !quote && plainArg.MatchString(s) && !strings.HasSuffix(s, `\`) {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0 // backslashes just before this place: a quote needs them doubled
	for _, c := range []byte(s) {
		switch c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(c)
		if c == '%' {
			b.WriteString(noExpand)
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes))
	b.WriteByte('"')
	return b.String()
}
