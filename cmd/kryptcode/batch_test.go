// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBatchLine(t *testing.T) {
	const start = `cmd.exe /e:ON /v:OFF /d /c ""C:\my tools\codex.cmd"`
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, `"`},
		{[]string{"--version", "-m", "gpt-5"}, ` --version -m gpt-5"`},
		{[]string{""}, ` """`},
		{[]string{"two words"}, ` "two words""`},
		{[]string{"a&b"}, ` "a&b""`},
		{[]string{`say "hi", go`}, ` "say \"hi\", go""`},
		{[]string{`a "&" b`}, `no: &`}, // cmd.exe has the quotes the other way round
		{[]string{`say "hi & go"`}, `no: &`},
		{[]string{`"`, "a&b"}, `no: &`}, // one quote turns them round for all that follows
		{[]string{`5" (wide)`}, `no: (`},
		{[]string{`say "hi" & go`}, ` "say \"hi\" & go""`},
		{[]string{"100%PATH%"}, ` "100%%cd:~,%PATH%%cd:~,%""`},
		{[]string{`C:\dir\`}, ` "C:\dir\\""`},
		{[]string{`C:\dir\file`}, ` C:\dir\file"`},
		{[]string{`a\"b`}, ` "a\\\"b""`},
		{[]string{"a^b", "p|q", "<x>", "!x!", "a;b,c=d", "(x)"}, ` "a^b" "p|q" "<x>" "!x!" "a;b,c=d" "(x)""`},
		{[]string{"Zoë 日本"}, ` "Zoë 日本""`},
	} {
		got, err := batchLine(`C:\my tools\codex.cmd`, c.args)
		if special, refused := strings.CutPrefix(c.want, "no: "); refused {
			if err == nil || !strings.Contains(err.Error(), "double quote and "+special) {
				t.Errorf("%q: got %s %v", c.args, got, err)
			}
			continue
		}
		if err != nil || got != start+c.want {
			t.Errorf("%q: %v\n got %s\nwant %s", c.args, err, got, start+c.want)
		}
	}
	for _, bad := range []string{"two\nlines", "a\rb", "a\x00b", strings.Repeat("x", maxShellLine)} {
		if got, err := batchLine(`C:\codex.cmd`, []string{bad}); err == nil {
			t.Errorf("%.20q: got %.80s", bad, got)
		}
	}
}

func TestIsBatch(t *testing.T) {
	for path, want := range map[string]bool{`C:\npm\codex.cmd`: true, `C:\npm\CODEX.CMD`: true, `x.bat`: true, `x.bat. .`: true, `x.exe`: false, `x.cmd.exe`: false, `x`: false} {
		if isBatch(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}

// Batch files as npm writes them. LF and other endings are changed below.
const (
	shimHead = "@ECHO off\nGOTO start\n:find_dp0\nSET dp0=%~dp0\nEXIT /b\n:start\nSETLOCAL\nCALL :find_dp0\n"
	shimProg = "\nIF EXIST \"%dp0%\\node.exe\" (\n  SET \"_prog=%dp0%\\node.exe\"\n) ELSE (\n  SET \"_prog=node\"\n  SET PATHEXT=%PATHEXT:;.JS;=;%\n)\n\n"
	shimEnd  = "endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "
	shimRun  = "\"%_prog%\"  \"%dp0%\\sub/agent.js\" %*\n"
)

func TestBehindShim(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"node.exe", "sub/agent.js", "sub/agent.exe"} {
		p := filepath.Join(dir, filepath.FromSlash(f))
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	node, js, exe := filepath.Join(dir, "node.exe"), filepath.Join(dir, "sub", "agent.js"), filepath.Join(dir, "sub", "agent.exe")
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"npm 10":            {shimHead + shimProg + shimEnd + shimRun, []string{node, js}},
		"cmd-shim 9":        {shimHead + "\n" + shimProg + shimEnd + "set PATHEXT=%PATHEXT:;.JS;=;% & " + shimRun, []string{node, js}},
		"old npm":           {shimHead + shimProg + shimRun, []string{node, js}},
		"node options":      {shimHead + shimProg + shimEnd + `"%_prog%" --no-warnings --max-old-space-size=8192 "%dp0%\sub/agent.js" %*`, []string{node, "--no-warnings", "--max-old-space-size=8192", js}},
		"program":           {shimHead + `"%dp0%\sub/agent.exe"   %*`, []string{exe}},
		"missing script":    {shimHead + shimProg + shimEnd + `"%_prog%"  "%dp0%\sub/gone.js" %*`, nil},
		"missing program":   {shimHead + `"%dp0%\sub/gone.exe"   %*`, nil},
		"sets a variable":   {shimHead + "@SET NODE_OPTIONS=--x\n" + shimProg + shimEnd + shimRun, nil},
		"does more first":   {"echo hi\n" + shimHead + `"%dp0%\sub/agent.exe" %*`, nil},
		"does more at once": {shimHead + `echo hi & "%dp0%\sub/agent.exe" %*`, nil},
		"adds an argument":  {shimHead + `"%dp0%\sub/agent.exe" --yes %*`, nil},
		"no arguments":      {shimHead + `"%dp0%\sub/agent.exe"`, nil},
		"another variable":  {shimHead + `"%dp0%\%X%\agent.exe" %*`, nil},
		"another program":   {shimHead + `python "%dp0%\sub/agent.js" %*`, nil},
		"someone's own":     {"@node C:\\x\\agent.js %*", nil},
		"empty":             {"", nil},
	} {
		for _, end := range []string{"\n", "\r\n"} {
			text := c.text
			if filepath.Separator == '/' {
				text = strings.ReplaceAll(text, `sub\`, "sub/")
			}
			if got := behindShim(dir, strings.ReplaceAll(text, "\n", end)); !slices.Equal(got, c.want) {
				t.Errorf("%s: got %q, want %q", name, got, c.want)
			}
		}
	}
}
