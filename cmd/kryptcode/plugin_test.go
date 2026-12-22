// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The directory edition of the plugin goes to directories that take no hooks
// and no commands allowed in advance. Its skills are the full plugin's, plus
// what is different there, so a fix in one must reach the other.
func TestDirectoryEditionMatchesThePlugin(t *testing.T) {
	const full, dir = "../../plugins/kryptcode", "../../plugins/kryptcode-directory"
	want := []string{".claude-plugin/plugin.json", "README.md", "icon.png"}
	skills, err := os.ReadDir(filepath.Join(full, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range skills {
		rel := "skills/" + s.Name() + "/SKILL.md"
		want = append(want, rel)
		a, b := readText(t, full, rel), readText(t, dir, rel)
		if strings.Contains(b, "allowed-tools") {
			t.Errorf("%s allows a command in advance", rel)
		}
		var shared []string
		for _, line := range strings.SplitAfter(a, "\n") {
			if !strings.HasPrefix(line, "allowed-tools:") {
				shared = append(shared, line)
			}
		}
		if !strings.HasPrefix(b, strings.Join(shared, "")) {
			t.Errorf("%s does not start with the full plugin's text", rel)
		}
	}
	var got []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		got = append(got, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("files are %q, want only %q", got, want)
	}
	var m, f map[string]any
	for path, v := range map[string]*map[string]any{full: &f, dir: &m} {
		if err := json.Unmarshal([]byte(readText(t, path, ".claude-plugin/plugin.json")), v); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"hooks", "mcpServers", "commands", "agents", "lspServers"} {
		if m[k] != nil {
			t.Errorf("plugin.json has %s", k)
		}
	}
	// The same name makes Claude Code load only the full plugin when both are there.
	if m["name"] != f["name"] {
		t.Errorf("name is %v, want %v", m["name"], f["name"])
	}
}

func readText(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
