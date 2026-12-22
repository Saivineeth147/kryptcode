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

// The directory edition of the plugin goes to directories that take no hooks,
// no commands allowed in advance and no plugin that has people set up or
// install something. Its skills are the full plugin's, except the lines
// listed here, so a fix in one must reach the other.
func TestDirectoryEditionMatchesThePlugin(t *testing.T) {
	const full, dir = "../../plugins/kryptcode", "../../plugins/kryptcode-directory"
	const missing = "If `kryptcode` is not found, "
	reworded := map[string][]string{ // how the full plugin's lines start
		"refusals": {"description: ", "- A refusal is the user's own rule", missing},
		"scan":     {"description: ", missing},
		"status":   {"description: ", "If your shell runs in a sandbox", missing},
	}
	want := []string{".claude-plugin/icon.png", ".claude-plugin/plugin.json", "README.md"}
	for name, starts := range reworded {
		rel := "skills/" + name + "/SKILL.md"
		want = append(want, rel)
		a, b := readText(t, full, rel), readText(t, dir, rel)
		for _, bad := range []string{"allowed-tools", "://", "kryptcode init", "kryptcode exec"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s has %q", rel, bad)
			}
		}
		has := strings.Split(b, "\n")
		for _, line := range strings.Split(a, "\n") {
			i := slices.IndexFunc(starts, func(p string) bool { return strings.HasPrefix(line, p) })
			if i >= 0 {
				starts = slices.Delete(starts, i, i+1)
			} else if !strings.HasPrefix(line, "allowed-tools:") && !slices.Contains(has, line) {
				t.Errorf("%s lacks the full plugin's line %q", rel, line)
			}
		}
		if len(starts) > 0 {
			t.Errorf("the full plugin's %s has no line that starts with %q", rel, starts)
		}
	}
	var got []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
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
