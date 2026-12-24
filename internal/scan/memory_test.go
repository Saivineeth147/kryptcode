// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// loadTree reads every regular file under dir into a map keyed by slash
// paths relative to dir.
func loadTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Memory must find exactly what Repo finds on every fixture.
func TestMemoryMatchesRepo(t *testing.T) {
	dirs, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		t.Run(name, func(t *testing.T) {
			want, err := Repo(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Memory(loadTree(t, filepath.Join("testdata", name)))
			if err != nil {
				t.Fatal(err)
			}
			w, _ := json.Marshal(struct {
				F []Finding
				A int
				N []string
				G []string
				P []string
			}{want.Findings, want.Agents, want.Notes, want.Generated, want.Files})
			g, _ := json.Marshal(struct {
				F []Finding
				A int
				N []string
				G []string
				P []string
			}{got.Findings, got.Agents, got.Notes, got.Generated, got.Files})
			if !bytes.Equal(w, g) {
				t.Errorf("Memory differs from Repo\nrepo:   %s\nmemory: %s", w, g)
			}
		})
	}
}

func TestMemoryEdges(t *testing.T) {
	res, err := Memory(nil)
	if err != nil || len(res.Files) != 0 || len(res.Findings) != 0 {
		t.Fatalf("empty repo: %+v %v", res, err)
	}
	// Paths that leave the root, absolute paths and files outside
	// .github/workflows are never treated as workflows.
	res, err = Memory(map[string][]byte{
		"../x.yml":                        []byte("on: push"),
		"/etc/passwd":                     []byte("x"),
		".github/workflows/sub/inner.yml": []byte("on: push"),
		".github/workflows/notes.txt":     []byte("x"),
		"./.github/workflows/ok.yml":      []byte("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"),
		".github/workflows/../escape.yml": []byte("on: push"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0] != ".github/workflows/ok.yml" {
		t.Fatalf("files = %v", res.Files)
	}
	// A file over the size limit is reported, not scanned.
	big := strings.Repeat("#", maxFile+1)
	res, _ = Memory(map[string][]byte{".github/workflows/big.yml": []byte(big)})
	if len(res.Files) != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "larger than") {
		t.Fatalf("big file: files=%v errors=%v", res.Files, res.Errors)
	}
	// Broken YAML is an error for that file only.
	res, _ = Memory(map[string][]byte{".github/workflows/bad.yml": []byte("on: [\n")})
	if len(res.Errors) != 1 {
		t.Fatalf("bad yaml: errors=%v", res.Errors)
	}
}

// A caller that has only the workflows learns which other files to add.
func TestMemoryNamesMissingFiles(t *testing.T) {
	files := map[string][]byte{".github/workflows/w.yml": []byte("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - {uses: ./, with: {k: v}}\n      - uses: ./act@main\n      - uses: ./../outside\n      - uses: actions/checkout@v4\n")}
	res, err := Memory(files)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"act/action.yaml", "act/action.yml", "action.yaml", "action.yml"}
	if !slices.Equal(res.Missing, want) {
		t.Fatalf("missing %q, want %q", res.Missing, want)
	}
	files["action.yml"] = []byte("runs:\n  using: composite\n  steps:\n    - uses: ./inner\n      shell: bash\n")
	files["act/action.yaml"] = []byte("runs: {using: node20, main: x.js}\n")
	if res, err = Memory(files); err != nil {
		t.Fatal(err)
	}
	// act/action.yml is asked for first and still isn't there.
	if want := []string{"act/action.yml", "inner/action.yaml", "inner/action.yml"}; !slices.Equal(res.Missing, want) {
		t.Fatalf("missing %q, want %q", res.Missing, want)
	}
}

// F-111: a file that a workflow uses and that can't be read is named, and
// the result is not called clean.
func TestNotRead(t *testing.T) {
	const head = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
	node := []byte("runs: {using: node20, main: x.js}\n")
	comp := func(uses string) []byte {
		return []byte("runs:\n  using: composite\n  steps:\n    - uses: " + uses + "\n")
	}
	for _, c := range []struct {
		name  string
		files map[string][]byte
		want  string // path: why
	}{
		{"read", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n"), "a/action.yaml": node}, ""},
		{"no action", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n      - uses: ./a\n")}, "a/action.yml: it is not in the repository"},
		{"action in action", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n"), "a/action.yml": comp("./b")}, "b/action.yml: it is not in the repository"},
		{"main folder", map[string][]byte{"w.yml": []byte(head + "      - uses: ./\n")}, "action.yml: it is not in the repository"},
		{"link text", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n"), "a/action.yml": []byte("../b/action.yml")}, "a/action.yml: it is not an action file that can be parsed"},
		{"broken action", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n"), "a/action.yml": []byte("runs: [")}, "a/action.yml: it is not an action file that can be parsed"},
		{"large action", map[string][]byte{"w.yml": []byte(head + "      - uses: ./a\n"), "a/action.yml": make([]byte, maxFile+1)}, "a/action.yml: it is larger than 2 MiB"},
		{"outside", map[string][]byte{"w.yml": []byte(head + "      - uses: ./../a\n")}, "../a: it is outside the repository"},
		{
			"deep",
			map[string][]byte{"w.yml": []byte(head + "      - uses: ./1\n"), "1/action.yml": comp("./2"), "2/action.yml": comp("./3"), "3/action.yml": comp("./4"), "4/action.yml": comp("./5"), "5/action.yml": comp("./6"), "6/action.yml": node},
			"6: local actions are followed five levels deep",
		},
		{"called workflow", map[string][]byte{"w.yml": []byte("on: push\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n")}, ".github/workflows/x.yml: it is not in the repository"},
		{"other repository", map[string][]byte{"w.yml": []byte("on: push\njobs:\n  a:\n    uses: o/r/.github/workflows/x.yml@v1\n")}, "o/r/.github/workflows/x.yml@v1: it is in another repository"},
		{"script", map[string][]byte{"w.yml": []byte("on: issues\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: node scripts/x.js\n")}, "scripts/x.js: it is not in the repository"},
		{"settings", map[string][]byte{"w.yml": []byte(head + "      - run: claude -p x\n"), ".claude/settings.json": []byte("{")}, ".claude/settings.json: it is not JSON that can be parsed"},
		{"no settings", map[string][]byte{"w.yml": []byte(head + "      - run: claude -p x\n")}, ""},
	} {
		files := map[string][]byte{}
		dir := t.TempDir()
		for p, b := range c.files {
			if p == "w.yml" {
				p = ".github/workflows/w.yml"
			}
			files[p] = b
			f := filepath.Join(dir, filepath.FromSlash(p))
			if err := errors.Join(os.MkdirAll(filepath.Dir(f), 0o700), os.WriteFile(f, b, 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		mem, err := Memory(files)
		if err != nil {
			t.Fatal(err)
		}
		disk, err := Repo(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, res := range []*Result{mem, disk} {
			var got []string
			for _, u := range res.NotRead {
				got = append(got, u.Path+": "+u.Why)
				if u.UsedBy == "" && c.name != "settings" {
					t.Errorf("%s: no place for %s", c.name, u.Path)
				}
			}
			if g := strings.Join(got, "\n"); g != c.want {
				t.Errorf("%s: not read %q, want %q", c.name, g, c.want)
			}
			var b strings.Builder
			if err := WriteText(&b, res, nil); err != nil {
				t.Fatal(err)
			}
			if clean := !strings.Contains(b.String(), "1 file could not be read, so this result is not complete."); clean != (c.want == "") {
				t.Errorf("%s: %s", c.name, b.String())
			}
		}
	}
}

func TestLinkedWorkflowIsNamed(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../w.yml", filepath.Join(wf, "w.yml")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	res, err := Repo(dir)
	if err != nil || len(res.NotRead) != 1 || res.NotRead[0].Path != ".github/workflows/w.yml" {
		t.Fatalf("%+v, %v", res, err)
	}
}
