// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"encoding/json"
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
