// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// memRoot is where an in-memory repository pretends to live.
const memRoot = "/repo"

// Memory scans a repository given as file contents keyed by slash paths
// relative to its root, such as ".github/workflows/ci.yml". It reads
// nothing from disk, so it also works where there is no file system,
// like a browser. Workflows are the .yml, .yaml and .md files directly
// in .github/workflows; the other files are read when a workflow or
// agent settings check asks for them.
func Memory(files map[string][]byte) (*Result, error) {
	return MemoryWith(files, Options{})
}

// MemoryWith is Memory with options; pass Options.Repo when the
// repository's owner/name is known, as it can't be read from files.
func MemoryWith(files map[string][]byte, o Options) (*Result, error) {
	absRoot, err := filepath.Abs(memRoot)
	if err != nil {
		return nil, err
	}
	clean := make(map[string][]byte, len(files))
	for k, v := range files {
		c, ok := memPath(k)
		if !ok {
			continue
		}
		clean[c] = v
	}
	missing := map[string]bool{}
	get := func(rel string) ([]byte, error) {
		c, ok := memPath(rel)
		if !ok {
			return nil, fmt.Errorf("%s: outside the repository", rel)
		}
		b, ok := clean[c]
		if !ok {
			missing[c] = true
			return nil, fmt.Errorf("%s: %w", c, fs.ErrNotExist)
		}
		if len(b) > maxFile {
			return nil, fmt.Errorf("%s: larger than %d bytes, skipped", c, maxFile)
		}
		return b, nil
	}
	a := &analyzer{root: absRoot, readFile: get, repo: o.Repo}
	var wfs []string
	for k := range clean {
		if path.Dir(k) != ".github/workflows" {
			continue
		}
		if strings.HasSuffix(k, ".yml") || strings.HasSuffix(k, ".yaml") || strings.HasSuffix(k, ".md") {
			wfs = append(wfs, filepath.Join(absRoot, filepath.FromSlash(k)))
		}
	}
	sort.Strings(wfs)
	res, err := a.run(".", wfs, func(f string) ([]byte, error) { return get(a.rel(f)) })
	if err != nil {
		return nil, err
	}
	for p := range byName(missing) {
		res.Missing = append(res.Missing, p)
	}
	return res, nil
}

// memPath cleans a repository-relative slash path. ok is false for paths
// that are empty, absolute or leave the root.
func memPath(p string) (string, bool) {
	p = strings.TrimPrefix(filepath.ToSlash(p), "./")
	if p == "" || strings.HasPrefix(p, "/") {
		return "", false
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", false
	}
	return c, true
}
