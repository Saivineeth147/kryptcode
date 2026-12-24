// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// Reach says who can have a server under a host pattern.
type Reach int

const (
	// OneOwner is a host, or a domain that somebody registered.
	OneOwner Reach = iota
	// Shared is a wildcard over a hosting service, or over a domain with one
	// in it: whoever has an account there gets a name under it.
	Shared
	// Anyone is a wildcard over names that anybody can register, such as
	// *.com and *.co.uk, over numbers, or over everything.
	Anyone
)

//go:embed suffixes.txt
var suffixList string

// Names that are never sold: those kept for private networks, and those in
// use there that the internet's name service does not hand out.
var privateNames = []string{"corp", "home", "internal", "lan", "local", "localhost", "test"}

// Listed as shared only to keep pages apart in a browser: the servers are the
// company's own.
var ownServers = []string{"githubusercontent.com", "googleapis.com"}

type suffixes struct {
	exact  map[string]Reach
	below  map[string]Reach // domains that have one of these somewhere under them
	except map[string]bool
}

var loadSuffixes = sync.OnceValue(func() suffixes {
	s := suffixes{map[string]Reach{}, map[string]Reach{}, map[string]bool{}}
	reach := Anyone
	for line := range strings.Lines(suffixList) {
		line = strings.TrimSpace(line)
		switch {
		case line == "// PRIVATE":
			reach = Shared
			continue
		case line == "", strings.HasPrefix(line, "//"):
			continue
		case strings.HasPrefix(line, "!"):
			s.except[line[1:]] = true
			continue
		}
		s.exact[line] = reach
		for _, up, ok := strings.Cut(line, "."); ok; _, up, ok = strings.Cut(up, ".") {
			s.below[up] = max(s.below[up], reach)
		}
	}
	return s
})

// Reach tells how far the pattern reaches.
func (hp HostPattern) Reach() Reach {
	if hp.any {
		return Anyone
	}
	if hp.suffix == "" {
		return OneOwner
	}
	name := hp.suffix[1:]
	last := name[strings.LastIndexByte(name, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return Anyone // *.1 is no name, but the end of an address
	}
	if last == name {
		if slices.Contains(privateNames, name) {
			return OneOwner
		}
		return Anyone
	}
	s := loadSuffixes()
	if s.except[name] || slices.Contains(ownServers, name) {
		return OneOwner
	}
	if r, ok := s.exact[name]; ok {
		return r
	}
	if _, up, ok := strings.Cut(name, "."); ok {
		if r, ok := s.exact["*."+up]; ok {
			return r
		}
	}
	return s.below[name]
}
