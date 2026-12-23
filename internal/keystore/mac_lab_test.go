//go:build darwin && lab

// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Test branch only: the real /usr/bin/security and a throwaway keychain that
// the workflow made the default one. Every key is made up.

func add(t *testing.T, service, account, value string, more ...string) {
	t.Helper()
	args := append([]string{"add-generic-password", "-U", "-s", service, "-a", account}, more...)
	if out, err := exec.Command(securityTool, append(args, "-w", value)...).CombinedOutput(); err != nil {
		t.Fatalf("add: %v %s", err, out)
	}
}

func TestLabValues(t *testing.T) {
	long := strings.Repeat("abcdefghij", 20)
	for name, c := range map[string]struct{ value, want, err string }{
		"plain":           {fakeKey, fakeKey, ""},
		"hex digits":      {"deadbeef0011223344556677", "deadbeef0011223344556677", ""},
		"0x in front":     {"0xdeadbeef00112233", "0xdeadbeef00112233", ""},
		"quotes":          {`a"b'c"d e"`, `a"b'c"d e"`, ""},
		"backslash":       {`back\slash\101`, `back\slash\101`, ""},
		"starts with -":   {"-w-looks-like-a-flag", "-w-looks-like-a-flag", ""},
		"spaces at ends":  {"  spaced key  ", "  spaced key  ", ""},
		"non-ASCII":       {"kéy-ünï-0123", "kéy-ünï-0123", ""},
		"200 characters":  {long, long, ""},
		"line break last": {fakeKey + "\n", fakeKey, ""},
		"CRLF last":       {fakeKey + "\r\n", fakeKey, ""},
		"two lines":       {fakeKey + "\nsecond", "", "more than one line"},
		"only line break": {"\n", "", "is empty"},
		"empty":           {"", "", "is empty"},
		"tab":             {"abc\tdefghijkl", "", "control character"},
		"escape":          {"abc\x1bdefghijkl", "", "control character"},
	} {
		t.Run(name, func(t *testing.T) {
			add(t, "kc lab "+name, "acct", c.value)
			v, err := (&Reader{Timeout: 15 * time.Second}).Keychain("kc lab "+name, "acct")
			check(t, v, err, c.want, c.err)
		})
	}
}

func TestLabNames(t *testing.T) {
	for i, n := range [][2]string{{"-w", "-g"}, {`quo"te 'x' $(id) ; *`, `back\slash`}, {"sérvice", "日本"}, {"https://example.com/a?b=c", "me@example.com"}, {" lead", "trail "}} {
		want := fakeKey + strings.Repeat("x", i)
		add(t, n[0], n[1], want)
		v, err := (&Reader{Timeout: 15 * time.Second}).Keychain(n[0], n[1])
		check(t, v, err, want, "")
	}
	// Same service, other account: never the neighbour's key.
	_, err := (&Reader{Timeout: 15 * time.Second}).Keychain("-w", "other")
	check(t, nil, err, "", "no such item")
	_, err = (&Reader{Timeout: 15 * time.Second}).Keychain("no such service", "a")
	check(t, nil, err, "", "no such item")
}

// Each read looks for the key in the arguments of every process.
func TestLabKeyNeverInArguments(t *testing.T) {
	add(t, "kc lab ps", "acct", fakeKey)
	stop, found := make(chan struct{}), make(chan string, 1)
	looks := make(chan int, 1)
	go func() {
		n := 0
		defer func() { looks <- n }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			out, _ := exec.Command("/bin/ps", "-axwwE", "-o", "command").Output()
			n++
			if strings.Contains(string(out), fakeKey) {
				select {
				case found <- "yes":
				default:
				}
			}
		}
	}()
	for range 40 {
		if _, err := (&Reader{Timeout: 15 * time.Second}).Keychain("kc lab ps", "acct"); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	t.Logf("RESULT ps looked %d times during 40 reads", <-looks)
	if len(found) > 0 {
		t.Fatal("the key showed up in ps")
	}
}

// One read of the item the workflow prepared, for prompts and locks.
func TestLabOneRead(t *testing.T) {
	s := os.Getenv("LAB_SERVICE")
	if s == "" {
		t.Skip("only on request")
	}
	start := time.Now()
	wait, _ := time.ParseDuration(os.Getenv("LAB_WAIT"))
	if wait == 0 {
		wait = 20 * time.Second
	}
	v, err := (&Reader{Timeout: wait}).Keychain(s, "acct")
	t.Logf("RESULT %s: got the right key: %v; error: %v; after %s", s, string(v) == fakeKey, err, time.Since(start).Round(100*time.Millisecond))
	if err != nil && strings.Contains(err.Error(), fakeKey) {
		t.Fatal("the error shows the key")
	}
}
