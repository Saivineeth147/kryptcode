// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/keystore/keystoretest"
)

const fakeKey = "sk-FAKE-key-for-tests-0123456789"

// tool writes a shell script that stands in for op or security.
func tool(t *testing.T, name, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tools are shell scripts")
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func op(t *testing.T, script string) *Reader {
	return &Reader{OpPath: tool(t, "op", script), Timeout: 10 * time.Second}
}

func keychain(t *testing.T, script string) *Reader {
	return &Reader{goos: "darwin", security: tool(t, "security", script), Timeout: 10 * time.Second}
}

const ref = "op://Private/GitHub token/credential"

func TestOnePasswordValues(t *testing.T) {
	for _, c := range []struct{ name, script, want, err string }{
		{"plain", "printf '%s' " + fakeKey, fakeKey, ""},
		{"line break at the end", "printf '%s\\r\\n\\n' " + fakeKey, fakeKey, ""},
		{"noise on stderr", "echo update available >&2; printf '%s' " + fakeKey, fakeKey, ""},
		{"non-ASCII", "printf 'kéy-0123456789'", "kéy-0123456789", ""},
		{"empty", "true", "", "is empty"},
		{"only line breaks", "echo; echo", "", "is empty"},
		{"two lines", "echo " + fakeKey + "; echo second", "", "more than one line"},
		{"control character", "printf 'abc\\033defghij'", "", "control character"},
		{"NUL", "printf 'abc\\000defghij'", "", "control character"},
		{"too long", "head -c 70000 /dev/zero | tr '\\0' a", "", "too long"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := op(t, c.script).OnePassword(ref)
			check(t, v, err, c.want, c.err)
		})
	}
}

func check(t *testing.T, v []byte, err error, want, wantErr string) {
	t.Helper()
	if wantErr == "" {
		if err != nil || string(v) != want {
			t.Fatalf("got %q, %v; want %q", v, err, want)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), wantErr) || v != nil {
		t.Fatalf("got %q, %v; want an error with %q", v, err, wantErr)
	}
	if strings.Contains(err.Error(), fakeKey) {
		t.Fatalf("the error shows the key: %v", err)
	}
}

// The tool gets the reference as one argument, no key, and no input to wait
// on.
func TestToolArguments(t *testing.T) {
	log := filepath.Join(t.TempDir(), "args")
	r := op(t, `for a in "$@"; do echo "[$a]"; done > `+log+`; cat; printf '%s' `+fakeKey)
	if _, err := r.OnePassword(ref); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(log); string(b) != "[read]\n[--no-newline]\n["+ref+"]\n" {
		t.Errorf("op got %q", b)
	}
	k := keychain(t, `for a in "$@"; do echo "[$a]"; done > `+log+`; echo 'password: "`+fakeKey+`"' >&2`)
	service, account := `-w $(touch /tmp/x); "quoted" 'it'`, "é * ~ \\"
	if v, err := k.Keychain(service, account); err != nil || string(v) != fakeKey {
		t.Fatalf("%q %v", v, err)
	}
	if b, _ := os.ReadFile(log); string(b) != "[find-generic-password]\n[-s]\n["+service+"]\n[-a]\n["+account+"]\n[-g]\n" {
		t.Errorf("security got %q", b)
	}
}

func TestOnePasswordFailures(t *testing.T) {
	t.Run("signed out", func(t *testing.T) {
		r := op(t, `echo '[ERROR] 2026/12/23 10:00:00 You are not currently signed in. Please run op signin --help for instructions' >&2; exit 1`)
		_, err := r.OnePassword(ref)
		if err == nil || !strings.Contains(err.Error(), "not currently signed in") || !strings.Contains(err.Error(), "Unlock the 1Password app") || strings.Contains(err.Error(), "ERROR") {
			t.Fatal(err)
		}
		// The next read would only prompt or fail again.
		if _, err = r.OnePassword("op://a/b/c"); err == nil || !strings.Contains(err.Error(), "not read either") {
			t.Fatal(err)
		}
	})
	t.Run("wrong item", func(t *testing.T) {
		r := op(t, `echo '[ERROR] 2026/12/23 10:00:00 "GitHub token" is not an item in the "Private" vault' >&2; exit 1`)
		for range 2 { // one wrong name does not stop the others
			if _, err := r.OnePassword(ref); err == nil || !strings.Contains(err.Error(), `says: "GitHub token" is not an item`) || strings.Contains(err.Error(), "Unlock") {
				t.Fatal(err)
			}
		}
	})
	t.Run("no message", func(t *testing.T) {
		if _, err := op(t, "exit 6").OnePassword(ref); err == nil || !strings.Contains(err.Error(), "exit code 6") {
			t.Fatal(err)
		}
	})
	t.Run("key on stdout of a failed run", func(t *testing.T) {
		_, err := op(t, "echo "+fakeKey+"; exit 1").OnePassword(ref)
		check(t, nil, err, "", "exit code 1")
	})
	t.Run("own token and control characters in the message", func(t *testing.T) {
		keystoretest.ShowsKey(t)
		r := op(t, `printf 'bad token %s \033[2J here\n' "$OP_SERVICE_ACCOUNT_TOKEN" >&2; exit 1`)
		r.Environ = []string{"PATH=" + os.Getenv("PATH"), "OP_SERVICE_ACCOUNT_TOKEN=ops_FAKE_service_token"}
		if _, err := r.OnePassword(ref); err == nil || strings.Contains(err.Error(), "ops_FAKE") || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "[hidden]") {
			t.Fatalf("%q", err)
		}
	})
	t.Run("killed", func(t *testing.T) {
		if _, err := op(t, "kill -9 $$").OnePassword(ref); err == nil || !strings.Contains(err.Error(), "stopped before it answered") {
			t.Fatal(err)
		}
	})
	t.Run("not a program", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "op")
		os.WriteFile(p, []byte("not a program"), 0o600)
		if _, err := (&Reader{OpPath: p}).OnePassword(ref); err == nil || !strings.Contains(err.Error(), "could not be started") {
			t.Fatal(err)
		}
	})
}

func TestHangingToolIsGivenUp(t *testing.T) {
	for _, script := range []string{
		"sleep 30",                 // waits for a person who is not there
		"sleep 30 & wait",          // and a child holds the pipes
		"while :; do echo x; done", // or it never stops talking
	} {
		r := op(t, script)
		r.Timeout = 300 * time.Millisecond
		start := time.Now()
		_, err := r.OnePassword(ref)
		if err == nil || !strings.Contains(err.Error(), "did not answer within 300ms; is it waiting for you") {
			t.Fatalf("%s: %v", script, err)
		}
		if _, err = r.OnePassword("op://a/b/c"); err == nil || !strings.Contains(err.Error(), "not read either") {
			t.Fatalf("%s: asked again: %v", script, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s: took %s", script, d)
		}
	}
	// op answers and leaves a helper behind that holds the pipes.
	v, err := op(t, "sleep 30 & printf '%s' "+fakeKey).OnePassword(ref)
	check(t, v, err, fakeKey, "")
}

func TestSameKeyIsReadOnce(t *testing.T) {
	log := filepath.Join(t.TempDir(), "n")
	r := op(t, "echo x >> "+log+"; printf '%s' "+fakeKey)
	for _, rf := range []string{ref, ref, "op://a/b/c"} {
		if v, err := r.OnePassword(rf); err != nil || string(v) != fakeKey {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(log); string(b) != "x\nx\n" {
		t.Fatalf("op ran %d times, want 2", len(b)/2)
	}
}

// A program called op that sits earlier on PATH is never run.
func TestFakeOpOnPathIsNotRun(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	fake := tool(t, "op", "touch "+ran+"; printf attacker-chosen-key")
	t.Setenv("PATH", filepath.Dir(fake)+string(os.PathListSeparator)+os.Getenv("PATH"))
	r := &Reader{goos: "darwin"}
	for _, p := range r.opPlaces() {
		if _, err := os.Stat(p); err == nil {
			t.Skip("op is installed here")
		}
	}
	_, err := r.OnePassword(ref)
	if err == nil || !strings.Contains(err.Error(), "set op_path") || !strings.Contains(err.Error(), fake) {
		t.Fatal(err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("the program on PATH was run")
	}
}

func TestToolOthersCanChangeIsRefused(t *testing.T) {
	p := tool(t, "op", "printf '%s' "+fakeKey)
	dir := filepath.Dir(p)
	link := filepath.Join(t.TempDir(), "op")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	read := func(path string) error {
		_, err := (&Reader{OpPath: path}).OnePassword(ref)
		return err
	}
	if err := read(link); err != nil {
		t.Fatalf("a link to a good tool: %v", err)
	}
	for _, c := range []struct {
		path string
		mode os.FileMode
		back os.FileMode
	}{{p, 0o777, 0o700}, {dir, 0o777, 0o755}, {dir, 0o777 | os.ModeSticky, 0o755}, {filepath.Dir(dir), 0o777, 0o755}, {filepath.Dir(link), 0o777, 0o755}} {
		os.Chmod(c.path, c.mode)
		err := read(link)
		os.Chmod(c.path, c.back)
		if err == nil || !strings.Contains(err.Error(), "every user of this machine can change") {
			t.Errorf("%s with mode %v: %v", c.path, c.mode, err)
		}
	}
	for _, bad := range []string{"op", "./op", dir, filepath.Join(dir, "none")} {
		if read(bad) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestReferences(t *testing.T) {
	for _, good := range []string{"op://v/i/f", "op://My Vault/Git-Hub_1.0/section x/api key", "op://abc123/def456/ghi789"} {
		if err := CheckRef(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "op://", "op://v/i", "op://v//f", "op://v/i/f/", "op://v/i/s/f/x", "v/i/f", "--help", "op://v/i/f?attribute=otp", "op://v/i/f#x", "op://v/i/f\n", "op://v/i/ f", "op://v/i/$HOME", "op://v/i/\x00", "OP://v/i/f", "op://v/i/é"} {
		if CheckRef(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
		if _, err := (&Reader{OpPath: "/nonexistent"}).OnePassword(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestKeychainFailures(t *testing.T) {
	for code, want := range map[int]string{44: "no such item", 36: "cannot ask you here", 51: "did not accept", 128: "was refused", 1: "exit code 1"} {
		r := keychain(t, fmt.Sprintf(`echo 'password: %q' >&2; exit %d`, fakeKey, code))
		_, err := r.Keychain("kryptcode", "github")
		check(t, nil, err, "", want)
	}
	r := keychain(t, "sleep 30")
	r.Timeout = 200 * time.Millisecond
	_, err := r.Keychain("kryptcode", "github")
	check(t, nil, err, "", "did not answer within 200ms. If macOS still shows a prompt, press Deny there")
	_, err = r.Keychain("kryptcode", "gitlab") // never a second prompt on top of the first
	check(t, nil, err, "", "not read either")
	for _, system := range []string{"linux", "windows"} {
		_, err := (&Reader{goos: system}).Keychain("kryptcode", "github")
		check(t, nil, err, "", "only on macOS")
	}
	// Nothing security writes is ever repeated.
	for _, out := range []string{"no password line " + fakeKey, `password: ` + fakeKey, `password: "` + fakeKey, "password: 0x" + fakeKey, "password: \"a\"\npassword: \"" + fakeKey + `"`} {
		_, err := parseSecurity([]byte(out))
		check(t, nil, err, "", "cannot read")
	}
}

// printBuffer writes a value the way security does (print_buffer in Apple's
// published SecurityTool source).
func printBuffer(v []byte) string {
	var b strings.Builder
	isHex, ascii := false, false
	var text strings.Builder
	for _, c := range v {
		if c >= ' ' && c <= '~' && c != '\\' {
			ascii = true
			text.WriteByte(c)
		} else {
			isHex = true
			fmt.Fprintf(&text, "\\%03o", c)
		}
	}
	if isHex {
		fmt.Fprintf(&b, "0x%X", v)
		if ascii {
			b.WriteByte(' ')
		}
		b.WriteByte(' ')
	}
	if ascii {
		b.WriteString(`"` + text.String() + `"`)
	}
	return "password: " + b.String() + "\n"
}

func TestKeychainValues(t *testing.T) {
	values := []string{"", fakeKey, "deadbeef00112233", "0xdeadbeef", `with "quotes" and spaces `, `"`, `back\slash`, "é", "line\nbreak", "ends\n", "\\\\", "\x00\x01", `x "0x41"`}
	rnd := rand.New(rand.NewSource(1))
	for range 5000 {
		v := make([]byte, rnd.Intn(40))
		for i := range v {
			if v[i] = byte(rnd.Intn(256)); rnd.Intn(4) > 0 {
				v[i] = v[i]%95 + 32
			}
		}
		values = append(values, string(v))
	}
	for _, v := range values {
		got, err := parseSecurity([]byte(printBuffer([]byte(v))))
		if err != nil || !bytes.Equal(got, []byte(v)) {
			t.Fatalf("%q came back as %q, %v", v, got, err)
		}
	}
	r := keychain(t, `echo 'keychain: "/Users/x/login.keychain-db"'; echo 'password: 0x6B65790A  "key\012"' >&2`)
	if v, err := r.Keychain("s", "a"); err != nil || string(v) != "key" {
		t.Fatalf("%q %v", v, err)
	}
}
