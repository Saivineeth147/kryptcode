// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const scanKey = "sk-ant-real-0123456789abcdef"

func runScan(t *testing.T, args ...string) (bool, string) {
	t.Helper()
	var out bytes.Buffer
	found, err := cmdScan(args, strings.NewReader("anthropic="+scanKey+"\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), scanKey) {
		t.Fatalf("the output holds the secret:\n%s", out.String())
	}
	return found, out.String()
}

func write(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func linuxOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the action runs on Linux")
	}
}

// F-112. verify.sh goes on only when the last line says "scan complete".

func TestScanReadsLargeFiles(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.bin")
	// Sparse, so it takes no room: 1 GB of zeros with the key near the end.
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		_, err = f.WriteAt([]byte(scanKey), 1<<30)
	} else {
		_, err = f.WriteAt([]byte(scanKey), 3<<20)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if found, out := runScan(t, dir); !found || !strings.Contains(out, "FOUND "+big) || !strings.Contains(out, "\nscan complete") {
		t.Fatalf("found %v, %s", found, out)
	}
	// Whatever two pieces the key falls into.
	for _, at := range []int{0, 1, 1<<20 - 1, 1 << 20, 1<<20 - len(scanKey), 1<<20 + 100, 2<<20 - 3, 3 << 20} {
		write(t, big, strings.Repeat("a", at)+scanKey+strings.Repeat("b", 1<<20))
		if found, out := runScan(t, dir); !found {
			t.Errorf("key at %d not found: %s", at, out)
		}
	}
	// A long form of the key, over a hole's edge and between pieces.
	long := strings.ReplaceAll(scanKey, "-", `\u002d`)
	write(t, big, strings.Repeat("a", 2<<20-9)+long)
	if found, out := runScan(t, dir); !found {
		t.Errorf("escaped key not found: %s", out)
	}
}

func TestScanTimeLimit(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a"), "x")
	if found, out := runScan(t, "--timeout", "-1s", dir); found || strings.Contains(out, "scan complete") || !strings.Contains(out, "INCOMPLETE (stopped after") {
		t.Fatalf("found %v, %s", found, out)
	}
}

func TestScanNames(t *testing.T) {
	linuxOnly(t)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "d-"+scanKey, "inner.txt"), "x")
	write(t, filepath.Join(dir, "line\n::error::x "+scanKey), "x")
	if err := os.Symlink("/nowhere/"+scanKey, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	found, out := runScan(t, dir)
	if !found || strings.Count(out, "FOUND in the name") != 2 || !strings.Contains(out, "d-[secret] (") || strings.Contains(out, "inner.txt") || !strings.Contains(out, "FOUND in the target of the link "+dir+"/link") {
		t.Fatalf("found %v, %s", found, out)
	}
	if strings.Contains(out, "\n::") {
		t.Fatalf("a file name starts a line:\n%s", out)
	}
}

func TestScanWhatItCannotRead(t *testing.T) {
	linuxOnly(t)
	if found, out := runScan(t, filepath.Join(t.TempDir(), "gone")); found || !strings.Contains(out, "scan complete") {
		t.Errorf("a file that is gone: %v %s", found, out)
	}
	// Reading /proc/self/mem at 0 fails, as a broken disk would.
	if _, out := runScan(t, "/proc/self/mem"); !strings.Contains(out, "NOT SEARCHED /proc/self/mem") || !strings.Contains(out, "scan INCOMPLETE (1 could not be read)") {
		t.Errorf("a file that can't be read: %s", out)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "mine"), scanKey)
	if err := os.Chmod(filepath.Join(dir, "mine"), 0); err != nil {
		t.Fatal(err)
	}
	if _, out := runScan(t, dir); !strings.Contains(out, "scan INCOMPLETE") {
		t.Errorf("a file its owner could open: %s", out)
	}
	if _, out := runScan(t, "/etc/shadow"); !strings.Contains(out, "scan complete") || !strings.Contains(out, "1 out of this user's reach") {
		t.Errorf("another user's file: %s", out)
	}
}

func TestScanCountsCompressed(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(strings.Repeat("some text "+scanKey+"\n", 99)))
	_ = z.Close()
	write(t, filepath.Join(dir, "a.gz"), b.String())
	if found, out := runScan(t, dir); found || !strings.Contains(out, "1 files read (1 compressed, not unpacked)") {
		t.Fatalf("found %v, %s", found, out)
	}
}

func TestScanProcesses(t *testing.T) {
	linuxOnly(t)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "x"), scanKey)
	f, err := os.Open(filepath.Join(dir, "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := os.Remove(filepath.Join(dir, "x")); err != nil {
		t.Fatal(err)
	}
	c := exec.CommandContext(t.Context(), "sleep", "60")
	c.Env = []string{"K=" + scanKey}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	want := []string{
		"FOUND /proc/" + strconv.Itoa(c.Process.Pid) + "/environ",
		"FOUND /proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(int(f.Fd())),
	}
	_, out := runScan(t, "--proc")
	for _, l := range want {
		if !strings.Contains(out, l+" ") {
			t.Errorf("no %q in %s", l, out)
		}
	}
}
