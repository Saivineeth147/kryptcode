// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package scripts tests the install scripts against a local copy of a release:
// install.sh on Linux and macOS, install.ps1 on Windows.
package scripts

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const windows = runtime.GOOS == "windows"

// stub stands in for kryptcode: the scripts only run "version" and "init".
const stub = `package main

import (
	"fmt"
	"os"
	"time"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "wait" {
		fmt.Println("waiting")
		time.Sleep(time.Minute)
		return
	}
	fmt.Println("kryptcode " + version)
}
`

var (
	stubMu   sync.Mutex
	stubs    = map[string][]byte{}
	stubHome string
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kryptcode-stub")
	if err != nil {
		panic(err)
	}
	stubHome = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func buildStub(t *testing.T, version string) []byte {
	t.Helper()
	stubMu.Lock()
	defer stubMu.Unlock()
	if b, ok := stubs[version]; ok {
		return b
	}
	src := filepath.Join(stubHome, "main.go")
	if err := os.WriteFile(src, []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	// A test binary built elsewhere can bring its stubs along.
	if dir := os.Getenv("KRYPTCODE_TEST_STUBS"); dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, version))
		if err != nil {
			t.Fatal(err)
		}
		stubs[version] = b
		return b
	}
	out := filepath.Join(stubHome, version+".exe")
	cmd := exec.Command("go", "build", "-ldflags", "-s -w -X main.version="+version, "-o", out, src)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the stub: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	stubs[version] = b
	return b
}

// release is a server in GitHub's layout with one or more releases.
type release struct {
	mu       sync.Mutex        // for files and latest
	files    map[string][]byte // "v1.0.0/name"
	latest   string
	requests atomic.Int32
	*httptest.Server
}

func archiveName(version string) string {
	ext := "tar.gz"
	if windows {
		ext = "zip"
	}
	return fmt.Sprintf("kryptcode_%s_%s_%s.%s", version, runtime.GOOS, runtime.GOARCH, ext)
}

func pack(t *testing.T, binary []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if windows {
		z := zip.NewWriter(&buf)
		for name, data := range map[string][]byte{"README.md": []byte("readme"), "kryptcode.exe": binary} {
			w, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(data)
		}
		z.Close()
		return buf.Bytes()
	}
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	for name, data := range map[string][]byte{"README.md": []byte("readme"), "kryptcode": binary} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	w.Close()
	g.Close()
	return buf.Bytes()
}

func (r *release) add(t *testing.T, version string, binary []byte) {
	t.Helper()
	a := pack(t, binary)
	name := archiveName(version)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files["v"+version+"/"+name] = a
	// The SBOM line checks that only the exact name matches.
	r.files["v"+version+"/checksums.txt"] = fmt.Appendf(nil, "%064x  %s.sbom.json\n%x  %s\n", 0, name, sha256.Sum256(a), name)
	r.files["v"+version+"/checksums.txt.pem"] = []byte("pem")
	r.files["v"+version+"/checksums.txt.sig"] = []byte("sig")
	r.latest = "v" + version
}

// put replaces a file, or removes it if data is nil.
func (r *release) put(name string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if data == nil {
		delete(r.files, name)
		return
	}
	r.files[name] = data
}

func newRelease(t *testing.T, versions ...string) *release {
	t.Helper()
	r := &release{files: map[string][]byte{}}
	for _, v := range versions {
		r.add(t, v, buildStub(t, v))
	}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.requests.Add(1)
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case q.URL.Path == "/latest" && r.latest != "":
			http.Redirect(w, q, "/tag/"+r.latest, http.StatusFound)
		case strings.HasPrefix(q.URL.Path, "/tag/"):
			fmt.Fprint(w, "release page")
		case strings.HasPrefix(q.URL.Path, "/download/"):
			b, ok := r.files[strings.TrimPrefix(q.URL.Path, "/download/")]
			if !ok {
				http.NotFound(w, q)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(b)
		default:
			http.NotFound(w, q)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

// box is a home folder and an install folder of its own. Its names have a
// space, as many Windows user folders do.
type box struct {
	t    *testing.T
	home string
	dir  string
	bin  string
	env  map[string]string
}

func newBox(t *testing.T, r *release) *box {
	t.Helper()
	root := filepath.Join(t.TempDir(), "a user")
	b := &box{t: t, home: filepath.Join(root, "home"), dir: filepath.Join(root, "my tools", "bin")}
	b.bin = filepath.Join(b.dir, "kryptcode")
	if windows {
		b.bin += ".exe"
	}
	tmp := filepath.Join(root, "tmp")
	for _, d := range []string{b.home, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.env = map[string]string{
		"HOME": b.home, "TMPDIR": tmp, "TMP": tmp, "TEMP": tmp, "SHELL": "/bin/bash",
		"KRYPTCODE_CONFIG":        filepath.Join(b.home, ".kryptcode", "kryptcode.yaml"),
		"KRYPTCODE_INSTALL_DIR":   b.dir,
		"KRYPTCODE_DOWNLOAD_BASE": r.URL,
		"KRYPTCODE_VERSION":       "", "KRYPTCODE_NO_INIT": "1", "KRYPTCODE_NO_PATH": "1",
		"KRYPTCODE_NO_COSIGN": "", "CI": "", "SUDO_USER": "", "ZDOTDIR": "", "CDPATH": "",
	}
	return b
}

func (b *box) environ() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := b.env[k]; !ok && (!windows || !strings.EqualFold(k, "Path") || b.env["PATH"] == "") {
			env = append(env, kv)
		}
	}
	for k, v := range b.env {
		env = append(env, k+"="+v)
	}
	return env
}

// powershells lists the PowerShells to test with.
func powershells() []string {
	if p := os.Getenv("KRYPTCODE_TEST_POWERSHELL"); p != "" {
		return []string{p}
	}
	var found []string
	for _, p := range []string{"powershell", "pwsh"} {
		if _, err := exec.LookPath(p); err == nil {
			found = append(found, p)
		}
	}
	return found
}

func (b *box) command(script string, args ...string) *exec.Cmd {
	b.t.Helper()
	var cmd *exec.Cmd
	if windows {
		shell := b.env["POWERSHELL_UNDER_TEST"]
		if shell == "" {
			shell = powershells()[0]
		}
		text := "Get-Content -Raw -LiteralPath '" + script + "' | Invoke-Expression"
		if len(args) > 0 {
			text = "& ([scriptblock]::Create((Get-Content -Raw -LiteralPath '" + script + "'))) " + strings.Join(args, " ")
		}
		cmd = exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", text)
	} else {
		shell := os.Getenv("KRYPTCODE_TEST_SH")
		if shell == "" {
			shell = "sh"
		}
		f, err := os.Open(script)
		if err != nil {
			b.t.Fatal(err)
		}
		b.t.Cleanup(func() { f.Close() })
		words := append(strings.Fields(shell), "-s", "--")
		cmd = exec.Command(words[0], append(words[1:], args...)...)
		cmd.Stdin = f // as in curl | sh
	}
	cmd.Env = b.environ()
	return cmd
}

func scriptPath(t *testing.T) string {
	t.Helper()
	name := "install.sh"
	if windows {
		name = "install.ps1"
	}
	p, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (b *box) run(args ...string) (string, error) {
	b.t.Helper()
	out, err := b.command(scriptPath(b.t), args...).CombinedOutput()
	return string(out), err
}

func (b *box) install(args ...string) string {
	b.t.Helper()
	out, err := b.run(args...)
	if err != nil {
		b.t.Fatalf("install failed: %v\n%s", err, out)
	}
	return out
}

func (b *box) refuses(want string, args ...string) {
	b.t.Helper()
	out, err := b.run(args...)
	if err == nil {
		b.t.Errorf("install succeeded, want a failure with %q\n%s", want, out)
	}
	b.has(out, want)
}

// has compares without line breaks, since PowerShell wraps error text.
func (b *box) has(out string, wants ...string) {
	b.t.Helper()
	flat := func(s string) string { return strings.Join(strings.Fields(s), "") }
	for _, w := range wants {
		if !strings.Contains(flat(out), flat(w)) {
			b.t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func (b *box) version(want string) {
	b.t.Helper()
	out, err := exec.Command(b.bin, "version").CombinedOutput()
	if got := strings.TrimSpace(string(out)); err != nil || got != "kryptcode "+want {
		b.t.Errorf("installed binary says %q, %v; want version %s", got, err, want)
	}
}

// clean checks that nothing but the binary was left behind.
func (b *box) clean(want ...string) {
	b.t.Helper()
	var got []string
	entries, _ := os.ReadDir(b.dir)
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		b.t.Errorf("install folder holds %q, want %q", got, want)
	}
	entries, _ = os.ReadDir(b.env["TMPDIR"])
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tmp.") || strings.HasPrefix(e.Name(), "kryptcode-") {
			b.t.Errorf("left %s in the temporary folder", e.Name())
		}
	}
}

func each(t *testing.T, f func(t *testing.T, setup func(*box))) {
	if !windows {
		if _, err := exec.LookPath("curl"); err != nil {
			t.Skip("no curl")
		}
		f(t, func(*box) {})
		return
	}
	shells := powershells()
	if len(shells) == 0 {
		t.Skip("no PowerShell")
	}
	for _, s := range shells {
		t.Run(strings.TrimSuffix(filepath.Base(s), ".exe"), func(t *testing.T) {
			f(t, func(b *box) { b.env["POWERSHELL_UNDER_TEST"] = s })
		})
	}
}

func TestInstall(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0", "1.1.0")
		b := newBox(t, r)
		setup(b)
		name := filepath.Base(b.bin)

		out := b.install()
		b.version("1.1.0")
		b.clean(name)
		b.has(out, "SHA-256 matches checksums.txt", "Installed kryptcode 1.1.0 to "+b.bin, "not on your PATH", "init", "https://kryptcode.com/docs/quickstart")

		b.env["KRYPTCODE_VERSION"] = "1.0.0" // without the v, and older
		out = b.install()
		b.version("1.0.0")
		b.clean(name)
		b.has(out, "Replaced kryptcode 1.1.0 with 1.0.0")

		out = b.install()
		b.has(out, "Installed kryptcode 1.0.0")
		b.clean(name)
	})
}

func TestInstallOverRunningCopy(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		b := newBox(t, r)
		setup(b)
		b.install()
		running := exec.Command(b.bin, "wait")
		stdout, err := running.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := running.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := make(chan struct{})
		go func() {
			io.ReadAll(stdout)
			running.Wait()
			close(stopped)
		}()
		time.Sleep(300 * time.Millisecond)

		r.add(t, "1.1.0", buildStub(t, "1.1.0"))
		b.has(b.install(), "Replaced kryptcode 1.0.0 with 1.1.0")
		b.version("1.1.0")
		select {
		case <-stopped:
			t.Error("the running copy was stopped")
		default:
		}
		running.Process.Kill()
		<-stopped
		b.install() // clears what the running copy held open
		b.clean(filepath.Base(b.bin))
	})
}

func TestInstallRefuses(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0", "1.1.0")
		b := newBox(t, r)
		setup(b)
		b.env["KRYPTCODE_VERSION"] = "v1.0.0"
		b.install()
		// Whatever goes wrong next, 1.0.0 stays in place.
		b.env["KRYPTCODE_VERSION"] = "v1.1.0"
		name := archiveName("1.1.0")
		good := r.files["v1.1.0/checksums.txt"]
		archive := r.files["v1.1.0/"+name]

		r.put("v1.1.0/"+name, append(bytes.Clone(archive), 0))
		b.refuses("checksum mismatch for " + name)
		r.put("v1.1.0/"+name, archive)

		r.put("v1.1.0/checksums.txt", []byte(strings.Repeat("0", 64)+"  other.tar.gz\n"))
		b.refuses(name + " is not listed in checksums.txt")
		r.put("v1.1.0/checksums.txt", nil)
		b.refuses("download failed")
		r.put("v1.1.0/checksums.txt", good)

		r.add(t, "1.2.0", []byte("not a program"))
		b.env["KRYPTCODE_VERSION"] = "v1.2.0"
		b.refuses("does not run on this")

		b.env["KRYPTCODE_VERSION"] = "v9.9.9"
		b.refuses("download failed")
		for _, bad := range []string{"main", "v1.0.0/../v1.1.0", "v1 0"} {
			b.env["KRYPTCODE_VERSION"] = bad
			b.refuses("version must look like v1.2.3")
		}
		r.mu.Lock()
		r.latest = ""
		r.mu.Unlock()
		b.env["KRYPTCODE_VERSION"] = ""
		b.refuses("could not find the latest release")

		b.version("1.0.0")
		b.clean(filepath.Base(b.bin))
	})
}

func TestInstallBadTargets(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		b := newBox(t, r)
		setup(b)
		if err := os.MkdirAll(b.bin, 0o755); err != nil {
			t.Fatal(err)
		}
		b.refuses("is a folder")
		file := filepath.Join(b.home, "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		b.env["KRYPTCODE_INSTALL_DIR"] = filepath.Join(file, "bin")
		b.refuses("cannot create")
	})
}

func TestInstallFlags(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0", "1.1.0")
		b := newBox(t, r)
		setup(b)
		b.env["KRYPTCODE_INSTALL_DIR"] = ""
		other := filepath.Join(b.home, "other dir")
		dry, args := "--dry-run", []string{"--version", "v1.0.0", "--dir", other}
		if windows {
			dry, args = "-DryRun", []string{"-Version", "v1.0.0", "-Dir", "'" + other + "'"}
		}
		b.has(b.install(append(args, dry)...), "would download", archiveName("1.0.0"), "would install")
		if _, err := os.Stat(other); err == nil {
			t.Error("a dry run created the folder")
		}
		b.install(args...)
		b.bin = filepath.Join(other, filepath.Base(b.bin))
		b.version("1.0.0")
	})
}

func TestInstallMessages(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		b := newBox(t, r)
		setup(b)
		b.install()

		// A copy from elsewhere that comes first on PATH.
		first := filepath.Join(b.home, "gobin")
		if err := os.MkdirAll(first, 0o755); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(first, filepath.Base(b.bin))
		if err := os.WriteFile(other, buildStub(t, "1.0.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		path := os.Getenv("PATH")
		sep := string(os.PathListSeparator)
		b.env["PATH"] = first + sep + b.dir + sep + path
		b.has(b.install(), "Another copy comes first on your PATH: "+other)
		b.env["PATH"] = b.dir + sep + first + sep + path
		if out := b.install(); strings.Contains(out, "Another copy") || strings.Contains(out, "not on your PATH") {
			t.Errorf("a warning for a good PATH:\n%s", out)
		}

		// With a config in place there is nothing to set up.
		if err := os.MkdirAll(filepath.Dir(b.env["KRYPTCODE_CONFIG"]), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b.env["KRYPTCODE_CONFIG"], []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := b.install()
		b.has(out, "Your setup is unchanged")
		if strings.Contains(out, "Next:") {
			t.Errorf("suggests init over an existing setup:\n%s", out)
		}
	})
}

func TestInstallCosign(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		b := newBox(t, r)
		setup(b)
		tools := filepath.Join(b.home, "tools")
		if err := os.MkdirAll(tools, 0o755); err != nil {
			t.Fatal(err)
		}
		b.env["PATH"] = tools + string(os.PathListSeparator) + os.Getenv("PATH")
		// Messages of cosign 3.1.7 for this release.
		const (
			warning = `WARNING: Could not fetch trusted_root.json from the TUF repository. Continuing with individual targets. Error from TUF: tuf refresh failed: Get "https://tuf-repo-cdn.sigstore.dev/17.root.json": dial tcp: lookup tuf-repo-cdn.sigstore.dev: no such host`
			tuf     = `Error: setting up clients and keys: getting rekor public keys: updating local metadata and targets: error updating to TUF remote mirror: tuf: failed to download 13.root.json: Get "https://tuf-repo-cdn.sigstore.dev/13.root.json": dial tcp: lookup tuf-repo-cdn.sigstore.dev: no such host`
			rekor   = `Error: searching log query: Post "https://rekor.sigstore.dev/api/v1/log/entries/retrieve": giving up after 4 attempt(s): dial tcp: i/o timeout`
			badSig  = `Error: invalid signature when validating ASN.1 encoded signature`
			badID   = `Error: none of the expected identities matched what was in the certificate, got subjects [https://github.com/someone/else/.github/workflows/release.yml@refs/tags/v1] with issuer https://token.actions.githubusercontent.com`
		)
		fake := func(code int, lines ...string) {
			said := filepath.Join(tools, "said.txt")
			if err := os.WriteFile(said, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			name, text := "cosign", fmt.Sprintf("#!/bin/sh\ncat '%s' >&2\nexit %d\n", said, code)
			if windows {
				name, text = "cosign.bat", fmt.Sprintf("@type \"%%~dp0said.txt\" 1>&2\r\n@exit /b %d\r\n", code)
			}
			if err := os.WriteFile(filepath.Join(tools, name), []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range []struct {
			said []string
			want string
			out  bool // offers the way to skip cosign
		}{
			{[]string{badSig}, "does not verify", false},
			{[]string{warning, "", badSig}, "does not verify", false},
			{[]string{badID}, "does not verify", false},
			{[]string{""}, "does not verify", false},
			{[]string{warning, tuf}, "could not check the signature", true},
			{[]string{rekor}, "could not check the signature", true},
			{[]string{"Error: unknown flag: --certificate"}, "could not check the signature", true},
		} {
			fake(1, c.said...)
			out, err := b.run()
			if err == nil {
				t.Errorf("installed although cosign said %q", c.said)
			}
			b.has(out, append(c.said, c.want)...)
			if strings.Contains(out, "KRYPTCODE_NO_COSIGN") != c.out {
				t.Errorf("mentions KRYPTCODE_NO_COSIGN: %v, want %v\n%s", !c.out, c.out, out)
			}
			b.clean()
		}
		b.env["KRYPTCODE_NO_COSIGN"] = "1"
		b.has(b.install(), "Not checking the release signature", "SHA-256 matches")
		b.env["KRYPTCODE_NO_COSIGN"] = ""
		flag := "--no-cosign"
		if windows {
			flag = "-NoCosign"
		}
		b.has(b.install(flag), "Not checking the release signature")
		fake(0, warning)
		b.has(b.install(), "Signature on checksums.txt verified with cosign")
		b.version("1.0.0")
	})
}

// Releases come over https, or from this computer in a test.
func TestInstallDownloadBase(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		b := newBox(t, newRelease(t, "1.0.0"))
		setup(b)
		for _, bad := range []string{"http://example.com", "http://127.0.0.1:80@example.com", "http://localhost.example.com:80", "ftp://example.com", "file:///tmp"} {
			b.env["KRYPTCODE_DOWNLOAD_BASE"] = bad
			b.refuses("KRYPTCODE_DOWNLOAD_BASE")
		}
		b.clean()
	})
}

// Folders that a careless cd would look for elsewhere.
func TestInstallRelativeDir(t *testing.T) {
	if windows {
		t.Skip("install.sh only")
	}
	each(t, func(t *testing.T, _ func(*box)) {
		b := newBox(t, newRelease(t, "1.0.0"))
		elsewhere := filepath.Join(b.home, "elsewhere")
		for _, dir := range []string{"rel/bin", "-", "-P"} {
			if err := os.MkdirAll(filepath.Join(elsewhere, dir), 0o755); err != nil {
				t.Fatal(err)
			}
			b.env["CDPATH"], b.env["OLDPWD"] = elsewhere, elsewhere
			cmd := b.command(scriptPath(t), "--dir", dir)
			cmd.Dir = b.home
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("--dir %s: %v\n%s", dir, err, out)
			}
			b.dir = filepath.Join(b.home, dir)
			b.bin = filepath.Join(b.dir, "kryptcode")
			b.version("1.0.0")
		}
	})
}

// A download that is cut off after any line must not do anything.
func TestInstallCutOff(t *testing.T) {
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		b := newBox(t, r)
		setup(b)
		text, err := os.ReadFile(scriptPath(t))
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.SplitAfter(bytes.TrimRight(text, "\r\n"), []byte("\n"))
		step := 1
		if windows {
			step = 40 // PowerShell starts slowly
		}
		for n := len(lines) - 1; n > 0; n -= step {
			cut := filepath.Join(b.home, "cut")
			if err := os.WriteFile(cut, bytes.Join(lines[:n], nil), 0o600); err != nil {
				t.Fatal(err)
			}
			b.command(cut).Run()
			if r.requests.Load() != 0 {
				t.Fatalf("the first %d lines alone started a download", n)
			}
		}
		b.clean()
	})
}

// The user PATH lives in the registry, so this runs only where that is fine.
func TestInstallWindowsPath(t *testing.T) {
	if !windows || (os.Getenv("CI") == "" && os.Getenv("KRYPTCODE_TEST_USER_PATH") == "") {
		t.Skip("changes the user PATH; runs on Windows with CI or KRYPTCODE_TEST_USER_PATH set")
	}
	reg := func(args ...string) string {
		out, err := exec.Command("reg", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("reg %q: %v\n%s", args, err, out)
		}
		return string(out)
	}
	const key = `HKCU\Environment`
	backup := filepath.Join(t.TempDir(), "env.reg")
	reg("export", key, backup)
	t.Cleanup(func() {
		exec.Command("reg", "delete", key, "/v", "Path", "/f").Run()
		reg("import", backup)
	})
	each(t, func(t *testing.T, setup func(*box)) {
		r := newRelease(t, "1.0.0")
		for _, c := range []struct{ kind, before string }{
			{"REG_EXPAND_SZ", `%USERPROFILE%\bin;C:\two words`},
			{"REG_SZ", `C:\one;`},
			{"", ""},
		} {
			b := newBox(t, r)
			setup(b)
			b.env["KRYPTCODE_NO_PATH"] = ""
			exec.Command("reg", "delete", key, "/v", "Path", "/f").Run()
			want := b.dir
			if c.kind != "" {
				reg("add", key, "/v", "Path", "/t", c.kind, "/d", c.before, "/f")
				want = strings.TrimSuffix(c.before, ";") + ";" + b.dir
			}
			b.has(b.install(), "Added "+b.dir+" to your user PATH")
			for range 2 {
				got := reg("query", key, "/v", "Path")
				kind := c.kind
				if kind == "" {
					kind = "REG_EXPAND_SZ"
				}
				if !strings.Contains(got, kind) || !strings.HasSuffix(strings.TrimSpace(got), kind+"    "+want) {
					t.Errorf("Path is\n%s\nwant %s %s", got, kind, want)
				}
				b.install() // a second time changes nothing
			}
			if all := reg("query", key); strings.Contains(all, "KRYPTCODE_") {
				t.Errorf("left a variable behind:\n%s", all)
			}
		}
	})
}
