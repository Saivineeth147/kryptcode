// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

// curl on Windows (Windows' own curl.exe and the one in Git Bash) uses
// Schannel. Schannel ignores CURL_CA_BUNDLE and SSL_CERT_FILE, and refuses a
// certificate whose revocation it cannot check, which is every certificate
// from the KryptCode CA. So on Windows, env and exec point CURL_HOME at a curl
// config that names the CA file and checks revocation only where it can.
var needCurlHome = runtime.GOOS == "windows"

// curlConfig is the curl config for agents: trust the bundle, and do not
// refuse a certificate only because its revocation cannot be checked.
func curlConfig(bundle string) []byte {
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(filepath.ToSlash(bundle))
	return []byte("# Written by kryptcode for agents it starts (CURL_HOME). It is rewritten as needed.\n" +
		"cacert = \"" + q + "\"\n" +
		"ssl-revoke-best-effort\n")
}

// asciiName returns a name for path that every program can read. On Windows,
// curl and Python's ssl take a path from a config file or the environment for
// text in the system's old code page, so a folder such as C:\Users\Zoë has to
// go by the short name that Windows keeps for it. Without one, the path stays
// as it is.
func asciiName(path string) string {
	if isASCII(path) {
		return path
	}
	if short := shortName(path); isASCII(short) && short != "" {
		return short
	}
	return path
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// writeCurlHome writes the config as .curlrc and _curlrc (older Windows curl
// reads only _curlrc) in DIR/curl and returns that folder. Files that already
// hold the config are left alone.
func writeCurlHome(dir, bundle string) (string, error) {
	home := filepath.Join(dir, "curl")
	if err := fsutil.MkdirPrivate(home); err != nil {
		return "", err
	}
	want := curlConfig(bundle)
	for _, name := range []string{".curlrc", "_curlrc"} {
		p := filepath.Join(home, name)
		if have, err := os.ReadFile(p); err == nil && bytes.Equal(have, want) {
			continue
		}
		if err := fsutil.WriteFileAtomic(p, want, 0o644); err != nil {
			return "", err
		}
	}
	return asciiName(home), nil
}

// trustForGit makes Git for Windows use the file that GIT_SSL_CAINFO names
// when it was set up to use Schannel. It ignores that file otherwise, and
// refuses certificates whose revocation it cannot check. Both settings mean
// nothing to a Git that uses OpenSSL. They go after the ones that are already
// passed in this way (GIT_CONFIG_COUNT), since the last one counts.
func trustForGit(env map[string]string, getenv func(string) string) {
	n := 0
	if v := getenv("GIT_CONFIG_COUNT"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 0 {
			return // Git refuses this itself, and says why.
		}
	}
	for _, kv := range [][2]string{{"http.schannelUseSSLCAInfo", "true"}, {"http.schannelCheckRevoke", "false"}} {
		i := strconv.Itoa(n)
		env["GIT_CONFIG_KEY_"+i], env["GIT_CONFIG_VALUE_"+i] = kv[0], kv[1]
		n++
	}
	env["GIT_CONFIG_COUNT"] = strconv.Itoa(n)
}
