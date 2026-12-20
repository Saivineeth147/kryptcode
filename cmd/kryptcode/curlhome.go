// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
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

// writeCurlHome writes the config as .curlrc and _curlrc (older Windows curl
// reads only _curlrc) in DIR/curl and returns that folder. Files that already
// hold the config are left alone.
func writeCurlHome(dir, bundle string) (string, error) {
	home := filepath.Join(dir, "curl")
	if err := os.MkdirAll(home, 0o700); err != nil {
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
	return home, nil
}
