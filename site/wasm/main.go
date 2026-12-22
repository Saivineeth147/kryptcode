// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Command wasm builds the kryptcode scan rules for the browser, for the
// repository checker on kryptcode.com. It registers one function,
// kryptcodeScan(files, repo), where files maps repository-relative paths
// to file text and repo is the optional owner/name, and returns the result
// as JSON. Build it with
// site/scripts/build-scan-wasm.sh.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"syscall/js"

	"github.com/Saivineeth147/kryptcode/internal/scan"
)

type output struct {
	*scan.Result
	Rules []scan.RuleInfo `json:"rules"`
	Error string          `json:"error,omitempty"`
}

func scanFiles(_ js.Value, args []js.Value) (ret any) {
	defer func() {
		if r := recover(); r != nil {
			b, _ := json.Marshal(output{Error: fmt.Sprint("the scanner stopped: ", r)})
			ret = string(b)
		}
	}()
	if len(args) < 1 || len(args) > 2 || args[0].Type() != js.TypeObject {
		b, _ := json.Marshal(output{Error: "kryptcodeScan needs one object of path: text, and optionally the owner/name"})
		return string(b)
	}
	var opts scan.Options
	if len(args) == 2 && args[1].Type() == js.TypeString {
		opts.Repo = validRepo(args[1].String())
	}
	keys := js.Global().Get("Object").Call("keys", args[0])
	files := make(map[string][]byte, keys.Length())
	for i := 0; i < keys.Length(); i++ {
		k := keys.Index(i).String()
		v := args[0].Get(k)
		if v.Type() != js.TypeString {
			continue
		}
		files[k] = []byte(v.String())
	}
	res, err := scan.MemoryWith(files, opts)
	out := output{Result: res, Rules: scan.Rules}
	if err != nil {
		out.Error = err.Error()
	}
	if out.Result != nil && out.Findings == nil {
		out.Findings = []scan.Finding{}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// validRepo returns s when it looks like a GitHub owner/name, else "".
// A name that is not a real repository name only makes repository tests
// come out unclear, never wrongly decided.
func validRepo(s string) string {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || owner == "" || name == "" || len(s) > 140 {
		return ""
	}
	for _, r := range s {
		ok := r == '/' || r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !ok {
			return ""
		}
	}
	if strings.Count(s, "/") != 1 {
		return ""
	}
	return s
}

func main() {
	js.Global().Set("kryptcodeScan", js.FuncOf(scanFiles))
	if ready := js.Global().Get("onKryptcodeScanReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {}
}
