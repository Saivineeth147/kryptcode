// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Command wasm builds the kryptcode scan rules for the browser, for the
// repository checker on kryptcode.com. It registers one function,
// kryptcodeScan(files), where files maps repository-relative paths to
// file text, and returns the result as JSON. Build it with
// site/scripts/build-scan-wasm.sh.
package main

import (
	"encoding/json"
	"fmt"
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
	if len(args) != 1 || args[0].Type() != js.TypeObject {
		b, _ := json.Marshal(output{Error: "kryptcodeScan needs one object of path: text"})
		return string(b)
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
	res, err := scan.Memory(files)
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

func main() {
	js.Global().Set("kryptcodeScan", js.FuncOf(scanFiles))
	if ready := js.Global().Get("onKryptcodeScanReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {}
}
