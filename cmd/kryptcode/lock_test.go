// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

// Before a locked start on macOS, exec asks the gateway. Only a clear "no
// program shows one" may let the agent start.
func TestAskExposed(t *testing.T) {
	var problem error
	check := func() error { return problem }
	ask := func(path, token string) error {
		c, err := config.Load(path, func(string) string { return "ghp_doctor_test_value_1234" })
		if err != nil {
			t.Fatal(err)
		}
		return askExposed(c, []string{"A=b", "HTTPS_PROXY=http://a:" + token + "@" + c.Listen})
	}
	want := func(name string, err error, text string) {
		t.Helper()
		if (text == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), text) {
			t.Errorf("%s: got %v, want %q", name, err, text)
		}
	}
	path, stop := doctorSetup(t, check)
	want("nothing shown", ask(path, "tok-a"), "")
	want("wrong token", ask(path, "tok-b"), "did not answer")
	stop()
	want("gateway down", ask(path, "tok-a"), "Start kryptcode run")
	problem = errors.New("process 7 (x) has one")
	path, _ = doctorSetup(t, check)
	want("one shown", ask(path, "tok-a"), "process 7 (x) has one")
	path, _ = doctorSetup(t)
	want("a gateway that cannot check", ask(path, "tok-a"), "Restart kryptcode run")
	c, err := config.Load(path, func(string) string { return "ghp_doctor_test_value_1234" })
	if err != nil {
		t.Fatal(err)
	}
	want("no proxy address", askExposed(c, []string{"A=b"}), "no proxy address")
}
