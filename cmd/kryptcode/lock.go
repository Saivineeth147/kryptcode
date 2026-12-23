// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/lock"
)

// portList is a flag that can be given more than once.
type portList []int

func (l *portList) String() string {
	var s []string
	for _, p := range *l {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ",")
}

func (l *portList) Set(v string) error {
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("must be a port from 1 to 65535")
	}
	*l = append(*l, p)
	return nil
}

// insideLock changes the proxy settings to the address where the lock offers
// the gateway to the agent: its own loopback, if it has one, whatever the
// config listens on.
func insideLock(env map[string]string) error {
	if !lock.OwnLoopback {
		return nil
	}
	u, err := url.Parse(env["HTTPS_PROXY"])
	if err != nil {
		return err
	}
	old := u.String()
	u.Host = net.JoinHostPort("127.0.0.1", u.Port())
	for k, v := range env {
		if v == old {
			env[k] = u.String()
		}
	}
	return nil
}

// newLock prepares the lock for the agent that argv starts.
func newLock(c *config.Config, argv, env []string, ports []int) (*lock.Lock, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return lock.New(lock.Options{
		Argv: argv, Env: env, Home: home,
		Dir: filepath.Dir(c.Path), Show: []string{"ca.pem", "ca-bundle.pem"},
		Hide:    []string{c.Home, filepath.Dir(homeConfigPath())},
		Private: append([]string{c.Path, c.AuditLog}, c.PrivateFiles...),
		Reveals: revealer(c),
		Gateway: dialAddr(c.Listen), LocalPorts: ports,
	})
}

// credentialVars reports which variables of this process hold a credential
// of KryptCode's: those named in the config, and copies under other names.
func credentialVars(c *config.Config) func(name string) bool {
	reveals := revealer(c)
	return func(name string) bool { return reveals(name+"="+os.Getenv(name)) != "" }
}

// revealer returns a function that names the credential that a text, such as
// NAME=value, gives away. The tokens of agents are left out: every agent has
// its own in its environment.
func revealer(c *config.Config) func(text string) string {
	named, placeholders := map[string]bool{}, map[string]bool{"": true}
	for _, k := range c.PrivateEnv {
		named[k] = true
	}
	for _, s := range c.Secrets.List() {
		placeholders[s.Placeholder] = true
		if s.FromEnv != "" {
			named[s.FromEnv] = true
		}
	}
	vals := slices.DeleteFunc(c.PrivateValues(os.Getenv, ""), func(v config.PrivateValue) bool { return strings.HasPrefix(v.Label, "token of agent ") })
	return func(text string) string {
		if k, v, ok := strings.Cut(text, "="); ok && named[k] && !placeholders[v] {
			return k
		}
		for _, v := range vals {
			if strings.Contains(text, v.Value) {
				return "the " + v.Label
			}
		}
		return ""
	}
}

// knowsLocked is knows for a locked start: an agent may have changed its own
// program in an earlier session, so not even this runs it outside the lock.
func knowsLocked(c *config.Config) optionCheck {
	return func(bin, option string, env []string) bool {
		l, err := newLock(c, []string{bin, option, "--version"}, env, nil)
		if err != nil {
			return true // the real start will fail the same way and say why
		}
		defer l.Close()
		if err := l.Start(); err != nil {
			return true
		}
		late := time.AfterFunc(10*time.Second, func() { _ = l.Cmd.Process.Kill() })
		defer late.Stop()
		return !isUsageError(l.Cmd.Wait())
	}
}

// notStarted makes plain that the agent is not running without the lock.
func notStarted(err error) error {
	return fmt.Errorf("--lock: %w. The agent was not started", err)
}

// configGone reports whether err means that there is no config to read here,
// which is also how it looks inside the lock.
func configGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) && lock.Inside()
}

// noConfig is the error for a config that is not there, or that an agent
// inside the lock asks for.
func noConfig(path string) error {
	if lock.Inside() {
		return fmt.Errorf("the lock hides KryptCode's config and audit log from agents. Run this in a terminal outside the agent")
	}
	return fmt.Errorf("no config at %s; run: kryptcode init", path)
}
