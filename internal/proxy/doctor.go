// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
)

// DoctorHost is a name that never resolves (RFC 2606). A request to it
// through the gateway is answered by KryptCode itself, so `kryptcode doctor`
// can check the agent's token and the CA without sending anything out.
const DoctorHost = "doctor.kryptcode.invalid"

// ExposedPath on DoctorHost asks whether another program shows one of the
// secrets. exec --lock asks before it starts an agent on macOS, where every
// program of the user can read the environment of every other. Only the
// gateway knows all the values: those from the keychain are nowhere else.
const ExposedPath = "/exposed"

// ExposedReport is the answer. It never carries a value or a secret's name.
type ExposedReport struct {
	Checked bool   `json:"checked"`           // false: this gateway cannot tell
	Problem string `json:"problem,omitempty"` // empty: no program shows one
}

// exposedEvery is how often the answer is found anew. In between it is
// repeated, so that asking cannot be used to try many guesses quickly.
const exposedEvery = time.Second

func (s *Server) exposedReport() ExposedReport {
	if s.exposed == nil {
		return ExposedReport{}
	}
	s.exposedMu.Lock()
	defer s.exposedMu.Unlock()
	if s.exposedAt.IsZero() || time.Since(s.exposedAt) >= exposedEvery {
		s.exposedLast = ExposedReport{Checked: true}
		if err := s.exposed(); err != nil {
			s.exposedLast.Problem = err.Error()
		}
		s.exposedAt = time.Now()
	}
	return s.exposedLast
}

// DoctorReport is the answer to a doctor request. It names secrets but never
// carries a value.
type DoctorReport struct {
	Agent   string         `json:"agent"`
	TLS     bool           `json:"tls"`
	Secrets []DoctorSecret `json:"secrets"`
}

// DoctorSecret is one secret this agent may use.
type DoctorSecret struct {
	Name        string   `json:"name"`
	Placeholder string   `json:"placeholder"`
	Hosts       []string `json:"hosts"`
	Loaded      bool     `json:"loaded"` // false: the gateway has no value for it
	OAuth       bool     `json:"oauth,omitempty"`
}

func (s *Server) serveDoctor(w http.ResponseWriter, r *http.Request, tgt target, agent string, ev *audit.Event) {
	defer func() {
		ev.Kind, ev.Decision, ev.Rule, ev.Status = "doctor", "allow", "doctor", http.StatusOK
		ev.DurationMS = time.Since(ev.Time).Milliseconds()
		s.audit.Log(*ev)
	}()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == ExposedPath {
		_ = json.NewEncoder(w).Encode(s.exposedReport())
		return
	}
	rep := DoctorReport{Agent: agent, TLS: tgt.scheme == "https", Secrets: []DoctorSecret{}}
	for _, sec := range s.cfg.Secrets.List() {
		if len(sec.Agents) > 0 && !slices.Contains(sec.Agents, agent) {
			continue
		}
		d := DoctorSecret{Name: sec.Name, Placeholder: sec.Placeholder, Loaded: len(sec.Value) > 0 || sec.Dynamic, OAuth: sec.Dynamic, Hosts: []string{}}
		for _, h := range sec.Hosts {
			d.Hosts = append(d.Hosts, h.Raw)
		}
		rep.Secrets = append(rep.Secrets, d)
	}
	_ = json.NewEncoder(w).Encode(rep)
}
