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

func (s *Server) serveDoctor(w http.ResponseWriter, tgt target, agent string, ev *audit.Event) {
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
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rep)
	ev.Kind, ev.Decision, ev.Rule, ev.Status = "doctor", "allow", "doctor", http.StatusOK
	ev.DurationMS = time.Since(ev.Time).Milliseconds()
	s.audit.Log(*ev)
}
