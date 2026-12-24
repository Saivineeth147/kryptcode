// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package audit writes one JSON line per request decision.
package audit

import (
	"encoding/json"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

// Event is one audit record. Paths and headers are recorded in the form
// the agent sent them, with placeholders, never with real secrets.
type Event struct {
	Time                time.Time `json:"time"`
	ID                  string    `json:"id"`
	Agent               string    `json:"agent"`
	Kind                string    `json:"kind"` // request or tunnel
	Method              string    `json:"method,omitempty"`
	Scheme              string    `json:"scheme,omitempty"`
	Host                string    `json:"host"`
	Port                int       `json:"port,omitempty"`
	Path                string    `json:"path,omitempty"`
	Decision            string    `json:"decision"` // allow or deny
	Reason              string    `json:"reason,omitempty"`
	Rule                string    `json:"rule,omitempty"`
	SecretsUsed         []string  `json:"secrets_used,omitempty"`
	UnboundPlaceholders []string  `json:"unbound_placeholders,omitempty"`
	Status              int       `json:"status,omitempty"`
	ResponseRedactions  int64     `json:"response_redactions,omitempty"`
	BytesToAgent        int64     `json:"bytes_to_agent,omitempty"`
	DurationMS          int64     `json:"duration_ms"`
	MCPServer           string    `json:"mcp_server,omitempty"`
	MCPTools            []string  `json:"mcp_tools,omitempty"`
	Notes               []string  `json:"notes,omitempty"`
	Error               string    `json:"error,omitempty"`
}

// Logger appends events to a writer. Every line passes through redact
// before it is written, as a last guard against a secret reaching the log.
type Logger struct {
	// OnError, if set, is told about failed writes. Proxying goes on
	// either way, but the operator should know the log has gaps.
	OnError func(error)

	mu     sync.Mutex
	w      io.Writer
	c      io.Closer
	redact func(string) string
}

// Open appends to path, creating it with mode 0600.
func Open(path string, redact func(string) string) (*Logger, error) {
	if err := fsutil.MkdirPrivate(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := fsutil.OpenAppend(path)
	if err != nil {
		return nil, err
	}
	return &Logger{w: f, c: f, redact: redact}, nil
}

// New writes to w (used in tests).
func New(w io.Writer, redact func(string) string) *Logger {
	return &Logger{w: w, redact: redact}
}

// Log writes one event.
func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	line := string(b)
	if l.redact != nil {
		line = l.redact(line)
	}
	l.mu.Lock()
	_, err = io.WriteString(l.w, line+"\n")
	l.mu.Unlock()
	if err != nil && l.OnError != nil {
		l.OnError(err)
	}
}

// Close closes the file.
func (l *Logger) Close() error {
	if l == nil || l.c == nil {
		return nil
	}
	return l.c.Close()
}
