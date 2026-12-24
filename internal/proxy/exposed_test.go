// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"testing"
	"time"
)

// Asking again and again must not become a quick way to try guesses.
func TestExposedReport(t *testing.T) {
	if r := (&Server{}).exposedReport(); r.Checked {
		t.Errorf("a gateway that cannot check said that it did: %+v", r)
	}
	asked := 0
	problem := errors.New("process 1 has one")
	s := &Server{exposed: func() error { asked++; return problem }}
	for range 50 {
		if r := s.exposedReport(); !r.Checked || r.Problem != "process 1 has one" {
			t.Fatalf("got %+v", r)
		}
	}
	if asked != 1 {
		t.Errorf("checked %d times within a second", asked)
	}
	problem = nil
	s.exposedAt = time.Now().Add(-2 * exposedEvery)
	if r := s.exposedReport(); !r.Checked || r.Problem != "" || asked != 2 {
		t.Errorf("later: %+v, checked %d times", r, asked)
	}
}
