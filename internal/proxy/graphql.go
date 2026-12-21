// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/graphql"
)

// graphqlCheck reads a request to a guarded GraphQL endpoint and refuses
// it unless every operation in it is allowed. Anything that cannot be
// read for certain (an unknown body format, a persisted query, a batch
// entry that does not parse) is refused. It returns false if it has
// already answered.
func (s *Server) graphqlCheck(w http.ResponseWriter, r *http.Request, rc *RequestContext, g *graphql.Guard) bool {
	ev := rc.Event
	var buf []byte
	if r.Body != nil && r.Body != http.NoBody {
		limit := s.cfg.MaxBufferedBody
		var err error
		buf, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close() // read in full, or about to be refused
		if err != nil {
			s.deny(w, ev, http.StatusBadRequest, "body_read_error", ev.Rule)
			return false
		}
		if int64(len(buf)) > limit {
			s.deny(w, ev, http.StatusRequestEntityTooLarge, "graphql_body_too_large", ev.Rule)
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(buf))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf)), nil }
		r.ContentLength = int64(len(buf))
		r.TransferEncoding = nil
		r.Header.Del("Content-Length")
	}
	plain := buf
	if len(buf) > 0 {
		enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
		var ok bool
		if plain, ok = decodeBody(enc, buf, s.cfg.MaxBufferedBody); !ok {
			s.deny(w, ev, http.StatusUnsupportedMediaType, "graphql_unreadable", g.Name)
			return false
		}
	}
	cts := r.Header.Values("Content-Type")
	if len(cts) > 1 {
		ev.Error = "more than one Content-Type"
		s.deny(w, ev, http.StatusBadRequest, "graphql_unreadable", g.Name)
		return false
	}
	ct := ""
	if len(cts) == 1 {
		ct = cts[0]
	}
	ops, err := graphql.ParseRequest(r.Method, ct, r.URL.RawQuery, plain)
	if err != nil {
		ev.Error = s.cfg.Secrets.RedactString(err.Error())
		s.deny(w, ev, http.StatusBadRequest, "graphql_unreadable", g.Name)
		return false
	}
	for _, o := range ops {
		note := "graphql_" + o.Type
		if o.Type != "query" {
			note += ":" + clip(strings.Join(o.Fields, ","), 256)
		}
		ev.Notes = append(ev.Notes, s.cfg.Secrets.RedactString(note))
	}
	if reason, what := g.Check(ops); reason != "" {
		ev.Error = s.cfg.Secrets.RedactString(clip(what, 128)) + " is not allowed"
		s.deny(w, ev, http.StatusForbidden, reason, g.Name)
		return false
	}
	return true
}
