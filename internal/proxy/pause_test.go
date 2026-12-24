// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"compress/gzip"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A server that pauses, stops or breaks off in the middle of a secret shows
// nothing of it, however it sends the answer. What came before arrives at
// once, also from a server that never sends more.
func TestPausedAnswersShowNothing(t *testing.T) {
	for _, proto := range []string{"HTTP/2.0", "HTTP/1.1"} {
		t.Run(proto, func(t *testing.T) { testPausedAnswers(t, proto) })
	}
}

func testPausedAnswers(t *testing.T, proto string) {
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
	const event = "data: ok\n\n"
	seen := make(chan struct{})
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != proto {
			t.Errorf("the server was asked in %s", r.Proto)
		}
		auth, rest := r.Header.Get("Authorization")[len("Bearer "):], "\n\ndata: end\n\n"
		var out io.Writer = w
		flush := w.(http.Flusher).Flush
		how, then, _ := strings.Cut(r.URL.Path[1:], "/")
		switch how {
		case "events":
			w.Header().Set("Content-Type", "text/event-stream")
		case "sized":
			w.Header().Set("Content-Length", strconv.Itoa(len(event+auth+rest)))
		case "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			defer func() { // not reached when it breaks off
				if then == "ends" {
					gz.Close()
				}
			}()
			out, flush = gz, func() { gz.Flush(); w.(http.Flusher).Flush() }
		}
		io.WriteString(out, event+auth[:len(auth)-1])
		flush()
		<-seen // the client has the event and waited for more
		switch then {
		case "ends":
			io.WriteString(out, auth[len(auth)-1:]+rest)
		case "breaks":
			panic(http.ErrAbortHandler)
		}
	})
	if proto == "HTTP/1.1" {
		h.http1Upstream(up)
	} else {
		h.setUpstream(up)
	}
	for _, how := range []string{"plain", "events", "sized", "gzip"} {
		for _, then := range []string{"ends", "breaks"} {
			name := how + ", then " + then
			req := mustReq(t, http.MethodGet, "https://api.example.test/"+how+"/"+then, nil)
			req.Header.Set("Authorization", "Bearer kcp_github")
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(name, err)
			}
			got := make(chan string)
			go func() {
				defer close(got)
				for p := make([]byte, 1000); ; {
					n, err := resp.Body.Read(p)
					if n > 0 {
						got <- string(p[:n])
					}
					if err != nil {
						if (err == io.EOF) != (then == "ends") {
							t.Errorf("%s: the answer ended with %v", name, err)
						}
						return
					}
				}
			}()
			select {
			case s := <-got:
				if s != event {
					t.Errorf("%s: first came %q", name, s)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("%s: the event did not come before the rest", name)
			}
			select {
			case s := <-got:
				t.Errorf("%s: during the pause came %q", name, s)
			case <-time.After(150 * time.Millisecond):
			}
			seen <- struct{}{}
			all := ""
			for s := range got {
				all += s
			}
			resp.Body.Close()
			if want := map[string]string{"ends": "kcp_github\n\ndata: end\n\n", "breaks": ""}[then]; all != want {
				t.Errorf("%s: after the pause came %q, want %q", name, all, want)
			}
		}
	}
}

// The same for a WebSocket message in parts.
func TestPausedWebSocketShowsNothing(t *testing.T) {
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
	h.setUpstream(wsUpstream(h, func(w io.Writer, auth string) {
		io.WriteString(w, frame(0x81, "first"))
		io.WriteString(w, frame(0x01, "part "+auth[:len(auth)-1]))
		w.(interface{ Flush() error }).Flush()
		time.Sleep(150 * time.Millisecond) // and then the connection ends
	}))
	frames, _ := wsDial(t, h, "/ws")
	if len(frames) != 1 || frames[0].payload != "first" {
		t.Errorf("got %+v", frames)
	}
}

// http1Upstream makes up answer for api.example.test, in HTTP/1 only.
func (h *harness) http1Upstream(up http.Handler) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return h.upCA.Leaf(hi.ServerName)
	}})
	if err != nil {
		h.t.Fatal(err)
	}
	srv := &http.Server{Handler: up}
	go srv.Serve(ln)
	h.t.Cleanup(func() { srv.Close() })
	h.routes = map[string]string{"api.example.test": ln.Addr().String()}
}

// What still shows the start of a secret (see docs/THREAT_MODEL.md): an answer
// that looks complete and ends partway through one. Changing it would tell an
// agent whether its guess starts a secret.
func TestAnswerThatEndsInSecret(t *testing.T) {
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
	h.http1Upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")[len("Bearer "):]
		if strings.HasPrefix(r.URL.Path, "/quote") { // a host that quotes the first 60 characters of a request
			io.WriteString(w, (r.URL.Path + " " + auth + " and more text, more than is quoted")[:60])
			return
		}
		// HTTP/1.0: no length, so the answer ends where the connection does.
		c, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		text := "hello " + auth[:len(auth)-1]
		switch r.URL.Path {
		case "/unsized/honest":
			buf.WriteString("HTTP/1.0 200 OK\r\n\r\nhello world")
		case "/unsized/breaks":
			buf.WriteString("HTTP/1.0 200 OK\r\n\r\n" + text)
		case "/unsized/gzip-breaks":
			buf.WriteString("HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n")
			gz := gzip.NewWriter(buf)
			io.WriteString(gz, text)
			gz.Flush() // and no end
		}
		buf.Flush()
	}))
	const key = ghSecret
	for _, c := range []struct {
		path, want string
		cut        bool
	}{
		{"/unsized/honest", "hello world", false}, // the last word is not lost
		{"/unsized/breaks", "hello " + key[:len(key)-1], false},
		{"/unsized/gzip-breaks", "hello ", true}, // gzip says where it ends
		{"/quote", "/quote kcp_github and more text, more t", false},
		{"/quote" + strings.Repeat("x", 40), "/quote" + strings.Repeat("x", 40) + " " + key[:13], false},
		{"/quote" + strings.Repeat("x", 30), "/quote" + strings.Repeat("x", 30) + " " + key[:23], false},
	} {
		req := mustReq(t, http.MethodGet, "https://api.example.test"+c.path, nil)
		req.Header.Set("Authorization", "Bearer kcp_github")
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(c.path, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != c.want || (err != nil) != c.cut {
			t.Errorf("%s: got %q (%v), want %q", c.path, b, err, c.want)
		}
	}
}
