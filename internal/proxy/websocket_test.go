// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsUpstream upgrades and then runs send with the raw connection.
func wsUpstream(h *harness, send func(w io.Writer, auth string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.record(r, nil)
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + wsGUID))
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		send(rw, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		rw.Flush()
	}
}

type wsFrame struct {
	fin     bool
	op      byte
	payload string
}

// wsDial upgrades through the proxy and returns the frames the agent gets.
func wsDial(t *testing.T, h *harness, path string) ([]wsFrame, *http.Response) {
	t.Helper()
	req := mustReq(t, http.MethodGet, "https://api.example.test"+path, nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("upgrade: %d %s", resp.StatusCode, b)
	}
	br := bufio.NewReader(resp.Body)
	var out []wsFrame
	for {
		var hd [2]byte
		if _, err := io.ReadFull(br, hd[:]); err != nil {
			return out, resp
		}
		n := int(hd[1] & 0x7f)
		if n >= 126 {
			b := make([]byte, map[bool]int{true: 2, false: 8}[n == 126])
			io.ReadFull(br, b)
			n = 0
			for _, c := range b {
				n = n<<8 | int(c)
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			return out, resp
		}
		out = append(out, wsFrame{fin: hd[0]&0x80 != 0, op: hd[0] & 0x0f, payload: string(p)})
	}
}

func frame(b0 byte, p string) string { return string(appendFrame(nil, b0, []byte(p))) }

func TestWebSocketMessagesAreScrubbed(t *testing.T) {
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
	mux := http.NewServeMux()
	mux.Handle("/ws", wsUpstream(h, func(w io.Writer, auth string) {
		io.WriteString(w, frame(0x81, `{"echo":"`+auth+`"}`))                           // text
		io.WriteString(w, frame(0x01, "part one "+auth[:9]))                            // fragmented, secret split
		io.WriteString(w, frame(0x89, "ping "+auth))                                    // ping in the middle
		io.WriteString(w, frame(0x00, auth[9:20]))                                      // continuation
		io.WriteString(w, frame(0x80, auth[20:]+" end"))                                // final fragment
		io.WriteString(w, frame(0x82, base64.StdEncoding.EncodeToString([]byte(auth)))) // binary, base64
		io.WriteString(w, frame(0x81, strings.Repeat("x", 70000)+auth))                 // 16-bit length
		io.WriteString(w, frame(0x88, "\x03\xe8bye"))                                   // close
	}))
	mux.Handle("/", h.upstreamMux())
	h.setUpstream(mux)

	frames, _ := wsDial(t, h, "/ws")
	// The fragmented message comes out whole, after the ping that arrived
	// in its middle.
	if len(frames) != 6 {
		t.Fatalf("got %d frames: %+v", len(frames), frames)
	}
	all := ""
	for _, f := range frames {
		all += f.payload + "\n"
	}
	noSecret(t, "frames", all)
	if !strings.Contains(frames[0].payload, "kcp_github") || frames[1].payload != "ping kcp_github" || frames[2].payload != "part one kcp_github end" {
		t.Errorf("frames: %+v", frames[:3])
	}
	if frames[1].op != 9 || !frames[2].fin || frames[2].op != 1 || frames[3].op != 2 || frames[5].op != 8 || frames[5].payload != "\x03\xe8bye" {
		t.Errorf("frame structure changed: %+v", frames)
	}
	seen := h.seenAt("api.example.test")
	if len(seen) == 0 || seen[0].Header["Sec-Websocket-Extensions"] != nil || http.Header(seen[0].Header).Get("Authorization") != "Bearer "+ghSecret {
		t.Fatalf("upstream request: %+v", seen)
	}
	if ev := h.lastEvent(); ev.ResponseRedactions < 5 {
		t.Errorf("redactions %d", ev.ResponseRedactions)
	}
}

func TestWebSocketUnreadableFramesCloseTheConnection(t *testing.T) {
	for name, bad := range map[string]string{
		"compressed (rsv1)":        frame(0xc1, ghSecret),
		"reserved opcode":          frame(0x83, ghSecret),
		"continuation first":       frame(0x80, ghSecret),
		"new message mid-fragment": frame(0x01, "a") + frame(0x81, ghSecret),
	} {
		h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
		mux := http.NewServeMux()
		mux.Handle("/ws", wsUpstream(h, func(w io.Writer, _ string) { io.WriteString(w, bad) }))
		h.setUpstream(mux)
		frames, _ := wsDial(t, h, "/ws")
		for _, f := range frames {
			if strings.Contains(f.payload, ghSecret) || f.payload != "" && name != "new message mid-fragment" {
				t.Errorf("%s: frame passed: %+v", name, f)
			}
		}
	}
}

func TestEncodedEchoesAreScrubbed(t *testing.T) {
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/encoded", func(w http.ResponseWriter, r *http.Request) {
		h.record(r, nil)
		k := []byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		body := strings.Join([]string{
			base64.StdEncoding.EncodeToString(k),
			base64.RawURLEncoding.EncodeToString(append([]byte("user:"), k...)),
			strings.ReplaceAll(base64.StdEncoding.EncodeToString(append([]byte("ab"), k...)), "/", `\/`),
			strings.ToUpper(hex.EncodeToString(k)),
			hex.EncodeToString(k),
		}, "\n")
		if r.URL.Query().Get("gzip") == "1" {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, body)
			zw.Close()
			return
		}
		io.WriteString(w, body)
	})
	h.setUpstream(mux)
	for _, q := range []string{"", "?gzip=1"} {
		req := mustReq(t, http.MethodGet, "https://api.example.test/encoded"+q, nil)
		req.Header.Set("Authorization", "Bearer kcp_github")
		resp, body := h.do(req)
		if resp.StatusCode != http.StatusOK || strings.Count(body, "kcp_github") < 5 {
			t.Fatalf("%q: %d %s", q, resp.StatusCode, body)
		}
		noSecret(t, "body"+q, body)
	}
}

type memConn struct{ io.Reader }

func (memConn) Write(p []byte) (int, error) { return len(p), nil }
func (memConn) Close() error                { return nil }

// wsShape returns the header and length of each frame the scrubber sends
// for the given server frames.
func wsShape(t *testing.T, red *secrets.Replacer, limit int64, in ...string) []string {
	t.Helper()
	w := newWSScrubber(memConn{strings.NewReader(strings.Join(in, ""))}, red, nil, limit)
	b, _ := io.ReadAll(w)
	var shape []string
	for len(b) >= 2 {
		n, hl := int(b[1]&0x7f), 2
		if n == 126 {
			n, hl = int(b[2])<<8|int(b[3]), 4
		}
		shape = append(shape, fmt.Sprintf("%02x:%d", b[0], n))
		b = b[hl+n:]
	}
	return shape
}

// How a message is split into frames must not show whether an echoed guess
// at the end of a fragment starts a secret.
func TestWebSocketFramesGiveNoGuessingOracle(t *testing.T) {
	secret := "sk-0123456789abcdefghij"
	red := secrets.NewReplacer([]secrets.Pair{{Name: "k", From: []byte(secret), To: []byte("kcp_k")}})
	for n := 1; n < len(secret); n++ {
		right := wsShape(t, red, 1<<20, frame(0x01, "echo="+secret[:n]), frame(0x80, "Z"))
		wrong := wsShape(t, red, 1<<20, frame(0x01, "echo="+secret[:n-1]+"!"), frame(0x80, "Z"))
		if fmt.Sprint(right) != fmt.Sprint(wrong) || len(right) != 1 {
			t.Fatalf("guess of %d chars: right %v, wrong %v", n, right, wrong)
		}
	}
	// A message over the frame limit still goes out in pieces, the first
	// with the message's opcode and the rest as continuations.
	// The pieces hold back a fixed tail (here 22 bytes) and a piece goes once 50 bytes are ready, so their sizes do
	// not depend on content either.
	got := wsShape(t, red, 50, frame(0x02, strings.Repeat("a", 40)), frame(0x00, strings.Repeat("b", 40)), frame(0x80, "cc"))
	if fmt.Sprint(got) != "[02:58 80:24]" {
		t.Fatalf("large message: %v", got)
	}
	for n := 1; n < len(secret); n++ {
		pad := strings.Repeat(".", 30)
		right := wsShape(t, red, 50, frame(0x01, pad+"echo="+secret[:n]), frame(0x00, pad), frame(0x80, "Z"))
		wrong := wsShape(t, red, 50, frame(0x01, pad+"echo="+secret[:n-1]+"!"), frame(0x00, pad), frame(0x80, "Z"))
		if fmt.Sprint(right) != fmt.Sprint(wrong) {
			t.Fatalf("large message, guess of %d chars: right %v, wrong %v", n, right, wrong)
		}
	}
}
