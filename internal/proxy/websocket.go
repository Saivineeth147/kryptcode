// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// isWebSocket reports whether r asks to upgrade to WebSocket.
func isWebSocket(r *http.Request) bool {
	return isUpgrade(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

var errWSUnreadable = errors.New("websocket frame KryptCode cannot read (compressed, out of order, reserved or too large); connection closed")

// wsScrubber sits on the upstream side of an upgraded WebSocket connection.
// Frames from the server are rewritten so secrets in messages become
// placeholders; frames from the agent pass through. Compression is never
// negotiated (the agent's extension offer is removed), so a frame with
// reserved bits set cannot be read and ends the connection.
type wsScrubber struct {
	conn  io.ReadWriteCloser
	br    *bufio.Reader
	red   *secrets.Replacer
	hit   func(string)
	limit int64
	msg   *secrets.Stream // the data message being received, across fragments
	msgOp byte            // its opcode, text or binary
	sent  bool            // part of it already went out as a fragment
	held  []byte          // its rewritten bytes not yet sent
	out   []byte
	err   error
}

func newWSScrubber(conn io.ReadWriteCloser, red *secrets.Replacer, hit func(string), limit int64) *wsScrubber {
	return &wsScrubber{conn: conn, br: bufio.NewReader(conn), red: red, hit: hit, limit: limit}
}

func (w *wsScrubber) Write(p []byte) (int, error) { return w.conn.Write(p) }
func (w *wsScrubber) Close() error                { return w.conn.Close() }

func (w *wsScrubber) Read(p []byte) (int, error) {
	for len(w.out) == 0 && w.err == nil {
		w.err = w.frame()
	}
	if len(w.out) > 0 {
		n := copy(p, w.out)
		w.out = w.out[n:]
		return n, nil
	}
	return 0, w.err
}

// frame reads one frame and queues its rewritten form.
func (w *wsScrubber) frame() error {
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		return err
	}
	fin, rsv, op := h[0]&0x80 != 0, h[0]&0x70, h[0]&0x0f
	masked, n := h[1]&0x80 != 0, uint64(h[1]&0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(w.br, b[:]); err != nil {
			return err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if rsv != 0 || n > uint64(w.limit) { //nolint:gosec // limit is positive
		return errWSUnreadable
	}
	var key [4]byte
	if masked { // servers must not mask, but read it right if one does
		if _, err := io.ReadFull(w.br, key[:]); err != nil {
			return err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(w.br, payload); err != nil {
		return err
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	switch {
	case op >= 3 && op <= 7, op == 0 && w.msg == nil, (op == 1 || op == 2) && w.msg != nil:
		// Reserved opcodes and fragments out of order: a client must
		// reject them, so refuse rather than pass bytes on unread.
		return errWSUnreadable
	case op >= 8: // control: ping, pong, close; at most 125 bytes
		payload = w.red.Replace(payload, w.hit)
		if len(payload) > 125 {
			payload = payload[:125]
		}
	default: // text, binary or continuation
		// A fragmented message goes out as one frame at its end. Passing
		// fragments on as they come would put bytes that could start a
		// secret into a later frame than the rest, so an agent could tell
		// from the frame sizes whether an echoed guess starts a secret.
		// Only a message larger than the frame limit is split, by size.
		if op != 0 {
			w.msg, w.msgOp, w.sent, w.held = secrets.NewStream(w.red, w.hit), op, false, nil
		}
		w.held = append(w.held, w.msg.Push(payload)...)
		if fin {
			w.held = append(w.held, w.msg.Flush()...)
		} else if int64(len(w.held)) < w.limit {
			return nil
		}
		b0 := w.msgOp
		if w.sent {
			b0 = 0
		}
		if fin {
			b0 |= 0x80
			w.msg = nil
		}
		w.out = appendFrame(w.out, b0, w.held)
		w.sent, w.held = true, nil
		return nil
	}
	w.out = appendFrame(w.out, h[0], payload)
	return nil
}

// appendFrame writes an unmasked frame with the given first header byte.
func appendFrame(dst []byte, b0 byte, payload []byte) []byte {
	n := uint64(len(payload))
	switch {
	case n < 126:
		dst = append(dst, b0, byte(n))
	case n <= 0xffff:
		dst = append(dst, b0, 126)
		dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	default:
		dst = append(dst, b0, 127)
		dst = binary.BigEndian.AppendUint64(dst, n)
	}
	return append(dst, payload...)
}
