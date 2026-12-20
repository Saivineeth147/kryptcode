// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"net"
	"net/http"
	"sync"
)

// bufConn reads first from a bufio.Reader that may hold bytes already
// read off the connection.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// oneConnListener serves exactly one connection, then reports closed once
// that connection is closed.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

type closeNotifyConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func newOneConnListener(c net.Conn) *oneConnListener {
	done := make(chan struct{})
	return &oneConnListener{conn: &closeNotifyConn{Conn: c, done: done}, done: done}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// recorder notes status and bytes while keeping Flush and Hijack working
// through http.ResponseController (via Unwrap).
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	// Informational responses (103 Early Hints and the like) reach here
	// from the reverse proxy without passing response redaction, so they
	// are not passed on. 101 is the upgrade itself and goes through.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		return
	}
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
