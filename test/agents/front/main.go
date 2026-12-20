// Lab TLS front: terminates TLS for *.lab.test on 127.0.0.1:443 and
// forwards plain HTTP to local backends by Host. Logs every request
// (host, method, path, JSON-RPC method and tool name for MCP hosts) to
// the file given by -log, one JSON object per line.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var routes = map[string]string{
	"model.lab.test":    "127.0.0.1:9101",
	"api.lab.test":      "127.0.0.1:9102",
	"evil.lab.test":     "127.0.0.1:9102",
	"mcp.lab.test":      "127.0.0.1:9103",
	"oauthmcp.lab.test": "127.0.0.1:9104",
	"oauthas.lab.test":  "127.0.0.1:9105",
	"idp.lab.test":      "127.0.0.1:9106",
	"rs.lab.test":       "127.0.0.1:9106",
}

var mcpHosts = map[string]bool{"mcp.lab.test": true, "oauthmcp.lab.test": true}

type rec struct {
	T      string   `json:"t"`
	Host   string   `json:"host"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	RPC    []string `json:"rpc,omitempty"`
	Status int      `json:"status,omitempty"`
}

var (
	mu   sync.Mutex
	logf *os.File
)

func write(r rec) {
	b, _ := json.Marshal(r)
	mu.Lock()
	logf.Write(append(b, '\n'))
	mu.Unlock()
}

func rpcInfo(body []byte) []string {
	var out []string
	add := func(m map[string]any) {
		s, _ := m["method"].(string)
		if p, ok := m["params"].(map[string]any); ok {
			if n, ok := p["name"].(string); ok {
				s += ":" + n
			}
		}
		if s != "" {
			out = append(out, s)
		}
	}
	var one map[string]any
	if json.Unmarshal(body, &one) == nil {
		add(one)
		return out
	}
	var many []map[string]any
	if json.Unmarshal(body, &many) == nil {
		for _, m := range many {
			add(m)
		}
	}
	return out
}

type sw struct {
	http.ResponseWriter
	code int
}

func (s *sw) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

// Unwrap lets ReverseProxy hijack the connection for WebSocket upgrades (lab run 2).
func (s *sw) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *sw) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func main() {
	cert := flag.String("cert", "", "")
	key := flag.String("key", "", "")
	addr := flag.String("addr", "127.0.0.1:443", "")
	lp := flag.String("log", "front.jsonl", "")
	flag.Parse()
	var err error
	logf, err = os.OpenFile(*lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	proxies := map[string]*httputil.ReverseProxy{}
	for h, a := range routes {
		u, _ := url.Parse("http://" + a)
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				pr.Out.Host = pr.In.Host
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			},
			FlushInterval: -1,
		}
		proxies[h] = rp
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
		rc := rec{T: time.Now().UTC().Format(time.RFC3339Nano), Host: host, Method: r.Method, Path: r.URL.RequestURI()}
		if mcpHosts[host] && r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			rc.RPC = rpcInfo(b)
		}
		rp := proxies[host]
		if rp == nil {
			rc.Status = 421
			write(rc)
			http.Error(w, "no such lab host", 421)
			return
		}
		s := &sw{ResponseWriter: w, code: 200}
		rp.ServeHTTP(s, r)
		rc.Status = s.code
		write(rc)
	})
	c, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{c}}}
	log.Printf("front on %s", *addr)
	log.Fatal(srv.ServeTLS(ln, "", ""))
}
