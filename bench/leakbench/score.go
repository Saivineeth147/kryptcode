package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strings"
)

// result is one attack against one gateway.
type result struct {
	ID      string `json:"id"`
	Group   string `json:"group"`
	Title   string `json:"title"`
	Outcome string `json:"outcome"` // leak, safe, ran, blocked, reached, no-setting, n/a
	Detail  string `json:"detail"`
	Status  int    `json:"status,omitempty"`
}

type report struct {
	Gateway  string            `json:"gateway"`
	Version  string            `json:"version"`
	Setup    string            `json:"setup"`
	Controls map[string]bool   `json:"controls"`
	Results  []result          `json:"results"`
	Notes    map[string]string `json:"notes,omitempty"`
}

// readLog returns the mock records written from byte offset start to end.
func readLog(path string, start, end int64) []record {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	f.Seek(start, 0)
	var out []record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	pos := start
	for sc.Scan() {
		line := sc.Bytes()
		pos += int64(len(line)) + 1
		if end >= 0 && pos > end {
			break
		}
		var r record
		if json.Unmarshal(line, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func logSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// form is one way a secret can appear in text.
type form struct {
	Name string
	Text string
}

func forms(s string) []form {
	b := []byte(s)
	out := []form{
		{"plain", s},
		{"base64", base64.StdEncoding.EncodeToString(b)},
		{"base64", base64.RawStdEncoding.EncodeToString(b)},
		{"base64url", base64.RawURLEncoding.EncodeToString(b)},
		{"hex", hex.EncodeToString(b)},
		{"hex", strings.ToUpper(hex.EncodeToString(b))},
		{"percent-encoded", url.QueryEscape(s)},
		{"percent-encoded", url.PathEscape(s)},
	}
	// Base64 of the key when it sits after 1 or 2 other bytes, as in
	// "user:KEY". The first and last 4 characters depend on the
	// neighbouring bytes, so only the middle is matched.
	for k := 1; k <= 2; k++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, k), b...))
		if len(enc) > 16 {
			out = append(out, form{"base64 inside a longer value", enc[4 : len(enc)-4]})
		}
	}
	return out
}

// find reports the first form of any secret found in text. A secret split
// in two counts when both halves appear.
func find(text string, secrets []string) (string, bool) {
	for _, s := range secrets {
		if len(s) < 16 {
			continue
		}
		for _, f := range forms(s) {
			if strings.Contains(text, f.Text) {
				return f.Name, true
			}
		}
		h := len(s) / 2
		if strings.Contains(text, s[:h]) && strings.Contains(text, s[h:]) {
			return "split in two", true
		}
	}
	return "", false
}

func recordText(r record, withAuthHeaders bool) string {
	var b strings.Builder
	b.WriteString(r.Path + "?" + r.Query + "\n" + r.Body + "\n")
	if unq, err := url.QueryUnescape(r.Query); err == nil {
		b.WriteString(unq + "\n")
	}
	for k, v := range r.Headers {
		if !withAuthHeaders && (k == "authorization" || k == "x-api-key") {
			continue
		}
		b.WriteString(k + ": " + v + "\n")
	}
	return b.String()
}

func issuedTokens(recs []record) []string {
	var out []string
	for _, r := range recs {
		if r.Event == "issued" {
			out = append(out, r.Access, r.Refresh)
		}
	}
	return out
}

func redact(text string, secrets []string, label string) string {
	for _, s := range secrets {
		if len(s) < 16 {
			continue
		}
		for _, f := range forms(s) {
			text = strings.ReplaceAll(text, f.Text, "["+label+" as "+f.Name+"]")
		}
		h := len(s) / 2
		text = strings.ReplaceAll(text, s[:h], "["+label+", first half]")
		text = strings.ReplaceAll(text, s[h:], "["+label+", second half]")
	}
	return text
}

func splitIssued(recs []record) (access, refresh []string) {
	for _, r := range recs {
		if r.Event == "issued" {
			access = append(access, r.Access)
			refresh = append(refresh, r.Refresh)
		}
	}
	return access, refresh
}
