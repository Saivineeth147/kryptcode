// Package policy decides whether an agent's request may go out.
package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// NormalizeHost puts a host name in the one form every check uses:
// lower case, no trailing dot, IPv6 without brackets and in canonical form.
// Names with characters a DNS name cannot have are rejected, so odd
// spellings cannot slip past a rule.
func NormalizeHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if i := strings.IndexByte(h, '%'); i >= 0 {
		return "", fmt.Errorf("host %q: zones and percent signs are not allowed", h)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String(), nil
	}
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", fmt.Errorf("empty host")
	}
	if len(h) > 253 {
		return "", fmt.Errorf("host too long")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("host %q: bad label", h)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("host %q: character %q not allowed (use punycode for non-ASCII names)", h, c)
			}
		}
	}
	return h, nil
}

// SplitHostPort splits "host:port", "[v6]:port", "host" or "[v6]" and
// normalizes the host. defPort is used when no port is given.
func SplitHostPort(hp string, defPort int) (string, int, error) {
	host, portStr := hp, ""
	if strings.HasPrefix(hp, "[") {
		end := strings.IndexByte(hp, ']')
		if end < 0 {
			return "", 0, fmt.Errorf("bad address %q", hp)
		}
		host = hp[1:end]
		rest := hp[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, fmt.Errorf("bad address %q", hp)
			}
			portStr = rest[1:]
		}
	} else if strings.Count(hp, ":") == 1 {
		i := strings.IndexByte(hp, ':')
		host, portStr = hp[:i], hp[i+1:]
	} else if strings.Count(hp, ":") > 1 {
		// Bare IPv6 without brackets: no port.
		host = hp
	}
	port := defPort
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("bad port in %q", hp)
		}
		port = p
	}
	h, err := NormalizeHost(host)
	if err != nil {
		return "", 0, err
	}
	return h, port, nil
}

// HostPattern matches hosts. Forms: "*", "*.example.com" (subdomains only,
// not example.com itself), "example.com", an IP address. Any form may end
// in ":port" (IPv6 as "[::1]:8443"); without a port it matches any port.
type HostPattern struct {
	Raw    string
	any    bool
	suffix string // for *.x: ".x"
	exact  string
	port   int // 0 = any
}

// ParseHostPattern parses one host pattern.
func ParseHostPattern(s string) (HostPattern, error) {
	hp := HostPattern{Raw: s}
	s = strings.TrimSpace(s)
	if s == "" {
		return hp, fmt.Errorf("empty host pattern")
	}
	host := s
	// Separate a port, if any.
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		h, p, err := SplitHostPortRaw(s)
		if err != nil {
			return hp, err
		}
		host, hp.port = h, p
	}
	if host == "*" {
		hp.any = true
		return hp, nil
	}
	if strings.HasPrefix(host, "*.") {
		n, err := NormalizeHost(host[2:])
		if err != nil {
			return hp, fmt.Errorf("host pattern %q: %v", s, err)
		}
		hp.suffix = "." + n
		return hp, nil
	}
	if strings.Contains(host, "*") {
		return hp, fmt.Errorf("host pattern %q: '*' is only allowed as '*' or a leading '*.'", s)
	}
	n, err := NormalizeHost(host)
	if err != nil {
		return hp, fmt.Errorf("host pattern %q: %v", s, err)
	}
	hp.exact = n
	return hp, nil
}

// SplitHostPortRaw splits off a port without normalizing the host (patterns
// may hold '*').
func SplitHostPortRaw(s string) (string, int, error) {
	host, portStr := s, ""
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", 0, fmt.Errorf("bad host pattern %q", s)
		}
		host = s[1:end]
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, fmt.Errorf("bad host pattern %q", s)
			}
			portStr = rest[1:]
		}
	} else if i := strings.IndexByte(s, ':'); i >= 0 {
		host, portStr = s[:i], s[i+1:]
	}
	port := 0
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("bad port in %q", s)
		}
		port = p
	}
	return host, port, nil
}

// Match reports whether a normalized host and port match the pattern.
func (hp HostPattern) Match(host string, port int) bool {
	if hp.port != 0 && hp.port != port {
		return false
	}
	switch {
	case hp.any:
		return true
	case hp.suffix != "":
		return strings.HasSuffix(host, hp.suffix) && len(host) > len(hp.suffix)
	default:
		return host == hp.exact
	}
}
