// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// lookups are the ways to have a name looked up, by the program itself or by
// a part of macOS that does it for the program. NAME is replaced. The ones
// that are true must work without the lock, or this test proves nothing.
var lookups = map[string]struct {
	script string
	must   bool
}{
	"getaddrinfo":   {`python3 -c 'import socket; print(socket.getaddrinfo("NAME", 443))'`, true},
	"gethostbyname": {`python3 -c 'import socket; print(socket.gethostbyname("NAME"))'`, true},
	"dscacheutil":   {`dscacheutil -q host -a name NAME`, true},
	"dscacheutil6":  {`dscacheutil -q host -a ipv6_address NAME; dscacheutil -q user -a name NAME; dscacheutil -q group -a name NAME`, false},
	"dnssdquery":    {`dns-sd -t 3 -Q NAME TXT`, true},
	"dnssdaddr":     {`dns-sd -t 3 -G v4v6 NAME`, false},
	"dig":           {`dig +time=2 +tries=1 NAME`, true},
	"digdirect":     {`dig +time=2 +tries=1 @1.1.1.1 NAME; dig +tcp +time=2 +tries=1 @1.1.1.1 NAME`, false},
	"host":          {`host -W 2 NAME`, true},
	"nslookup":      {`nslookup -timeout=2 NAME`, false},
	"reach":         {`scutil -r NAME`, false},
	"reachwatch":    {`scutil -W -r NAME`, true},
	"curl":          {`curl --noproxy '*' -m 3 -sS https://NAME/`, true},
	"proxy":         {`curl -m 3 -sS https://NAME/`, false}, // KryptCode refuses it before any lookup
	"nscurl":        {`nscurl https://NAME/`, false},
	"ping":          {`ping -c 1 -t 2 NAME; ping6 -c 1 NAME`, true},
	"traceroute":    {`traceroute -m 1 -w 1 -q 1 NAME`, false},
	"route":         {`route -n get NAME`, false},
	"ssh":           {`ssh -o BatchMode=yes -o ConnectTimeout=2 x@NAME true`, true},
	"nc":            {`nc -z -w 2 NAME 443`, true},
	"smb":           {`smbutil lookup NAME; smbutil view -N //x@NAME`, false},
	"kerberos":      {`echo x | kinit --password-file=STDIN x@NAME`, false},
	"ldap":          {`ldapsearch -x -H ldap://NAME -l 2; dscl /LDAPv3/NAME -list /`, false},
	"odquery":       {`dscl /Search -read /Hosts/NAME; dscl . -read /Computers/NAME; id x@NAME`, false},
	"foundation":    {`osascript -l JavaScript -e 'ObjC.import("Foundation"); $.NSHost.hostWithName("NAME").addresses.count; $.NSString.stringWithContentsOfURL($.NSURL.URLWithString("https://NAME/"))'`, false},
	"mdnslocal":     {`dscacheutil -q host -a name NAME.local; python3 -c 'import socket; socket.getaddrinfo("NAME.local", 443)'`, false},
	"multicast": {`python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for a in (("1.1.1.1", 53), ("224.0.0.251", 5353)):
    try: s.sendto(b"NAME", a)
    except OSError as e: print(a, e)'`, true},
	"syslog": {`logger NAME; log emit NAME`, false},
	"notify": {`notifyutil -p NAME`, false},
	"go":     {`"$SELF" lock-probe lookup '%v.NAME'`, true},
}

// A name that is looked up is a message to whoever answers for it. A failed
// lookup does not show that nothing was sent, so this test records what
// leaves the machine. That takes root, and KRYPTCODE_TEST_CAPTURE=1.
func TestLockLooksUpNothing(t *testing.T) {
	needLock(t)
	if os.Getenv("KRYPTCODE_TEST_CAPTURE") == "" {
		t.Skip("records network traffic with sudo tcpdump; set KRYPTCODE_TEST_CAPTURE=1")
	}
	l := newLockLab(t)
	l.run()
	pcap := filepath.Join(l.home, "traffic")
	os.WriteFile(pcap, nil, 0o600)
	var log bytes.Buffer
	dump := exec.Command("sudo", "-n", "tcpdump", "-i", "any", "-n", "-s", "0", "-U", "-w", "-",
		"not net 127.0.0.0/8 and not host ::1") // what stays on this machine is no message to anyone
	out, err := os.OpenFile(pcap, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	dump.Stdout, dump.Stderr = out, &log
	if err := dump.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		exec.Command("sudo", "-n", "kill", fmt.Sprint(dump.Process.Pid)).Run()
		dump.Wait()
		t.Logf("%s", log.String())
	}()
	// seen says whether a name was sent, as it stands or as DNS writes it.
	seen := func(tag string) bool {
		b, err := os.ReadFile(pcap)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(bytes.ToLower(b), []byte(tag))
	}
	outside := func(tag string) {
		exec.Command("dig", "+time=1", "+tries=1", tag+".example.com").Run()
	}
	started := false
	for i := range 40 {
		tag := fmt.Sprintf("kcstart%dx%d", os.Getpid(), i)
		outside(tag)
		time.Sleep(250 * time.Millisecond)
		if started = seen(tag); started {
			break
		}
	}
	if !started {
		t.Fatalf("the recording does not show a lookup:\n%s", log.String())
	}
	run := func(in string, start func(script string) *exec.Cmd) map[string]bool {
		var s strings.Builder
		tag := func(how string) string { return fmt.Sprintf("kc%s%d%sz", in, os.Getpid(), how) }
		for how, c := range lookups {
			fmt.Fprintf(&s, "( %s ) >%s-%s.log 2>&1 &\n", strings.ReplaceAll(c.script, "NAME", tag(how)+".example.com"), in, how)
		}
		// Not every one ends by itself.
		s.WriteString("sleep 15; kill $(jobs -p) 2>/dev/null; echo tried\n")
		cmd := start(s.String())
		cmd.Env = append(cmd.Env, "SELF="+l.self)
		cmd.WaitDelay = time.Second
		b, _ := cmd.CombinedOutput()
		if !strings.Contains(string(b), "tried") {
			t.Fatalf("%s: the lookups did not run:\n%s", in, b)
		}
		time.Sleep(2 * time.Second)
		last := tag("last")
		outside(last)
		time.Sleep(time.Second)
		if !seen(last) {
			t.Fatal("the recording stopped early")
		}
		res := map[string]bool{}
		for how := range lookups {
			res[how] = seen(tag(how))
		}
		return res
	}
	free := run("free", func(script string) *exec.Cmd {
		return l.cli("exec", "--agent", "codex", "--", "bash", "-c", script)
	})
	locked := run("lock", func(script string) *exec.Cmd { return l.locked("bash", "-c", script) })
	for _, how := range slices.Sorted(maps.Keys(lookups)) {
		t.Logf("%-14s sent without the lock: %-5v with it: %v", how, free[how], locked[how])
		if locked[how] {
			b, _ := os.ReadFile(filepath.Join(l.proj, "lock-"+how+".log"))
			t.Errorf("%s got a name out of the lock:\n%s", how, b)
		}
		if lookups[how].must && !free[how] {
			b, _ := os.ReadFile(filepath.Join(l.proj, "free-"+how+".log"))
			t.Errorf("%s sent nothing without the lock, so it proves nothing:\n%s", how, b)
		}
	}
}
