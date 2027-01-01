package dns

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

var localSample = strings.Replace(sample, "unbound.1.pid", "unbound.0.pid", 1)

func TestWithServers(t *testing.T) {
	next, err := WithServers(localSample, []string{"192.0.2.7", "192.0.2.8"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	servers, err := parseStatic(next, 0)
	if err != nil || len(servers) != 2 || servers[0].address != "192.0.2.7" || servers[1].address != "192.0.2.8" {
		t.Fatalf("%v %v", servers, err)
	}
	// The profile of the other routing domain and own directives stay untouched.
	for name, c := range map[string]struct {
		text    string
		servers []string
	}{
		"rdomain 1": {sample, []string{"192.0.2.7"}},
		"directive": {localSample + "\ninclude: x\n", []string{"192.0.2.7"}},
		"none":      {localSample, nil},
		"name":      {localSample, []string{"dns.example.org"}},
		"newline":   {localSample, []string{"192.0.2.7\ninclude: x"}},
		"loopback":  {localSample, []string{"127.0.0.1"}},
		"twice":     {localSample, []string{"192.0.2.7", "192.0.2.7"}},
		"too many":  {localSample, slices.Repeat([]string{"192.0.2.7"}, 9)},
	} {
		if _, err := WithServers(c.text, c.servers, 0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSilent(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			buf[2] |= 0x80
			_, _ = conn.WriteTo(buf[:n], from)
		}
	}()
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	if silent := Silent([]string{"127.0.0.1"}, port, time.Second); len(silent) != 0 {
		t.Errorf("answering server reported: %v", silent)
	}
	conn.Close()
	if silent := Silent([]string{"127.0.0.1"}, port, 200*time.Millisecond); len(silent) != 1 {
		t.Errorf("silent server not reported: %v", silent)
	}
}
