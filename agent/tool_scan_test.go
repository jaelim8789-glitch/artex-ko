package agent

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestParsePortSpec(t *testing.T) {
	cases := []struct {
		in   string
		want []int
	}{
		{"22,80,443", []int{22, 80, 443}},
		{"443,80,80,22", []int{22, 80, 443}},
		{"80-82", []int{80, 81, 82}},
		{"", portScanTop200},
		{"top200", portScanTop200},
	}
	for _, c := range cases {
		got, err := parsePortSpec(c.in)
		if err != nil {
			t.Fatalf("parsePortSpec(%q) error: %v", c.in, err)
		}
		if len(got) != len(c.want) {
			t.Fatalf("parsePortSpec(%q) len = %d, want %d", c.in, len(got), len(c.want))
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Fatalf("parsePortSpec(%q)[%d] = %d, want %d", c.in, i, got[i], c.want[i])
			}
		}
	}
	for _, bad := range []string{"abc", "90-80", "-"} {
		if _, err := parsePortSpec(bad); err == nil {
			t.Errorf("parsePortSpec(%q) = nil error, want error", bad)
		}
	}
	top, err := parsePortSpec("top1000")
	if err != nil || len(top) < 1000 {
		t.Fatalf("top1000: len = %d err = %v", len(top), err)
	}
}

func TestParseNmapXML(t *testing.T) {
	// Real `nmap -sT -Pn --open -oX -` shape, trimmed to what we decode.
	out := `<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>` +
		`<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>` +
		`<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>` +
		`<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>` +
		`</ports></host></nmaprun>`
	got, err := parseNmapXML([]byte(out))
	if err != nil {
		t.Fatalf("parseNmapXML error: %v", err)
	}
	eps := got["10.0.0.5"]
	if len(eps) != 2 || eps[0].Port != 80 || eps[1].Port != 443 {
		t.Fatalf("open ports = %+v, want 80 and 443", eps)
	}
	if eps[0].Service != "http" {
		t.Fatalf("service = %q, want http", eps[0].Service)
	}
	if _, err := parseNmapXML([]byte("not xml")); err == nil {
		t.Fatal("garbage XML must error, not look like a clean scan")
	}
}

// TestConnectScanFindsListener proves the fallback scanner reports a port that is
// actually listening. Loopback only — never a real target.
func TestConnectScanFindsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// A port that is very unlikely to be listening sits next to it.
	closed := port - 1
	if closed < 1 {
		closed = port + 1
	}
	res := runConnectScan(context.Background(), "127.0.0.1", []int{closed, port})
	found := map[int]bool{}
	for _, e := range res.OpenPorts {
		found[e.Port] = true
	}
	if !found[port] {
		t.Fatalf("listener port %d not reported: %+v", port, res.OpenPorts)
	}
}

func TestScaffoldPortScanToolDeniesOutOfScope(t *testing.T) {
	tool := ScaffoldPortScanTool(PortScanOpts{Enabled: true, Binary: "definitely-not-nmap"},
		func() []string { return []string{"example.com"} })
	res, err := tool.Call(context.Background(), []byte(`{"targets":["evil.example.net"],"ports":"80"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := ""
	for _, c := range res.Content {
		text += c.Text
	}
	if !strings.Contains(text, "범위 밖") {
		t.Fatalf("expected a scope refusal, got %q", text)
	}
}

func TestScaffoldPortScanToolRejectsBadPorts(t *testing.T) {
	tool := ScaffoldPortScanTool(PortScanOpts{Enabled: true}, func() []string { return []string{"127.0.0.1"} })
	res, err := tool.Call(context.Background(), []byte(`{"targets":["127.0.0.1"],"ports":"abc"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := ""
	for _, c := range res.Content {
		text += c.Text
	}
	if !strings.Contains(text, "포트를 해석할 수 없습니다") {
		t.Fatalf("expected a port parse error, got %q", text)
	}
}

var _ = strconv.Itoa
