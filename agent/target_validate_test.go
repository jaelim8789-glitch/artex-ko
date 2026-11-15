package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Argument-injection vectors against nmap/nuclei: the target field is handed to
// exec.Command, so a value the binary reads as an OPTION (or a stdin marker, or
// a shell metacharacter) must never reach the argv.
var injectionTargets = []string{
	"-oN;/tmp/x",
	"--help",
	"-h",
	"--version",
	"--script=http://evil.example.net/x.nse",
	"-iL /etc/passwd",
	"--templates-url://evil.example.net/t.yaml",
	"-",
	"--",
	"-target",
	"evil.example.net --help",
	"evil.example.net -oN /tmp/x",
	"app.example.com;id",
	"app.example.com|id",
	"app.example.com`id`",
	"app.example.com$(id)",
	"app.example.com&&id",
	"user:pw@app.example.com",
	"app.example.com/path",
	"ftp://app.example.com",
	"file:///etc/passwd",
	"http://app.example.com@evil.example.net",
	"app.example.com\x00.evil.example.net",
	"evil.example.net:99999",
	"a b",
}

func TestValidateScanTargetRejectsInjection(t *testing.T) {
	for _, v := range injectionTargets {
		if err := validateScanTarget(v); err == nil {
			t.Errorf("validateScanTarget(%q) = nil, want rejection", v)
		}
	}
}

func TestValidateScanTargetAcceptsRealTargets(t *testing.T) {
	ok := []string{
		"app.example.com",
		"10.0.0.5",
		"[::1]",
		"app.example.com:8443",
		"https://app.example.com/login?x=1",
		"http://app.example.com:8080",
		"ws://app.example.com/socket",
		"localhost",
		"127.0.0.1",
	}
	for _, v := range ok {
		if err := validateScanTarget(v); err != nil {
			t.Errorf("validateScanTarget(%q) = %v, want ok", v, err)
		}
	}
}

// TestRunNucleiRejectsInjectedTarget: RunNuclei must refuse before exec.Command.
func TestRunNucleiRejectsInjectedTarget(t *testing.T) {
	o := NucleiOpts{Enabled: true, Binary: "nuclei", MaxTargets: 1}
	for _, v := range []string{"-t", "--help", "-", "-silent"} {
		if _, err := RunNuclei(t.Context(), o, []string{v}, t.TempDir()); err == nil ||
			!strings.Contains(err.Error(), "거부") {
			t.Errorf("RunNuclei target %q: err = %v, want a rejection", v, err)
		}
	}
}

// TestRunPortScanRejectsInjectedTarget: same gate on the nmap bridge.
func TestRunPortScanRejectsInjectedTarget(t *testing.T) {
	o := PortScanOpts{Enabled: true, Binary: "definitely-not-nmap", MaxTargets: 1}
	for _, v := range []string{"-oN;/tmp/x", "--help", "-"} {
		if _, err := RunPortScan(t.Context(), o, []string{v}, []int{80}); err == nil ||
			!strings.Contains(err.Error(), "거부") {
			t.Errorf("RunPortScan target %q: err = %v, want a rejection", v, err)
		}
	}
}

// TestPortScanToolRejectsInjectedTargetThroughTool: the tool surface must show
// the refusal to the model instead of running anything.
func TestPortScanToolRejectsInjectedTargetThroughTool(t *testing.T) {
	tool := ScaffoldPortScanTool(PortScanOpts{Enabled: true, Binary: "definitely-not-nmap"},
		func() []string { return []string{"*"} })
	for _, v := range []string{"-oN;/tmp/x", "--help", "-"} {
		in := `{"targets":["` + v + `"],"ports":"80"}`
		res, err := tool.Call(context.Background(), []byte(in), &actool.ToolContext{})
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", v, err)
		}
		text := ""
		for _, c := range res.Content {
			text += c.Text
		}
		if !strings.Contains(text, "거부") {
			t.Errorf("target %q not rejected by the tool, got %q", v, text)
		}
	}
}

// TestNmapArgvTargetsAreValidated pins the last gate: the argv builder refuses
// a value that survived every earlier check by calling safeArgvTarget.
func TestNmapArgvTargetsAreValidated(t *testing.T) {
	if _, err := safeArgvTarget("-oX /tmp/x"); err == nil {
		t.Fatal("safeArgvTarget accepted an option-shaped target")
	}
	if got, err := safeArgvTarget("app.example.com"); err != nil || got != "app.example.com" {
		t.Fatalf("safeArgvTarget(app.example.com) = %q, %v", got, err)
	}
}

// TestNmapScanWritesOnlyToStdout documents that -oX is already taken by "-"
// (stdout); the injected -oN;/tmp/x above would have appended a second output.
func TestInjectedOutputFileIsNotCreated(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("test setup error: file exists")
	}
	o := PortScanOpts{Enabled: true, Binary: "definitely-not-nmap", MaxTargets: 1}
	if _, err := RunPortScan(t.Context(), o, []string{"-oN;" + out}, []int{80}); err == nil {
		t.Fatal("injected target accepted")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("injected -oN target created a file")
	}
}
