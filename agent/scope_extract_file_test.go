package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// A command whose host list lives in a file must still be caught: `cat
// hosts.txt | sniper` names no host on the command line.
func TestDeniedTargetsReadsFileContents(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(hosts, []byte("app.example.com\n# comment\nevil.example.net\n203.0.113.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	allow := []string{"app.example.com", "203.0.113.9"}

	got := deniedTargetsIn("cat "+hosts, allow, "")
	if len(got) != 1 || got[0] != "evil.example.net" {
		t.Fatalf("cat <%s> denied = %v, want [evil.example.net]", hosts, got)
	}

	// A reader with options / a grep pattern still resolves the file operand.
	got = deniedTargetsIn("grep -i example "+hosts, allow, "")
	if len(got) != 1 || got[0] != "evil.example.net" {
		t.Fatalf("grep denied = %v, want [evil.example.net]", got)
	}

	// A plain local read that stays in scope is allowed.
	inScope := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(inScope, []byte("app.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d := deniedTargetsIn("cat "+inScope, allow, ""); len(d) != 0 {
		t.Fatalf("in-scope file denied = %v, want allowed", d)
	}
}

// The worker's own working directory is off limits for the file-content pass:
// the agent writes and reads its scripts/notes there all run long.
func TestDeniedTargetsSkipsOwnWorkingDir(t *testing.T) {
	runDir := t.TempDir()
	own := filepath.Join(runDir, "targets.txt")
	if err := os.WriteFile(own, []byte("evil.example.net\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	allow := []string{"app.example.com"}
	if d := deniedTargetsIn("cat "+own, allow, runDir); len(d) != 0 {
		t.Fatalf("file inside run dir denied = %v, want allowed", d)
	}
	// Relative form resolves against CWD, not runDir: unless the CWD IS the run
	// dir, the same content outside it is still inspected.
	if d := deniedTargetsIn("cat "+filepath.Join(runDir, "targets.txt"), allow, filepath.Join(runDir, "other")); len(d) == 0 {
		t.Fatal("file outside the scoped root should be inspected")
	}
}

// Missing / unreadable files never block (a read failure must not stop work).
func TestDeniedTargetsIgnoresMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.txt")
	if d := deniedTargetsIn("cat "+missing, []string{"app.example.com"}, ""); len(d) != 0 {
		t.Fatalf("missing file denied = %v, want allowed", d)
	}
	// Directories are not read either.
	if d := deniedTargetsIn("cat /", nil, ""); len(d) != 0 {
		t.Fatalf("directory read denied = %v, want allowed", d)
	}
}

func TestHostsInTextFiltersProse(t *testing.T) {
	got := hostsInText("see README.md for 1.2.3 and http://api.example.com/x\n10.0.0.7:8080\nscanme.example.org")
	want := map[string]bool{"api.example.com": true, "10.0.0.7": true, "scanme.example.org": true}
	for _, h := range got {
		if !want[h] {
			t.Errorf("unexpected host %q (all: %v)", h, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("hostsInText = %v, want %v", got, want)
	}
}

func TestExtractFileTargetsOnlyKnownReaders(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(f, []byte("evil.example.net\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := extractFileTargets("echo "+f, ""); len(got) != 0 {
		t.Errorf("echo should not read file contents, got %v", got)
	}
	if got := extractFileTargets("printf %s "+f, ""); len(got) != 0 {
		t.Errorf("printf should not read file contents, got %v", got)
	}
	if got := extractFileTargets("cat "+f, ""); len(got) != 1 || got[0] != "evil.example.net" {
		t.Errorf("cat got %v, want [evil.example.net]", got)
	}
	// PowerShell read verbs use the same file list.
	if got := extractFileTargets("Get-Content "+f, ""); len(got) != 1 || got[0] != "evil.example.net" {
		t.Errorf("Get-Content got %v, want [evil.example.net]", got)
	}
}

func TestExtractFileTargetsCapsReadSize(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "big.txt")
	big := make([]byte, maxScopeFileBytes+4096)
	for i := range big {
		big[i] = '#'
	}
	// A host beyond the cap is not seen; one inside it is.
	copy(big, "first.example.net\n")
	copy(big[maxScopeFileBytes:], "late.example.net\n")
	big[len(big)-1] = '\n'
	if err := os.WriteFile(f, big, 0o644); err != nil {
		t.Fatal(err)
	}
	got := extractFileTargets("cat "+f, "")
	found := map[string]bool{}
	for _, h := range got {
		found[h] = true
	}
	if !found["first.example.net"] {
		t.Errorf("host inside the 64KB cap not found: %v", got)
	}
	if found["late.example.net"] {
		t.Errorf("host beyond the 64KB cap should not be read: %v", got)
	}
}
