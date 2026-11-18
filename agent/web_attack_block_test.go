package agent

import (
	"strings"
	"testing"
)

func TestWebAttackBlockAuthSessionIndependent(t *testing.T) {
	// auth_session is registered together with jwt/sourcemap, so the note must
	// appear whenever the tool exists — not only when sourcemap is on.
	got := webAttackBlock(true, false, true, false)
	if !strings.Contains(got, "auth_session") {
		t.Fatalf("auth_session note missing when sourcemap is off: %q", got)
	}
	if strings.Contains(got, "sourcemap_hunt") {
		t.Fatalf("sourcemap note leaked while sourcemap is off: %q", got)
	}

	off := webAttackBlock(true, true, false, false)
	if strings.Contains(off, "auth_session") {
		t.Fatalf("auth_session note emitted without the tool: %q", off)
	}

	none := webAttackBlock(false, false, false, false)
	if none != "" {
		t.Fatalf("block must be empty with no tools: %q", none)
	}
}
