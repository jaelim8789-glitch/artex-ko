package agent

import "testing"

// TestZZParentDomainEscalation demonstrates targetAllowed's bidirectional
// suffix match: authorizing only a subdomain (app.example.com) also admits the
// PARENT domain (example.com), because the second HasSuffix checks whether the
// allow entry is a subdomain of the target. Siblings stay denied, so the gap is
// specifically parent-domain (and any ancestor label) escalation.
func TestZZParentDomainEscalation(t *testing.T) {
	allow := []string{"app.example.com"}
	for _, c := range []struct {
		target string
		want   bool
	}{
		{"app.example.com", true},       // exact: in scope
		{"x.app.example.com", true},     // sub-subdomain: in scope
		{"example.com", false},          // PARENT: must be out of scope
		{"mail.example.com", false},     // sibling: out of scope
		{"evil.example.com", false},     // sibling: out of scope
		{"notexample.com", false},       // unrelated: out of scope
		{"example.com.evil.net", false}, // lookalike: out of scope
	} {
		got := targetAllowed(c.target, allow)
		status := "OK"
		if got != c.want {
			status = "MISMATCH"
		}
		t.Logf("%s targetAllowed(%q, %v) = %v (want %v)", status, c.target, allow, got, c.want)
	}
}
