package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunNucleiRejectsMissingTemplates pins the guard against the most dangerous
// false negative: a bad -t path makes nuclei exit with "no templates provided"
// after a 0-hit run, which an agent would read as "target is clean".
func TestRunNucleiRejectsMissingTemplates(t *testing.T) {
	o := NucleiOpts{Enabled: true, Binary: "nuclei", MaxTargets: 1}
	if _, err := RunNuclei(t.Context(), o, []string{"example.com"}, filepath.Join(os.TempDir(), "no-such-templates-xyz")); err == nil {
		t.Fatal("expected an error for a missing template path")
	}
	if _, err := RunNuclei(t.Context(), o, []string{"example.com"}, ""); err == nil || !strings.Contains(err.Error(), "템플릿 경로가 지정되지 않았습니다") {
		t.Fatalf("expected an empty-template-path error, got %v", err)
	}
}

// TestRunNucleiReportsWalkError: an unreadable subtree must not read as
// "템플릿 없음" — the real Walk error has to surface so the agent can tell the
// difference between a broken template tree and an empty one.
func TestRunNucleiReportsWalkError(t *testing.T) {
	root := t.TempDir()
	blocked := filepath.Join(root, "blocked")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	// 읽기 권한을 뺀 하위 디렉터리: Windows 는 그냥 읽어버리지만 unix 는 Walk 에서 에러를 낸다.
	if err := os.WriteFile(filepath.Join(blocked, "child.yml"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil {
		t.Skipf("chmod not available: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })
	if filepath.Walk(root, func(string, os.FileInfo, error) error { return nil }) == nil {
		t.Skip("filesystem does not report the unreadable subtree")
	}
	o := NucleiOpts{Enabled: true, Binary: "nuclei", MaxTargets: 1}
	_, err := RunNuclei(t.Context(), o, []string{"example.com"}, root)
	if err == nil || strings.Contains(err.Error(), "템플릿이 없습니다") {
		t.Fatalf("walk 실패가 '템플릿 없음'으로 오진됨: %v", err)
	}
}

// TestRunNucleiRejectsEmptyTemplateDir: a directory with no .yaml files is the
// same false negative as a missing path.
func TestRunNucleiRejectsEmptyTemplateDir(t *testing.T) {
	dir := t.TempDir()
	o := NucleiOpts{Enabled: true, Binary: "nuclei", MaxTargets: 1}
	if _, err := RunNuclei(t.Context(), o, []string{"example.com"}, dir); err == nil {
		t.Fatal("expected an error for a template dir without templates")
	}
}
