package agent

import (
	"runtime"
	"strings"
	"testing"
)

func TestWorkerSystemIncludesShellSpecOnWindows(t *testing.T) {
	got := workerSystem("", "", t.TempDir(), t.TempDir())
	tail := shellSpec()
	if runtime.GOOS == "windows" {
		if tail == "" {
			t.Fatal("shellSpec() is empty on windows")
		}
		if !strings.Contains(got, "Select-Object -First") || !strings.Contains(got, "Get-Content") {
			t.Fatalf("worker system prompt missing the Windows shell block")
		}
		// Order guarantee: the block sits before the language tail.
		if strings.Index(got, "Shell") > strings.Index(got, "输出语言规约") && strings.Index(got, "输出语言规约") >= 0 {
			t.Fatalf("shell block must precede langDirective")
		}
		return
	}
	if tail != "" || strings.Contains(got, "Select-Object -First") {
		t.Fatalf("shellSpec() must be empty off windows, got %q", tail)
	}
}
