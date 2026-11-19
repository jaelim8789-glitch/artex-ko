package agent

import (
	"strings"
	"testing"
)

func TestExtractVersionHints(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []string
	}{
		{
			name: "server banner",
			text: "Server: Apache/2.4.49 (Ubuntu)\nX-Powered-By: PHP/7.4.3",
			want: []string{"apache/2.4.49", "php/7.4.3"},
		},
		{
			name: "product space version",
			text: "login page says Juice Shop 20.4.0 ready",
			want: []string{"shop/20.4.0"},
		},
		{
			name: "bundle filename",
			text: `<script src="/js/jquery-1.12.4.min.js"></script>`,
			want: []string{"jquery/1.12.4"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := extractVersionHints(c.text)
			var keys []string
			for _, h := range got {
				keys = append(keys, h.Product+"/"+h.Version)
			}
			for _, w := range c.want {
				found := false
				for _, k := range keys {
					if k == w {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("missing %q in %v", w, keys)
				}
			}
		})
	}
}

func TestExtractVersionHintsSkipsNoise(t *testing.T) {
	// Structure, not software: schemes, mime types, bare numbers.
	text := "content-type: application/json; charset=utf-8 200 ok http/1.1 id 12345"
	if got := extractVersionHints(text); len(got) != 0 {
		t.Fatalf("noise produced hints: %+v", got)
	}
}

func TestExtractVersionHintsDeduplicates(t *testing.T) {
	text := "nginx 1.18.0 nginx 1.18.0 nginx 1.18.0"
	got := extractVersionHints(text)
	if len(got) != 1 {
		t.Fatalf("expected one deduplicated hint, got %+v", got)
	}
}

func TestRenderVersionLadderEmptyWithoutHints(t *testing.T) {
	if block := renderVersionLadder(nil); block != "" {
		t.Fatalf("ladder must stay empty without hints: %q", block)
	}
}

func TestRenderVersionLadderNamesTheLadder(t *testing.T) {
	block := renderVersionLadder([]VersionHint{{Product: "apache", Version: "2.4.49"}})
	for _, want := range []string{"apache 2.4.49", "deepseek_search", "nuclei_scan", "지어내지 마라"} {
		if !strings.Contains(block, want) {
			t.Fatalf("ladder missing %q:\n%s", want, block)
		}
	}
}

func TestRenderVersionLadderRequiresVerificationRun(t *testing.T) {
	block := renderVersionLadder([]VersionHint{{Product: "apache", Version: "2.4.49"}})
	for _, want := range []string{"template_id", "tags", "반드시 nuclei_scan 을 실제로 실행"} {
		if !strings.Contains(block, want) {
			t.Fatalf("ladder missing verification step %q:\n%s", want, block)
		}
	}
}
