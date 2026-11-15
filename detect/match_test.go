package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// corpusDir is the repo's real detections/ tree. Tests skip when the fork's
// corpus is not checked out next to the package.
func corpusDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../detections")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "suricata", "artex.rules")); err != nil {
		t.Skipf("detections/ corpus not present at %s: %v", dir, err)
	}
	return dir
}

// The load must keep exactly the rules a single HTTP request can be judged
// against, and must not invent matches for host/file/process rules.
func TestLoadRealCorpus(t *testing.T) {
	r := Load(corpusDir(t))
	if len(r.Warned) != 0 {
		t.Fatalf("unexpected load warnings: %v", r.Warned)
	}
	if len(r.Rules) < 4 {
		t.Fatalf("loaded %d rules, want >= 4: %+v", len(r.Rules), r.Rules)
	}
	ids := map[string]Rule{}
	for _, rule := range r.Rules {
		if rule.ID == "" || len(rule.Fields) == 0 {
			t.Fatalf("rule loaded without id/fields: %+v", rule)
		}
		ids[rule.ID] = rule
	}
	// The two Suricata UA signatures and the enrichment Sigma UA rule.
	for _, want := range []string{"1000001", "1000003", "34adfa15-1696-4322-afc0-f69988e9cc1e"} {
		if _, ok := ids[want]; !ok {
			t.Errorf("rule %s missing from the loaded set", want)
		}
	}
	// Host artifacts must not be loadable as request rules.
	for _, unwanted := range []string{"3bac40a5-a780-4d1f-a7e8-5d0daa29ef47", "f510564f-2958-4dc8-a188-3300a2f6f5a7"} {
		if _, ok := ids[unwanted]; ok {
			t.Errorf("host/file rule %s must not be loaded as a request rule", unwanted)
		}
	}
	// Indicators: User-Agent and string rows only (ports/schema are host leads).
	if len(r.Iocs) < 2 {
		t.Fatalf("loaded %d indicators, want >= 2: %+v", len(r.Iocs), r.Iocs)
	}
	for _, ioc := range r.Iocs {
		if ioc.Type != "http.user-agent" && ioc.Type != "string" {
			t.Errorf("indicator %q (%s) is not request-matchable and must not load", ioc.ID, ioc.Type)
		}
	}
	enrich := ids["34adfa15-1696-4322-afc0-f69988e9cc1e"]
	if len(enrich.Refs) == 0 || enrich.Refs[0] != "enrich-user-agent" {
		t.Errorf("Sigma UA rule should reference the enrich-user-agent indicator, got %v", enrich.Refs)
	}
}

// Five distinct real-corpus matches, plus the negative controls that prove the
// matcher is not over-firing.
func TestMatchRealCorpus(t *testing.T) {
	r := Load(corpusDir(t))
	marker := "【ARTEX 平台管控·非目标防御】"

	cases := []struct {
		name string
		ex   Exchange
		want []string // rule ids that MUST fire
		deny []string // rule ids that must NOT fire
	}{
		{
			name: "enrich UA on plain GET",
			ex:   Exchange{URL: "http://10.0.0.5/", Raw: "GET / HTTP/1.1\r\nHost: 10.0.0.5\r\nUser-Agent: artex-enrich/1.0\r\nAccept: */*\r\n\r\n"},
			want: []string{"1000001", "1000002", "34adfa15-1696-4322-afc0-f69988e9cc1e"},
			deny: []string{"1000003"},
		},
		{
			name: "norma WebFetch UA",
			ex:   Exchange{URL: "https://target.test/a", Raw: "GET /a HTTP/1.1\r\nHost: target.test\r\nUser-Agent: norma/0.4\r\n\r\n"},
			want: []string{"1000003"},
			deny: []string{"1000001", "1000002", "34adfa15-1696-4322-afc0-f69988e9cc1e"},
		},
		{
			name: "enrich UA on POST still matches the UA-only velocity rule",
			ex:   Exchange{URL: "http://10.0.0.6/", Raw: "POST /x HTTP/1.1\r\nHost: 10.0.0.6\r\nUser-Agent: artex-enrich/2.0\r\n\r\n"},
			want: []string{"1000002"},
			deny: []string{"1000001"}, // rule 1 requires http.method GET
		},
		{
			name: "guard marker inside a request body",
			ex:   Exchange{URL: "http://10.0.0.7/log", Raw: "POST /log HTTP/1.1\r\nHost: 10.0.0.7\r\nContent-Type: text/plain\r\n\r\n" + marker + " blocked Bash"},
			want: []string{"3add497e-36cb-47c4-8993-df8f98585ef7"},
			deny: []string{"1000001", "1000002", "1000003"},
		},
		{
			name: "self-update UA is an indicator hit only",
			ex:   Exchange{URL: "https://api.github.test/releases", Raw: "GET /releases HTTP/1.1\r\nHost: api.github.test\r\nUser-Agent: artex-selfupdate\r\n\r\n"},
			want: nil,
			deny: []string{"1000001", "1000002", "1000003", "34adfa15-1696-4322-afc0-f69988e9cc1e"},
		},
		{
			name: "ordinary browser request matches nothing",
			ex:   Exchange{URL: "http://10.0.0.8/", Raw: "GET / HTTP/1.1\r\nHost: 10.0.0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0)\r\n\r\n"},
			want: nil,
			deny: []string{"1000001", "1000002", "1000003", "34adfa15-1696-4322-afc0-f69988e9cc1e", "3add497e-36cb-47c4-8993-df8f98585ef7"},
		},
	}
	total := 0
	for _, tc := range cases {
		hits := Match(r, tc.ex)
		got := map[string]Hit{}
		for _, h := range hits {
			got[h.RuleID] = h
			if h.MatchedAt == "" {
				t.Errorf("%s: hit %s has no matched_at", tc.name, h.RuleID)
			}
			if h.URL != tc.ex.URL {
				t.Errorf("%s: hit URL %q != exchange URL %q", tc.name, h.URL, tc.ex.URL)
			}
		}
		for _, id := range tc.want {
			if _, ok := got[id]; !ok {
				t.Errorf("%s: expected rule %s to fire, got %v", tc.name, id, idsOf(hits))
			}
		}
		for _, id := range tc.deny {
			if _, ok := got[id]; ok {
				t.Errorf("%s: rule %s must not fire, got %v", tc.name, id, idsOf(hits))
			}
		}
		total += len(tc.want)
	}
	if total < 5 {
		t.Fatalf("only %d positive matches exercised, want >= 5", total)
	}

	// Indicator values resolve for the two UA rows.
	ua := Exchange{URL: "http://10.0.0.9/", Raw: "GET / HTTP/1.1\r\nHost: 10.0.0.9\r\nUser-Agent: artex-enrich/1.0\r\n\r\n"}
	iocs := IoCHits(r, ua)
	if len(iocs) == 0 || iocs[0].ID != "enrich-user-agent" {
		t.Fatalf("want the enrich-user-agent indicator hit, got %+v", iocs)
	}
}

func idsOf(hits []Hit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.RuleID)
	}
	return out
}

// A broken file must warn and be skipped without taking the rest down.
func TestLoadSkipsBrokenFiles(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "suricata", "artex.rules"), "alert http any any -> any any (msg:\"ok\"; http.user_agent; content:\"badua/\"; sid:900; rev:1;)\nthis line is not a rule\n")
	mustWrite(t, filepath.Join(dir, "sigma", "broken.yml"), "title: [unclosed\n")
	mustWrite(t, filepath.Join(dir, "sigma", "ok.yml"), "title: T\nid: ok-1\ndetection:\n  selection:\n    cs-user-agent: 'badua/'\n  condition: selection\nlevel: low\n")
	mustWrite(t, filepath.Join(dir, "indicators", "artex_indicators.csv"), "id,type,value,perspective,source,rule,description\n")
	r := Load(dir)
	if len(r.Rules) != 2 {
		t.Fatalf("want the 2 good rules, got %+v (warned %v)", r.Rules, r.Warned)
	}
	if len(r.Warned) < 2 {
		t.Fatalf("want warnings for the broken yaml and the unparseable line, got %v", r.Warned)
	}
	hits := Match(r, Exchange{URL: "http://h/", Raw: "GET / HTTP/1.1\r\nUser-Agent: badua/1\r\n\r\n"})
	if len(hits) != 2 {
		t.Fatalf("want both rules to fire, got %v", idsOf(hits))
	}
}

// oversized.yml 은 2MiB 상한을 넘겨 스킵되어야 하고, 정상 규칙은 그대로 로드되어야 한다.
func TestLoadSkipsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "sigma", "ok.yml"), "title: T\nid: ok-1\ndetection:\n  selection:\n    cs-user-agent: 'badua/'\n  condition: selection\nlevel: low\n")
	big := filepath.Join(dir, "sigma", "huge.yml")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(3 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	r := Load(dir)
	if len(r.Rules) != 1 || r.Rules[0].ID != "ok-1" {
		t.Fatalf("want only ok-1, got %+v", r.Rules)
	}
	found := false
	for _, w := range r.Warned {
		if strings.Contains(w, "huge.yml") && strings.Contains(w, "상한") {
			found = true
		}
	}
	if !found {
		t.Fatalf("초과 파일 경고 없음: %v", r.Warned)
	}
}

func TestLoadMissingCorpusIsEmpty(t *testing.T) {
	r := Load(filepath.Join(t.TempDir(), "nope"))
	if len(r.Rules) != 0 || len(r.Iocs) != 0 {
		t.Fatalf("missing corpus must load empty, got %+v", r)
	}
	if len(r.Warned) == 0 {
		t.Fatal("missing corpus must be recorded in Warned")
	}
	if hits := Match(r, Exchange{Raw: "GET / HTTP/1.1\r\nUser-Agent: artex-enrich/1.0\r\n\r\n"}); len(hits) != 0 {
		t.Fatalf("no rules must mean no hits, got %v", idsOf(hits))
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
