package agent

import "testing"

// False positives measured in the activity table (348+19+18+9 blocks): the
// command only touches local files or the in-scope loopback asset, yet the
// extraction reported a "host" built from a file name, a quoted literal or an
// unresolved shell construct, and the scope guard blocked it.
//
// The allow list is what a local-engagement task actually carries: loopback and
// the in-scope target.
var fpAllow = []string{"127.0.0.1", "3001", inScope}

func TestScopeFalsePositiveLocalFileAndLiterals(t *testing.T) {
	cases := []string{
		`curl.exe -s http://127.0.0.1:3001/xxx -o index.html`,
		"(Get-Content t25.out.txt | Select-Object -Skip 48) -join \"`n\"",
		"[System.IO.File]::WriteAllText('probe.py', $code)",
		`@'...'@ | Set-Content probe.py`,
		"cd C:\\Users\\x\\task\\i1991; python probe.py",
		"python probe.py > g2.out",
		"python3 -c 'import urllib.request; print(1)'",
		"curl -s http://127.0.0.1:3001/feed.xml -o feed.xml",
		"curl -s http://127.0.0.1:3001/ -o out.json",
		"curl -s http://127.0.0.1:3001/ > page.html",
		"Get-Content report.txt | Select-String 'juice-sh.op'",
		`echo "http://127.0.0.1:3001/login"`,
	}
	for _, c := range cases {
		if d := deniedTargets(c, fpAllow); len(d) != 0 {
			t.Errorf("false positive: %q denied for %v", c, d)
		}
	}
}

func TestScopeFalsePositiveSplitsQuotedLiterals(t *testing.T) {
	// A quoted literal is data: splitting it at '/;/|' created a segment whose
	// verb was the file name inside the string (`xxx; import urllib.request`
	// -> host `urllib.request`).
	cases := []string{
		`find . -name '*.json' -exec grep -l 'http://127.0.0.1:3001/x' {} +`,
		`curl -s http://127.0.0.1:3001/ -d "a=1; import urllib.request; os.system('x')"`,
		`curl -s http://127.0.0.1:3001/xxx; import urllib.request`,
	}
	for _, c := range cases {
		if d := deniedTargets(c, fpAllow); len(d) != 0 {
			t.Errorf("false positive: %q denied for %v", c, d)
		}
	}
}

// Security must not weaken: same shapes, but the file/naming ambiguity carries a
// real out-of-scope destination.
func TestScopeFalsePositiveFixKeepsOutOfScopeBlocked(t *testing.T) {
	for _, c := range []string{
		`curl.exe -s http://evil.example.net/xxx -o index.html`,
		`@'...'@ | Set-Content probe.py; curl http://evil.example.net/x`,
		"curl -s http://127.0.0.1:3001/ -o out.txt http://evil.example.net/x",
		`curl -s http://127.0.0.1:3001/ -d "u=http://evil.example.net/x"`,
		"echo hi | tee out.txt; nmap -sV evil.example.net",
		"(Get-Content hosts.txt | Select-Object -Skip 1); nc evil.example.net 4444",
	} {
		if d := deniedTargets(c, fpAllow); len(d) == 0 {
			t.Errorf("out-of-scope destination not blocked: %q", c)
		}
	}
}
