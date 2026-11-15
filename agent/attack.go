package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// AttackTactics is the MITRE ATT&CK Enterprise tactic set (kill-chain order).
var AttackTactics = []string{
	"recon", "resource-dev", "initial-access", "execution", "persistence",
	"privilege-escalation", "defense-evasion", "credential-access", "discovery",
	"lateral-movement", "collection", "c2", "exfiltration", "impact",
}

// attackTacticSet is AttackTactics as a lookup set for validation.
var attackTacticSet = func() map[string]bool {
	m := make(map[string]bool, len(AttackTactics))
	for _, t := range AttackTactics {
		m[t] = true
	}
	return m
}()

// NormalizeTactic maps an LLM-supplied tactic label to a canonical tactic id.
// Accepts the plain id case-insensitively as well as common aliases ("reconnaissance",
// "exfil", "command-and-control"). Returns "" when the label is not recognised.
func NormalizeTactic(label string) string {
	s := strings.ToLower(strings.TrimSpace(label))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	if attackTacticSet[s] {
		return s
	}
	switch s {
	case "reconnaissance", "reconnaissance-and-active-scanning", "scan", "scanning", "enumeration", "osint":
		return "recon"
	case "resource-development", "resource-devel":
		return "resource-dev"
	case "privesc":
		return "privilege-escalation"
	case "creds":
		return "credential-access"
	case "lateral":
		return "lateral-movement"
	case "command-and-control", "command-control", "c&c", "cc":
		return "c2"
	case "exfil":
		return "exfiltration"
	}
	return ""
}

// tacticKeywords maps a tactic to the intent-summary keywords that imply it, in
// priority order (the first tactic whose keyword matches wins). Korean and English
// terms are both covered because intents are written by an LLM in either language.
var tacticKeywords = []struct {
	tactic string
	words  []string
}{
	{"impact", []string{"ransomware", "데이터 파괴", "deface", "와이퍼", "wiper", "dos 공격", "서비스 거부"}},
	{"exfiltration", []string{"exfil", "데이터 유출", "데이터 빼내", "유출 경로", "dump database", "db 덤프"}},
	{"c2", []string{"c2 ", "command and control", "c&c", "reverse shell", "리버스 셸", "비콘", "beacon", "역방향 연결"}},
	{"lateral-movement", []string{"lateral", "측면 이동", "횡적 이동", "내부 피벗", "lateral pivot", "internal pivot", "pivot from", "pivot to", "pivot into", "internal network", "내부망", "pivot", "socks", "터널링", "터널"}},
	{"privilege-escalation", []string{"privilege escalation", "권한 상승", "권한상승", "privesc", "sudo", "setuid", "로컬 관리자", "root 획득", "root 권한"}},
	{"persistence", []string{"persistence", "지속성", "지속 공격", "백도어", "backdoor", "cron", "systemd", "시작 프로그램", "예약 작업"}},
	{"credential-access", []string{"credential", "password", "passwd", "pass-the-hash", "kerberoast", "ntlm", "해시 탈취", "자격증명", "비밀번호", "패스워드", "계정 탈취", "ticket", "로그인 우회", "토큰 탈취"}},
	{"execution", []string{"rce", "remote code execution", "command injection", "명령어 주입", "명령 주입", "upload", "파일 업로드", "업로드", "webshell", "웹셸", "code execution", "코드 실행"}},
	{"initial-access", []string{"sql injection", "sqli", "xss", "ssrf", "취약점", "cve-", "exploit", "익스플로잇", "auth bypass", "인증 우회", "취약한 버전", "침투"}},
	{"recon", []string{"subdomains", "subdomain", "서브도메인", "ports", "port", "포트", "directories", "directory", "디렉토리", "endpoints", "endpoint", "엔드포인트", "fingerprint", "핑거프린트", "crawl", "크롤", "recon", "정찰", "자산 수집", "dns", "whois", "스캔"}},
	{"discovery", []string{"discovery", "내부 정찰", "내부 자원", "share 열거", "공유 열거", "내부 서비스"}},
	{"defense-evasion", []string{"defense evasion", "방어 우회", "waf 우회", "waf bypass", "log 삭제", "로그 삭제", "은닉"}},
	{"collection", []string{"collection", "정보 수집", "민감 정보", "민감정보", "내부 문서"}},
	{"resource-dev", []string{"resource development", "c2 인프라", "공격 인프라", "도메인 구입", "악성 도메인"}},
}

// inferTactic guesses the ATT&CK tactic of an intent from its summary text.
// It is keyword matching with two rules: the LONGEST matching keyword wins (so the
// specific phrase "privilege escalation" beats the generic word "exploit" appearing
// elsewhere in the text), and ties are broken by table order (earlier row = the more
// advanced kill-chain stage). ASCII keywords match on word boundaries so short words
// like "port" do not fire inside "report"; localized keywords match as substrings.
// Returns "" when nothing matches (the intent then stays unlabelled and counts only
// in the coverage denominator, never against a tactic).
func inferTactic(summary string) string {
	s := strings.ToLower(summary)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	best, bestLen := "", 0
	for _, t := range tacticKeywords {
		for _, w := range t.words {
			if len(w) <= bestLen || !keywordHit(s, w) {
				continue
			}
			best, bestLen = t.tactic, len(w)
		}
	}
	return best
}

// keywordHit reports whether w occurs in s (both already lowercased). ASCII-only
// keywords require a word boundary; anything with a non-ASCII byte is matched as a
// plain substring (CJK/Korean text has no space-delimited words).
func keywordHit(s, w string) bool {
	if !isASCII(w) {
		return strings.Contains(s, w)
	}
	for from := 0; ; {
		i := strings.Index(s[from:], w)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(w)
		if (start == 0 || !isWordByte(s[start-1])) && (end == len(s) || !isWordByte(s[end])) {
			return true
		}
		from = start + 1
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'
}

// TacticCoverage counts intents per ATT&CK tactic. A node's explicit payload
// "tactic" wins; without one the summary is inferred, so legacy intents written
// before labelling still count. Only intent nodes are considered; every other kind
// is ignored.
func TacticCoverage(nodes []*db.Node) map[string]int {
	out := map[string]int{}
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindIntent {
			continue
		}
		var p struct {
			Tactic  string `json:"tactic"`
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		t := NormalizeTactic(p.Tactic)
		if t == "" {
			t = inferTactic(p.Summary)
		}
		if t != "" {
			out[t]++
		}
	}
	return out
}
