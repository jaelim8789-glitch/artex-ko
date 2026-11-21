package agent

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// envFactEvidence is one observed failure→repair pair for a shell form: the
// command that failed and the command that worked later in the same session.
// This is the ARTEX port of TokenEconomizer's envfacts "form_repair" idea
// (tokeneconomizer/microskills/envfacts.py): a fact is learned only from a
// FAILED form that a later SUCCESS repaired, never from a failure alone.
type envFactEvidence struct {
	Failed string
	Worked string
}

// toEvidence adapts the DB's (failed, worked) command pairs to the learner's
// evidence shape.
func toEvidence(pairs [][2]string) []envFactEvidence {
	out := make([]envFactEvidence, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, envFactEvidence{Failed: p[0], Worked: p[1]})
	}
	return out
}

// envFactMinSupport is the number of independent explorations that must show
// the same pair before it is injected. TokenEconomizer uses FIRE_MIN_N=4 and
// K_PROMOTE=3; ARTEX groups observations by exploration (one engagement), so 1
// is enough here and the cap on lines keeps the block small either way.
const envFactMinSupport = 1

// envFactMaxLines caps what lands in the worker prompt. The prompt budget is a
// measured constraint (see shellRules), so learned facts may never outgrow the
// hand-written rules.
const envFactMaxLines = 3

var envFactErrLine = regexp.MustCompile(`(?i)(not recognized|not found|Traceback|Blocked by hook|Non-existent domain|Cannot bind argument|is not recognized|No such file|Unknown)`)
var envFactNoise = regexp.MustCompile(`^[\s\-` + "`" + `=#*_]+$`)

// envFactCommandText pulls the command out of a Bash activity's `detail`, which
// stores the tool input as JSON ({"command": "..."}), falling back to the raw
// text when it is not that shape.
func envFactCommandText(detail string) string {
	d := strings.TrimSpace(detail)
	if strings.HasPrefix(d, "{") {
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal([]byte(d), &in) == nil && strings.TrimSpace(in.Command) != "" {
			return in.Command
		}
	}
	return d
}

// envFactForm reduces a command to the shell "form" it was typed in, so that
// `Get-Content A | Select-Object -First 5` and `Get-Content B` are the same
// kind of attempt (first token only) while a different verb is a different form.
func envFactForm(cmd string) string {
	f := strings.Fields(strings.TrimSpace(envFactCommandText(cmd)))
	for i := 0; i < len(f); i++ {
		tok := strings.TrimSuffix(f[i], ";")
		base := strings.ToLower(tok)
		if j := strings.LastIndexAny(base, `\/`); j >= 0 {
			base = base[j+1:]
		}
		base = strings.TrimSuffix(base, ".exe")
		if base == "" || base == "cd" || base == "chdir" || base == "sudo" || base == "powershell" {
			i++ // skip its argument too
			continue
		}
		// A `$var=...` assignment is not a command: skip it (and its value).
		if strings.ContainsAny(base, `=$'"`+"`") {
			continue
		}
		return base
	}
	return ""
}

// envFactNormalizeError keeps only the first error-ish line of an output, with
// paths and numbers flattened, so the same failure read from two sessions
// collapses to one signature.
func envFactNormalizeError(out string) string {
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if l == "" || envFactNoise.MatchString(l) || !envFactErrLine.MatchString(l) {
			continue
		}
		if len(l) > 120 {
			l = l[:120]
		}
		return strings.ToLower(envFactForm(l) + " " + l)
	}
	return ""
}

// learnEnvFacts folds each session's (failed, worked) command pairs into a
// count of supporting explorations and returns the prompt block for pairs that
// cleared envFactMinSupport. Callers pass one slice per exploration. Pure: no
// I/O, so it is unit-testable.
func learnEnvFacts(sessions [][]envFactEvidence) string {
	return learnEnvFactsMin(sessions, envFactMinSupport)
}

// learnEnvFactsMin is learnEnvFacts with an explicit support threshold, so a
// caller that has many explorations can demand corroboration from more than one.
func learnEnvFactsMin(sessions [][]envFactEvidence, minSupport int) string {
	if minSupport < 1 {
		minSupport = 1
	}
	support := map[string]map[int]struct{}{} // "failed→worked" -> exploring indices
	for i, pairs := range sessions {
		for _, p := range pairs {
			a, b := envFactForm(p.Failed), envFactForm(p.Worked)
			if a == "" || b == "" || a == b {
				continue
			}
			key := a + "→" + b
			if support[key] == nil {
				support[key] = map[int]struct{}{}
			}
			support[key][i] = struct{}{}
		}
	}
	type fact struct {
		key string
		n   int
	}
	var facts []fact
	for k, ss := range support {
		if len(ss) >= minSupport {
			facts = append(facts, fact{k, len(ss)})
		}
	}
	if len(facts) == 0 {
		return ""
	}
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].n != facts[j].n {
			return facts[i].n > facts[j].n
		}
		return facts[i].key < facts[j].key
	})
	// One line per failing form: the best-supported repair names it.
	seen := map[string]bool{}
	var kept []fact
	for _, f := range facts {
		a, _, _ := strings.Cut(f.key, "→")
		if seen[a] {
			continue
		}
		seen[a] = true
		kept = append(kept, f)
	}
	facts = kept
	if len(facts) > envFactMaxLines {
		facts = facts[:envFactMaxLines]
	}
	var b strings.Builder
	b.WriteString("\n\n**이 저장소에서 실제로 실패한 방식(세션 관측)**：")
	for _, f := range facts {
		a, c, _ := strings.Cut(f.key, "→")
		b.WriteString("\n- `" + a + "` 로 실패 → `" + c + "` 사용" + "（" + itoa(f.n) + "개 세션에서 확인）")
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}
