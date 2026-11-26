package agent

// recon_wall.go (F7-A): 조회 반복을 "경고"에서 "거절"로 바꾼다.
//
// 배경(실측 2026-11-26): 태스크 796 은 list_assets 를 288회(전체 도구 호출의 59%)
// 부르고 finding 0 으로 28시간을 태웠다. 기존 recon_guard 는 코드로 판정하고
// planner 프롬프트에 경고만 넣었다(B2: "강제는 하지 않고 경고만"). 실측에서
// 경고로는 멈추지 않았다.
//
// A2 가 잡은 것과 같은 신호를 도구 호출 자체에 건다: 같은 work 가 같은 target 에
// 조회 도구를 reconWallLimit 회 넘기면 그 호출을 거절하고, 공격 도구를 지목한다.
// 태스크는 죽이지 않는다 — 거절된 호출은 work 에게 "다음은 이걸 해라"를 돌려준다.
//
// B2 주석의 걱정("조회를 막으면 폼도 안 읽고 공격부터 한다")은 임계를 3회로 둬서
// 피한다: 1회 확인 + 2회 교차 확인은 통과하고, 3회째 반복부터 막는다.

import (
	"fmt"
	"strings"
)

const (
	// reconWallLimit is how many times one work may look up the SAME target
	// before the call is refused. 1 informs, 2 cross-checks, 3 is a stall.
	reconWallLimit = 3
	// reconWallMaxTracked bounds the per-work target map so a worker that
	// queries thousands of distinct hosts cannot grow it without limit.
	reconWallMaxTracked = 512
)

// ReconWallEnabled is supplied by the host (settings key recon_wall_enabled,
// default ON). nil = off.
var ReconWallEnabled func() bool

func reconWallOn() bool {
	return ReconWallEnabled == nil || ReconWallEnabled()
}

// reconWall is the per-work counter keyed by target.
type reconWall struct {
	counts map[string]int
}

func newReconWall() *reconWall {
	return &reconWall{counts: map[string]int{}}
}

// admit records one lookup and reports whether it may proceed. target == ""
// (unparseable input) is always admitted: we only refuse what we can attribute.
func (w *reconWall) admit(target string) (bool, int) {
	if target == "" {
		return true, 0
	}
	if _, ok := w.counts[target]; !ok && len(w.counts) >= reconWallMaxTracked {
		return true, 0 // overflow: stop policing rather than fail closed
	}
	w.counts[target]++
	n := w.counts[target]
	if n > reconWallLimit {
		return false, n
	}
	return true, n
}

// reconAssetKey folds one list_assets call into the counter key. Pages of the
// same query share a key, so re-reading page 2 five times is the same stall as
// re-reading page 1. id/ids are excluded on purpose: fetching distinct assets by
// id is real work, not a lookup loop.
func reconAssetKey(typ, dsl string, id int64, ids []int64) string {
	if len(ids) > 0 {
		return ""
	}
	if id > 0 {
		return ""
	}
	d := strings.ToLower(strings.Join(strings.Fields(dsl), " "))
	t := strings.ToLower(strings.TrimSpace(typ))
	if d == "" && t == "" {
		return ""
	}
	return t + "|" + d
}

// reconAssetLabel is the human-readable target named in a refusal.
func reconAssetLabel(typ, dsl string, id int64, ids []int64) string {
	if id > 0 {
		return fmt.Sprintf("id=%d", id)
	}
	parts := make([]string, 0, 2)
	if typ != "" {
		parts = append(parts, "type="+typ)
	}
	if dsl != "" {
		parts = append(parts, "dsl="+dsl)
	}
	return strings.Join(parts, " ")
}

// reconWallRefusal is the text a refused lookup returns. It names the count and
// the attack tools so the next turn is actionable, and says the task is alive.
func reconWallRefusal(target string, n int) string {
	return fmt.Sprintf(
		"조회 거절: 이 work 가 이미 같은 대상(%s)을 조회 도구로 %d회 확인했습니다(허용 %d회). "+
			"추가 조회는 새 정보를 주지 않습니다. 태스크는 계속 실행 중입니다 — "+
			"이제 이 대상에 실제 입력을 보내십시오: %s. "+
			"이미 확인한 내용은 record_fact 로 기록하고 진행하십시오.",
		target, n-1, reconWallLimit, strings.Join(reconAttackTools, " / "))
}
