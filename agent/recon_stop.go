package agent

// recon_stop.go (F7-B): 정찰만 반복하는 태스크를 "자동 정지"하는 스위치.
//
// A안(recon_wall.go)은 work 안에서 같은 조회를 막고 계속 실행시킨다. 그래도
// worker 가 조회 도구만 계속 부르면(예: 매번 다른 query 로) 태스크는 산다.
// 2026-11-26 실측: 태스크 796 은 list_assets 288회로 28시간, 810 은 21시간을
// finding 0 으로 태웠다.
//
// B안은 그 경우 태스크를 멈춘다. 다만 **기본값은 꺼짐**이다:
// 거의 다 이룬 태스크를 죽일 수 있기 때문이다. 켜려면 설정
// recon_stop_enabled=true.

import "sync"

// ReconStopEnabled is supplied by the host (settings key recon_stop_enabled,
// default OFF). A nil parent means off — the safe default.
var ReconStopEnabled func() bool

func reconStopOn() bool {
	return ReconStopEnabled != nil && ReconStopEnabled()
}

// ReconStallCheck is what the engine polls on its checkpoint tick: it reports
// the recorded stall evidence for one work, and the caller decides to stop the
// task when the switch is on and the evidence persists.
type ReconStallCheck struct {
	// Streak is how many consecutive rounds reported a repeat.
	Streak int
	// Targets are the stalled lookup targets (may be empty).
	Targets []string
}

const (
	// reconStopStreak is how many consecutive stalled rounds turn into a stop
	// decision once the switch is on.
	reconStopStreak = 3
)

// reconStopGate is the per-task counter behind the stop switch. Kept separate
// from the wall counter (which is per work) so the engine can hold a reference
// for the task lifetime without reaching into worker state.
type reconStopGate struct {
	mu     sync.Mutex
	streak int
}

func newReconStopGate() *reconStopGate { return &reconStopGate{} }

// NewReconStopGate returns an empty stall gate for the engine watchdog.
type ReconStopGate = reconStopGate

func NewReconStopGate() *ReconStopGate { return newReconStopGate() }

// ReconStopOn reports whether the operator turned the stall stop on.
func ReconStopOn() bool { return reconStopOn() }

// Observe records one poll's assessment and reports whether the stop threshold
// has been reached.
func (g *reconStopGate) Observe(stalled int) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if stalled <= 0 {
		g.streak = 0
		return false, 0
	}
	g.streak++
	return g.streak >= reconStopStreak, g.streak
}

// observe records one round's assessment and reports whether the stop
// threshold has been reached. streak resets on any round without a repeat, so
// a task that alternates lookup and attack work is never stopped.
func (g *reconStopGate) observe(repeats int) (bool, int) {
	return g.Observe(repeats)
}
