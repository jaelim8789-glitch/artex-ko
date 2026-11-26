package agent

import "testing"

func TestReconStopGateOffByDefault(t *testing.T) {
	old := ReconStopEnabled
	ReconStopEnabled = nil
	t.Cleanup(func() { ReconStopEnabled = old })
	if reconStopOn() {
		t.Fatal("the stop switch must default to OFF — an unfinished task is worse than a wasted one")
	}
}

func TestReconStopGateCountsConsecutiveStalls(t *testing.T) {
	g := newReconStopGate()
	for i := 1; i < reconStopStreak; i++ {
		stop, n := g.observe(1)
		if stop {
			t.Fatalf("round %d must not stop yet (threshold %d)", i, reconStopStreak)
		}
		if n != i {
			t.Fatalf("streak: got %d want %d", n, i)
		}
	}
	stop, n := g.observe(1)
	if !stop || n != reconStopStreak {
		t.Fatalf("round %d must stop: stop=%v streak=%d", reconStopStreak, stop, n)
	}
}

func TestReconStopGateResetsOnProgress(t *testing.T) {
	g := newReconStopGate()
	g.observe(1)
	g.observe(1)
	if stop, n := g.observe(0); stop || n != 0 {
		t.Fatalf("a round without a repeat must reset: stop=%v streak=%d", stop, n)
	}
	stop, n := g.observe(1)
	if stop || n != 1 {
		t.Fatalf("after a reset the streak starts over: stop=%v streak=%d", stop, n)
	}
}
