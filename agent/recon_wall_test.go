package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReconWallAlarmsAfterLimit(t *testing.T) {
	w := newReconWall()
	for i := 1; i <= reconWallLimit; i++ {
		ok, n := w.admit("10.0.0.1:3000|login")
		if !ok {
			t.Fatalf("call %d must pass, got refused", i)
		}
		if n != i {
			t.Fatalf("count: got %d want %d", n, i)
		}
	}
	ok, n := w.admit("10.0.0.1:3000|login")
	if ok {
		t.Fatalf("call %d must be refused (limit %d)", reconWallLimit+1, reconWallLimit)
	}
	if n != reconWallLimit+1 {
		t.Fatalf("refused count: got %d", n)
	}
}

func TestReconWallTracksTargetsSeparately(t *testing.T) {
	w := newReconWall()
	for i := 0; i < reconWallLimit; i++ {
		w.admit("hostA|q")
	}
	if ok, _ := w.admit("hostB|q"); !ok {
		t.Fatal("a different target must start with a fresh budget")
	}
}

func TestReconWallEmptyTargetAlwaysAdmitted(t *testing.T) {
	w := newReconWall()
	for i := 0; i < reconWallLimit*3; i++ {
		if ok, _ := w.admit(""); !ok {
			t.Fatal("unattributable lookups must never be refused")
		}
	}
}

func TestReconWallOverflowFailsOpen(t *testing.T) {
	w := newReconWall()
	for i := 0; i < reconWallMaxTracked; i++ {
		w.admit(targetN(i))
	}
	ok, _ := w.admit("brand-new-target")
	if !ok {
		t.Fatal("beyond the tracking cap the wall must stop policing, not block")
	}
}

func targetN(i int) string {
	b := []byte("t")
	for v := i; ; v /= 10 {
		b = append(b, byte('0'+v%10))
		if v < 10 {
			break
		}
	}
	return string(b)
}

func TestReconAssetKeyGroupsPagesNotIDs(t *testing.T) {
	a := reconAssetKey("app", "port==3000 AND technology=nginx", 0, nil)
	b := reconAssetKey("app", "port==3000   AND technology=nginx", 0, nil)
	if a == "" || a != b {
		t.Fatalf("same query in different whitespace must share a key: %q vs %q", a, b)
	}
	if reconAssetKey("", "", 12, nil) != "" {
		t.Fatal("id lookups are real work and must not be policed")
	}
	if reconAssetKey("", "", 0, []int64{1, 2}) != "" {
		t.Fatal("ids lookups must not be policed")
	}
	if reconAssetKey("", "", 0, nil) != "" {
		t.Fatal("an empty call has no target")
	}
}

func TestReconAssetLabelIsReadable(t *testing.T) {
	if got := reconAssetLabel("app", "port==3000", 0, nil); !strings.Contains(got, "type=app") || !strings.Contains(got, "port==3000") {
		t.Fatalf("label must name type and dsl, got %q", got)
	}
}

func TestReconWallRefusalNamesAttackToolsAndSaysAlive(t *testing.T) {
	msg := reconWallRefusal("type=app dsl=port==3000", reconWallLimit+1)
	for _, want := range []string{"조회 거절", "3회", "계속 실행 중", reconAttackTools[0]} {
		if !strings.Contains(msg, want) {
			t.Fatalf("refusal must contain %q, got %q", want, msg)
		}
	}
}

func TestListAssetsRefusesRepeatedQuery(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	ts.reconWall = newReconWall()
	tool := ts.listAssets()
	in := json.RawMessage(`{"dsl":"port==3000"}`)
	var lastErr string
	for i := 0; i <= reconWallLimit; i++ {
		res, err := tool.Call(t.Context(), in, nil)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		lastErr = res.Flatten()
	}
	if !strings.Contains(lastErr, "조회 거절") {
		t.Fatalf("the %dth identical lookup must be refused, got %q", reconWallLimit+1, lastErr)
	}
}

func TestListAssetsNotPolicedWhenDisabled(t *testing.T) {
	off := func() bool { return false }
	old := ReconWallEnabled
	ReconWallEnabled = off
	t.Cleanup(func() { ReconWallEnabled = old })

	ts := NewToolSet(nil, "worker")
	ts.reconWall = newReconWall()
	tool := ts.listAssets()
	for i := 0; i <= reconWallLimit; i++ {
		res, err := tool.Call(t.Context(), json.RawMessage(`{"dsl":"port==3000"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Flatten(), "조회 거절") {
			t.Fatal("with the switch off the wall must never refuse")
		}
	}
}
