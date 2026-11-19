package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestFindingCrossCheckBuildVerification(t *testing.T) {
	cases := []struct{ in, want string }{
		{"confirmed", CrossCheckVerdictConfirmed},
		{"refuted", "failed"},
		{"inconclusive", CrossCheckVerdictInconclusive},
		{"", CrossCheckVerdictInconclusive},
		{"maybe", CrossCheckVerdictInconclusive},
		{"failed", CrossCheckVerdictInconclusive},
	}
	for _, c := range cases {
		raw := BuildCrossCheckVerification(c.in, "근거", "p/m")
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("verdict %q: bad json %v (%s)", c.in, err, raw)
		}
		if doc["verdict"] != c.want {
			t.Fatalf("verdict %q → %v, want %s", c.in, doc["verdict"], c.want)
		}
		if doc["reason"] != "근거" || doc["reviewer"] != "p/m" || doc["source"] != "cross_check" {
			t.Fatalf("verdict %q: doc=%v", c.in, doc)
		}
	}
	if got := BuildCrossCheckVerification("confirmed", "", ""); got == "" {
		t.Fatal("empty json")
	}
}

func TestFindingCrossCheckPickProfileAndApply(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	suffix := time.Now().UnixNano()
	insertProfile := func(name, model string, def bool) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key,is_default) VALUES($1,'openai',$2,$3,$4) RETURNING id`,
			fmt.Sprintf("%s-%d", name, suffix), model, "k-"+name, def).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	t.Cleanup(func() { d.Close() })

	// 활성 프로필이 없으면 고르지 않는다(다른 프로필 여부를 확인할 수 없음).
	savedDefaults := map[int64]bool{}
	rows, err := d.Query(`SELECT id, is_default FROM llm_profiles WHERE is_default`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var def bool
		if err := rows.Scan(&id, &def); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		savedDefaults[id] = def
	}
	rows.Close()
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`)
		for id, def := range savedDefaults {
			if def {
				_, _ = d.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, id)
			}
		}
	})
	if _, err := d.Exec(`UPDATE llm_profiles SET is_default=false WHERE is_default`); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := d.PickCrossCheckProfile(); err != nil || ok || p != nil {
		t.Fatalf("no active profile: p=%+v ok=%v err=%v", p, ok, err)
	}

	insertProfile("crosscheck-active", fmt.Sprintf("cc-active-model-%d", suffix), true)
	if p, ok, err := d.PickCrossCheckProfile(); err == nil && ok && p.Model == fmt.Sprintf("cc-active-model-%d", suffix) {
		t.Fatalf("active profile must not be its own reviewer: %+v", p)
	}

	// 이름이 달라도 모델이 같으면 대조 후보가 아니다.
	activeModel := fmt.Sprintf("cc-active-model-%d", suffix)
	insertProfile("crosscheck-same-model", activeModel, false)
	if p, ok, err := d.PickCrossCheckProfile(); err != nil || (ok && p.Model == activeModel) {
		t.Fatalf("same model must not be picked: p=%+v ok=%v err=%v", p, ok, err)
	}

	// api_key 없는 프로필은 후보가 아니다.
	var noKey int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,is_default) VALUES($1,'openai',$2,false) RETURNING id`,
		fmt.Sprintf("crosscheck-nokey-%d", suffix), fmt.Sprintf("cc-nokey-%d", suffix)).Scan(&noKey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, noKey) })
	noKeyModel := fmt.Sprintf("cc-nokey-%d", suffix)
	if p, ok, err := d.PickCrossCheckProfile(); err != nil || (ok && p.Model == noKeyModel) {
		t.Fatalf("profile without api key must not be picked: p=%+v ok=%v err=%v", p, ok, err)
	}

	reviewer := insertProfile("crosscheck-reviewer", fmt.Sprintf("cc-reviewer-model-%d", suffix), false)
	p, ok, err := d.PickCrossCheckProfile()
	if err != nil || !ok || p == nil {
		t.Fatalf("pick: p=%+v ok=%v err=%v", p, ok, err)
	}
	if p.Model == activeModel || p.Model == noKeyModel {
		t.Fatalf("picked reviewer %+v must differ from active/no-key profiles", p)
	}
	// 새로 넣은 reviewer 가 실제로 고를 수 있는 값인지까지 확인한다(앞선 동명 모델은 후보가 아님).
	var keyed int
	if err := d.QueryRow(`SELECT count(*) FROM llm_profiles WHERE id=$1 AND COALESCE(api_key,'')<>''`, reviewer).Scan(&keyed); err != nil || keyed != 1 {
		t.Fatalf("reviewer profile missing: keyed=%d err=%v", keyed, err)
	}

	fid, err := d.AddFinding(0, 0, "crosscheck", "대조 검증 테스트", "medium", "", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid)
		_, _ = d.DeleteFinding(fid)
	})
	ctx := context.Background()

	// 대조 모델이 부정하면(스위치 켜짐) 두 번 연속으로 오탐 전환된다.
	for i := 1; i <= DefaultAutoFalsePositiveAttempts; i++ {
		raw := BuildCrossCheckVerification(CrossCheckVerdictRefuted, "재현 불가", "reviewer/model")
		rec, flipped, err := d.ApplyFindingVerification(ctx, fid, raw, true, DefaultAutoFalsePositiveAttempts)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Attempts != i || rec.FailedStreak != i {
			t.Fatalf("attempt %d counters: %+v", i, rec)
		}
		wantFlip := i == DefaultAutoFalsePositiveAttempts
		if flipped != wantFlip {
			t.Fatalf("attempt %d flipped=%v, want %v", i, flipped, wantFlip)
		}
	}
	var status, stored string
	if err := d.QueryRow(`SELECT status, COALESCE(verification::text,'') FROM findings WHERE id=$1`, fid).Scan(&status, &stored); err != nil {
		t.Fatal(err)
	}
	if status != FindingFalsePositive {
		t.Fatalf("status=%s, want %s", status, FindingFalsePositive)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stored), &doc); err != nil {
		t.Fatalf("stored verification: %v (%s)", err, stored)
	}
	if doc["source"] != "cross_check" || doc["reviewer"] != "reviewer/model" {
		t.Fatalf("stored verification lost cross-check fields: %s", stored)
	}
}
