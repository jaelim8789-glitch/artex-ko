package db

import (
	"context"
	"encoding/json"
	"testing"
)

func TestFindingVerifyAutoFalsePositive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "verify-auto-fp", "오탐 자동 전환 테스트", "medium", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid)
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	ctx := context.Background()
	failed := `{"verdict":"failed","reason":"재요청 실패"}`

	verificationState := func() (FindingVerificationRecord, string) {
		t.Helper()
		var raw, status string
		if err := d.QueryRow(`SELECT COALESCE(verification::text,''), status FROM findings WHERE id=$1`, fid).Scan(&raw, &status); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Attempts     int `json:"attempts"`
			FailedStreak int `json:"failed_streak"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("verification json: %v (%s)", err, raw)
		}
		return FindingVerificationRecord{Attempts: doc.Attempts, FailedStreak: doc.FailedStreak}, status
	}

	// 1회째 실패: 기록만 하고 전환하지 않는다.
	rec, flipped, err := d.ApplyFindingVerification(ctx, fid, failed, true, DefaultAutoFalsePositiveAttempts)
	if err != nil || flipped {
		t.Fatalf("first failure flipped=%v err=%v", flipped, err)
	}
	if rec.Attempts != 1 || rec.FailedStreak != 1 {
		t.Fatalf("first failure counters: %+v", rec)
	}
	if _, status := verificationState(); status != FindingPending {
		t.Fatalf("first failure changed status to %q", status)
	}

	// 2회째 연속 실패: attempts=2, failed_streak=2 → false_positive.
	rec, flipped, err = d.ApplyFindingVerification(ctx, fid, failed, true, DefaultAutoFalsePositiveAttempts)
	if err != nil || !flipped {
		t.Fatalf("second failure flipped=%v err=%v", flipped, err)
	}
	if rec.Attempts != 2 || rec.FailedStreak != 2 {
		t.Fatalf("second failure counters: %+v", rec)
	}
	stored, status := verificationState()
	if status != FindingFalsePositive || stored.Attempts != 2 || stored.FailedStreak != 2 {
		t.Fatalf("auto flip not persisted: %+v status=%s", stored, status)
	}
}

// 재확인이 다시 성공하면 연속 실패 카운터가 0 으로 돌아가고, 스위치가 꺼져
// 있으면 2회 실패해도 상태는 그대로다(기존 동작 보존).
func TestFindingVerifyStreakResetAndSwitchOff(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "verify-auto-fp", "오탐 자동 전환 스위치", "low", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid)
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	ctx := context.Background()
	failed := `{"verdict":"failed"}`
	verified := `{"verdict":"verified"}`

	if _, _, err := d.ApplyFindingVerification(ctx, fid, failed, false, DefaultAutoFalsePositiveAttempts); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.ApplyFindingVerification(ctx, fid, verified, false, DefaultAutoFalsePositiveAttempts); err != nil {
		t.Fatal(err)
	}
	rec, flipped, err := d.ApplyFindingVerification(ctx, fid, failed, false, DefaultAutoFalsePositiveAttempts)
	if err != nil || flipped {
		t.Fatalf("switch off flipped=%v err=%v", flipped, err)
	}
	if rec.Attempts != 3 || rec.FailedStreak != 1 {
		t.Fatalf("streak not reset by verified: %+v", rec)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != FindingPending {
		t.Fatalf("switch off must keep status, got %q", status)
	}
}
