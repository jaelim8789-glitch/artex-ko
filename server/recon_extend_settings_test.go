package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type reconExtendDB interface {
	GetSetting(key string) (string, bool, error)
	SetSetting(key, value string) error
	Exec(query string, args ...any) (sql.Result, error)
}

func restoreReconExtendSetting(db reconExtendDB, key, prev string, had bool) {
	if had {
		_ = db.SetSetting(key, prev)
		return
	}
	_, _ = db.Exec(`DELETE FROM settings WHERE key=$1`, key)
}

// TestReconExtendSettings 는 설정 페이지의 스위치/값이 실제로 저장·노출되는지 본다.
// postgres 가 없으면 건너뛴다.
func TestReconExtendSettings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	prevSub, hadSub, _ := m.PG().GetSetting(settingReconSubdomainWordlist)
	prevMax, hadMax, _ := m.PG().GetSetting(settingReconDirbustMax)
	prevSeed, hadSeed, _ := m.PG().GetSetting(settingReconDirbustEnabled)
	t.Cleanup(func() {
		restoreReconExtendSetting(m.PG(), settingReconSubdomainWordlist, prevSub, hadSub)
		restoreReconExtendSetting(m.PG(), settingReconDirbustMax, prevMax, hadMax)
		restoreReconExtendSetting(m.PG(), settingReconDirbustEnabled, prevSeed, hadSeed)
	})

	td := t.TempDir()
	s := New(t.Context(), m, td, td, td)
	tok, err := signJWT(s.signingKey(s.readPassHash()))
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.NewReader([]byte(`{"recon_subdomain_enabled":true,"recon_subdomain_wordlist":"www,api","recon_dirbust_enabled":true,"recon_dirbust_max":9999}`))
	req := httptest.NewRequest(http.MethodPut, "/api/settings", body)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	payload := s.settingsPayload()
	if payload["recon_subdomain_enabled"] != true || payload["recon_subdomain_wordlist"] != "www,api" {
		t.Fatalf("subdomain settings not exposed: %v / %v", payload["recon_subdomain_enabled"], payload["recon_subdomain_wordlist"])
	}
	if payload["recon_dirbust_enabled"] != true {
		t.Fatalf("dirbust enabled not exposed: %v", payload["recon_dirbust_enabled"])
	}
	if got := payload["recon_dirbust_max"]; got != reconDirbustHardMax {
		b, _ := json.Marshal(got)
		t.Fatalf("dirbust max=%s want %d", b, reconDirbustHardMax)
	}
}
