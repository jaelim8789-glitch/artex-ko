package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// web_attack / credential_attack settings (settings KV).
//
// jwt_attack / sourcemap_hunt are read-only (they only build or fetch), so they
// follow the recon switches: on by default, off when an operator says so.
// credential_attack can lock real accounts, so it is OFF by default and its
// candidate lists come only from these keys — the model can never supply its own.
const (
	settingWebAttackEnabled       = "web_attack_enabled"
	settingWebAttackTimeout       = "web_attack_timeout_seconds"
	settingWebAttackInsecure      = "web_attack_insecure"
	settingCredentialEnabled      = "credential_attack_enabled"
	settingCredentialUsernames    = "credential_attack_usernames"
	settingCredentialPasswords    = "credential_attack_passwords"
	settingCredentialDelayMS      = "credential_attack_delay_ms"
	settingCredentialMaxAttempts  = "credential_attack_max_attempts"
	settingCredentialSuccessCode  = "credential_attack_success_status"
	settingCredentialAcceptExtra  = "credential_attack_accept_extracted"
	defaultWebAttackTimeoutSec    = 15
	defaultCredentialDelaySeconds = 3
	defaultCredentialMaxAttempts  = 10
)

func atoiOrZero(v string) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0
	}
	return n
}

// webAttackOpts resolves the read-only web attack-surface tools (nil = off).
func (s *Server) webAttackOpts() *agent.WebAttackOpts {
	return webAttackOptsFromPG(s.m.pg)
}

func webAttackOptsFromPG(pg *db.DB) *agent.WebAttackOpts {
	if pg == nil || !pg.GetBool(settingWebAttackEnabled, true) {
		return nil
	}
	timeoutSec := defaultWebAttackTimeoutSec
	if v, _, _ := pg.GetSetting(settingWebAttackTimeout); strings.TrimSpace(v) != "" {
		if n := atoiOrZero(v); n > 0 {
			timeoutSec = n
		}
	}
	insecure, _, _ := pg.GetSetting(settingWebAttackInsecure)
	return &agent.WebAttackOpts{
		Enabled:  true,
		Timeout:  time.Duration(timeoutSec) * time.Second,
		Insecure: strings.EqualFold(strings.TrimSpace(insecure), "true"),
	}
}

// credentialOpts resolves the spray configuration (nil = tool not offered).
// An empty username or password list also yields nil: spraying without an
// operator-supplied candidate set is never allowed.
func (s *Server) credentialOpts() *agent.CredentialOpts {
	return credentialOptsFromPG(s.m.pg)
}

func credentialOptsFromPG(pg *db.DB) *agent.CredentialOpts {
	if pg == nil || !pg.GetBool(settingCredentialEnabled, false) {
		return nil
	}
	users, _, _ := pg.GetSetting(settingCredentialUsernames)
	passes, _, _ := pg.GetSetting(settingCredentialPasswords)
	if strings.TrimSpace(users) == "" || strings.TrimSpace(passes) == "" {
		return nil
	}
	delayMS := defaultCredentialDelaySeconds * 1000
	if v, _, _ := pg.GetSetting(settingCredentialDelayMS); strings.TrimSpace(v) != "" {
		if n := atoiOrZero(v); n > 0 {
			delayMS = n
		}
	}
	maxAttempts := defaultCredentialMaxAttempts
	if v, _, _ := pg.GetSetting(settingCredentialMaxAttempts); strings.TrimSpace(v) != "" {
		if n := atoiOrZero(v); n > 0 {
			maxAttempts = n
		}
	}
	success := 0
	if v, _, _ := pg.GetSetting(settingCredentialSuccessCode); strings.TrimSpace(v) != "" {
		success = atoiOrZero(v)
	}
	return &agent.CredentialOpts{
		Enabled:     true,
		Usernames:   strings.TrimSpace(users),
		Passwords:   strings.TrimSpace(passes),
		Delay:       time.Duration(delayMS) * time.Millisecond,
		MaxAttempts: maxAttempts,
		SuccessWhen: success,
		// 원문에서 뽑은 후보를 credential_attack 의 추가 후보로 받을지(기본 끔).
		// 끄면 도구 스키마에 후보 필드가 아예 없다.
		AcceptExtracted: pg.GetBool(settingCredentialAcceptExtra, false),
	}
}
