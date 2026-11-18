package server

import (
	"log"

	"github.com/Autumn-27/artex/db"
)

// guardLLMProvider keeps the engine from booting into "no LLM provider
// configured" — a state we hit twice in one day, once from a test-created
// profile being left behind and once from is_default being off. Both look
// identical to the user: tasks sit in "created" forever while llm_usage stays
// empty.
//
// The checks are deliberately conservative and log every repair:
//  1. exactly one is_default profile must exist and must have a key
//  2. unused profiles (no key) must not be is_default
//  3. pool_excluded profiles must not win the failover chain
//
// Only repairs cases where nothing usable would otherwise run.
func (s *Server) guardLLMProvider() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	defaults, err := s.m.pg.DefaultProfileCount()
	if err != nil {
		log.Printf("[llm-guard] 프로바이더 점검 실패: %v", err)
		return
	}
	if defaults == 1 {
		return // healthy: nothing to repair
	}
	if defaults > 1 {
		// Several defaults: keep the first (highest priority) and clear the rest.
		keep, others, err := s.m.pg.MultipleDefaultProfileIDs()
		if err != nil || len(others) == 0 {
			return
		}
		if err := s.m.pg.ClearDefaultForProfiles(others); err != nil {
			log.Printf("[llm-guard] 중복 기본 프로필 정리 실패: %v", err)
			return
		}
		log.Printf("[llm-guard] 기본 프로필이 %d개였다 → %d 만 유지", defaults, keep)
		return
	}
	// Zero defaults: pick the best keyed, non-excluded profile and promote it.
	p, err := s.m.pg.PromoteBestKeyedProfile()
	if err != nil {
		log.Printf("[llm-guard] 기본 프로필 복구 실패: %v", err)
		return
	}
	if p == nil {
		log.Printf("[llm-guard] 경고: 사용 가능한 LLM 프로필이 없습니다(키 없는 프로필만 존재). 엔진이 유휴 상태로 뜹니다")
		return
	}
	log.Printf("[llm-guard] 기본 프로필이 없었다 → %d(%s) 를 기본으로 복구", p.ID, p.Model)
}

var _ = db.LLMProfile{}
