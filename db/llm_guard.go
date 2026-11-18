package db

import (
	"database/sql"
	"errors"
	"log"
)

// DefaultProfileCount counts profiles marked is_default that can actually serve
// a request (an api key present). A default without a key leaves the engine with
// nothing to build, which surfaces as "no LLM provider configured".
func (d *DB) DefaultProfileCount() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM llm_profiles
 WHERE is_default AND COALESCE(api_key,'') <> ''`).Scan(&n)
	return n, err
}

// MultipleDefaultProfileIDs returns the id to keep (highest priority, then the
// oldest row) and the ids to clear, for the "more than one default" repair.
func (d *DB) MultipleDefaultProfileIDs() (keep int64, others []int64, err error) {
	rows, err := d.Query(`SELECT id FROM llm_profiles
 WHERE is_default AND COALESCE(api_key,'') <> ''
 ORDER BY priority DESC, id ASC`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	first := true
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return 0, nil, err
		}
		if first {
			keep, first = id, false
			continue
		}
		others = append(others, id)
	}
	return keep, others, rows.Err()
}

// ClearDefaultForProfiles unsets is_default on the given profiles.
func (d *DB) ClearDefaultForProfiles(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE llm_profiles SET is_default=false WHERE id = ANY($1)`, ids)
	return err
}

// PromoteBestKeyedProfile makes the best candidate the single default when none
// is set: keyed profiles only, not excluded, highest priority first. Returns nil
// when nothing can serve a request.
func (d *DB) PromoteBestKeyedProfile() (*LLMProfile, error) {
	var id int64
	err := d.QueryRow(`SELECT id FROM llm_profiles
 WHERE COALESCE(api_key,'') <> '' AND NOT pool_exclude
 ORDER BY priority DESC, id ASC LIMIT 1`).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET is_default=(id=$1)`, id); err != nil {
		return nil, err
	}
	log.Printf("[llm-guard] 프로필 %d 를 기본으로 승격", id)
	return d.ProfileByID(id)
}
