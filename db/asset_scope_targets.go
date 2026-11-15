package db

import "strings"

// ScopeTargets returns every scan target a task is authorized to touch: the
// domains, IPs and URLs of the assets linked to it (task_ids contains taskID,
// or the exploration anchors an asset to one of this task's nodes).
//
// It is the allow-list behind the nuclei_scan tool: an empty result means the
// task owns no assets yet, so the tool refuses every target (fail closed)
// rather than falling back to "anything the model typed".
func (s *AssetStore) ScopeTargets(taskID int64) ([]string, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT DISTINCT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
FROM assets a
WHERE $1 = ANY(a.task_ids)
   OR EXISTS (
        SELECT 1 FROM exploration_anchors ea
          JOIN exploration_nodes n ON n.id = ea.node_id
          JOIN tasks t              ON t.exploration_id = n.exploration_id
        WHERE ea.asset_id = a.id AND t.id = $1)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	out := make([]string, 0, 64)
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for rows.Next() {
		var domain, ip, rawURL string
		if err := rows.Scan(&domain, &ip, &rawURL); err != nil {
			return nil, err
		}
		add(rawURL)
		add(domain)
		add(ip)
	}
	return out, rows.Err()
}
