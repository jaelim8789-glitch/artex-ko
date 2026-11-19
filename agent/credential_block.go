package agent

// credentialRoundBlock surfaces the credentials a task has already harvested so
// the planner stops re-extracting them and starts using them.
//
// The store keeps only a fingerprint + length (see db/task_credentials.go), so
// this block can name the account and its shape without ever putting a secret in
// the model context — which is also what gets logged and cached.
func credentialRoundBlock(tsx *ToolSet) string {
	if tsx == nil || tsx.ts == nil || tsx.taskID <= 0 {
		return ""
	}
	pg, err := tsx.ts.DB()
	if err != nil || pg == nil {
		return ""
	}
	summary, err := pg.CredentialSummary(tsx.taskID)
	if err != nil || summary == "" {
		return ""
	}
	return summary + "\n- 사용법: 계정 1쌍이 있으면 auth_session 으로 1회 로그인하고, 계정이 없거나 로그인이 실패하면 auth_bypass 로 이동한다."
}
