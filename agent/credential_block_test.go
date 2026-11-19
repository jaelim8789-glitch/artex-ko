package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCredentialRoundBlockEmptyWithoutStore(t *testing.T) {
	if got := credentialRoundBlock(nil); got != "" {
		t.Fatalf("nil toolset must yield no block: %q", got)
	}
	if got := credentialRoundBlock(NewToolSet(nil, "planner")); got != "" {
		t.Fatalf("toolset without store must yield no block: %q", got)
	}
}

func TestCredentialRoundBlockSurfacesHarvestedAccounts(t *testing.T) {
	d := testDB(t)
	if d == nil {
		return
	}
	defer d.Close()

	task, err := d.CreateTask("cred-block", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_credentials WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	if _, err := d.SaveCredential(task.ID, db.CredentialRecord{
		Username:   "admin@juice-sh.op",
		SecretHash: db.HashSecret("admin123"),
		SecretLen:  len("admin123"),
		Kind:       "password",
		Source:     "credential_extract",
	}); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tsx.SetTaskID(task.ID)

	block := credentialRoundBlock(tsx)
	if block == "" {
		t.Fatal("harvested credential must produce a planner block")
	}
	if !strings.Contains(block, "admin@juice-sh.op") {
		t.Fatalf("block missing the username: %q", block)
	}
	if strings.Contains(block, "admin123") {
		t.Fatalf("block leaked the secret: %q", block)
	}
	if !strings.Contains(block, "auth_session") {
		t.Fatalf("block must name the tool to use: %q", block)
	}
}
