package db

import (
	"strings"
	"testing"
)

func TestHashSecret(t *testing.T) {
	if HashSecret("") != "" {
		t.Fatal("empty secret must hash to empty so username-only rows stay distinguishable")
	}
	a := HashSecret("admin123")
	if a != HashSecret("admin123") {
		t.Fatal("same secret must hash the same")
	}
	if a == HashSecret("admin124") {
		t.Fatal("different secrets must differ")
	}
	if len(a) != 64 {
		t.Fatalf("want sha256 hex (64 chars), got %d", len(a))
	}
}

func TestSaveCredentialRejectsEmptyUsername(t *testing.T) {
	d := &DB{}
	if _, err := d.SaveCredential(1, CredentialRecord{SecretHash: HashSecret("x")}); err == nil {
		t.Fatal("empty username must be rejected")
	}
}

func TestCredentialSummaryNeverLeaksSecret(t *testing.T) {
	// The summary is what reaches the planner prompt; a secret must not appear.
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("cred-store", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_credentials WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	const secret = "Sup3rSecretPass"
	id, err := d.SaveCredential(task.ID, CredentialRecord{
		Username:   "admin@juice-sh.op",
		SecretHash: HashSecret(secret),
		SecretLen:  len(secret),
		Kind:       "password",
		Source:     "credential_extract",
	})
	if err != nil {
		t.Fatal(err)
	}

	again, err := d.SaveCredential(task.ID, CredentialRecord{
		Username:   "admin@juice-sh.op",
		SecretHash: HashSecret(secret),
		SecretLen:  len(secret),
		Kind:       "password",
		Source:     "credential_extract",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again != id {
		t.Fatalf("duplicate save must reuse the row: got %d want %d", again, id)
	}

	list, err := d.ListCredentials(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 credential, got %d", len(list))
	}

	summary, err := d.CredentialSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(summary, secret) {
		t.Fatalf("summary leaked the secret: %q", summary)
	}
	if !strings.Contains(summary, "admin@juice-sh.op") {
		t.Fatalf("summary missing the username: %q", summary)
	}

	if err := d.MarkCredentialAttempted(task.ID, id); err != nil {
		t.Fatal(err)
	}
	summary, err = d.CredentialSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "이미 시도함") {
		t.Fatalf("attempt marker missing: %q", summary)
	}
}
