package db

import "testing"

func TestNoResultOptionsNormalize(t *testing.T) {
	o := NoResultOptions{Seconds: 30}
	if err := o.Normalize(); err != nil {
		t.Fatal(err)
	}
	if o.Seconds != 60 {
		t.Fatalf("window below the floor must be raised to 60, got %d", o.Seconds)
	}
	if o.MinFindings != 1 {
		t.Fatalf("min findings must default to 1, got %d", o.MinFindings)
	}
	off := NoResultOptions{MinFindings: 3, MinSeverity: "high"}
	if err := off.Normalize(); err != nil {
		t.Fatal(err)
	}
	if off.Seconds != 0 {
		t.Fatalf("zero window must stay 0 (off), got %d", off.Seconds)
	}
	if err := (&NoResultOptions{MinSeverity: "bogus"}).Normalize(); err == nil {
		t.Fatal("invalid severity must be rejected")
	}
}
