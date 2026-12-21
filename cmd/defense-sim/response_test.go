package main

import (
	"testing"
	"time"
)

func TestResponseReview(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := alert{Host: "synthetic-host", At: at}

	for _, tc := range []struct {
		decision  decision
		status    string
		lastEvent string
		entries   int
	}{
		{approve, "simulated_isolation", "host_isolation_simulated", 3},
		{reject, "rejected", "rejected", 2},
	} {
		t.Run(string(tc.decision), func(t *testing.T) {
			c := openCase(a)
			if err := c.review(at.Add(-time.Second), "reviewer", tc.decision); err == nil {
				t.Fatal("accepted a review before the alert")
			}
			if c.Status != "pending_review" || len(c.Audit) != 1 {
				t.Fatalf("invalid review changed the case: %+v", c)
			}
			if err := c.review(at, "reviewer", tc.decision); err != nil {
				t.Fatal(err)
			}
			if err := c.review(at, "another reviewer", approve); err == nil {
				t.Fatal("accepted a duplicate review")
			}
			if c.Status != tc.status || len(c.Audit) != tc.entries || c.Audit[len(c.Audit)-1].Event != tc.lastEvent {
				t.Fatalf("unexpected reviewed case: %+v", c)
			}
		})
	}
}
