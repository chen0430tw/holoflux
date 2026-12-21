package main

import (
	"errors"
	"time"
)

type decision string

const (
	approve decision = "approved"
	reject  decision = "rejected"
)

type auditEntry struct {
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
	Event string    `json:"event"`
}

type responseCase struct {
	Alert  alert        `json:"alert"`
	Status string       `json:"status"`
	Audit  []auditEntry `json:"audit"`
}

func openCase(a alert) responseCase {
	return responseCase{
		Alert:  a,
		Status: "pending_review",
		Audit:  []auditEntry{{a.At, "detector", "alert_opened"}},
	}
}

func (c *responseCase) review(at time.Time, reviewer string, d decision) error {
	if c.Status != "pending_review" {
		return errors.New("case has already been reviewed")
	}
	if reviewer == "" || at.Before(c.Alert.At) {
		return errors.New("review requires a reviewer and a timestamp at or after the alert")
	}
	if d != approve && d != reject {
		return errors.New("unknown review decision")
	}

	c.Status = string(d)
	c.Audit = append(c.Audit, auditEntry{at, reviewer, string(d)})
	if d == approve {
		c.Status = "simulated_isolation"
		c.Audit = append(c.Audit, auditEntry{at, "simulator", "host_isolation_simulated"})
	}
	return nil
}

func simulateReviews(alerts []alert, d decision) ([]responseCase, error) {
	cases := make([]responseCase, 0, len(alerts))
	for _, a := range alerts {
		c := openCase(a)
		if err := c.review(a.At.Add(time.Minute), "synthetic-reviewer", d); err != nil {
			return nil, err
		}
		cases = append(cases, c)
	}
	return cases, nil
}
