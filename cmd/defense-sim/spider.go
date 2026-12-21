package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"
)

type spiderRecord struct {
	Scenario string `json:"scenario"`
	Round    int    `json:"round"`
	Host     string `json:"host,omitempty"`
	Reached  int    `json:"reached"`
	auditEntry
}

func runSpider(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("defense-sim spider", flag.ContinueOnError)
	flags.SetOutput(stderr)
	review := flags.String("review", "approved", "synthetic decision: approved or rejected")
	if err := flags.Parse(args); err != nil {
		return err
	}
	d := decision(*review)
	if flags.NArg() != 0 || (d != approve && d != reject) {
		return fmt.Errorf("spider expects -review approved or -review rejected")
	}
	enc := json.NewEncoder(stdout)
	for _, scenario := range []struct {
		name   string
		review decision
	}{{"baseline", ""}, {"reviewed", d}} {
		records, err := spiderScenario(scenario.name, scenario.review)
		if err != nil {
			return err
		}
		for _, record := range records {
			if err := enc.Encode(record); err != nil {
				return err
			}
		}
	}
	return nil
}

func spiderScenario(name string, d decision) ([]spiderRecord, error) {
	// Fixed fictional topology. Links model possible exposure between graph nodes.
	const seed = "synthetic-entry"
	const gate = "synthetic-gateway"
	links := map[string][]string{
		seed:              {gate, "synthetic-workstation"},
		gate:              {"synthetic-files", "synthetic-backup"},
		"synthetic-files": {gate},
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := map[string]bool{seed: true}
	frontier := []string{seed}
	var records []spiderRecord
	record := func(round int, host string, entry auditEntry) {
		records = append(records, spiderRecord{name, round, host, len(seen), entry})
	}
	record(0, seed, auditEntry{start, "simulator", "seed_reached"})
	isolated := ""
	round := 0
	for len(frontier) > 0 {
		round++
		at := start.Add(time.Duration(round) * time.Minute)
		if round == 2 && d != "" {
			c := openCase(alert{Host: gate, At: at.Add(-time.Minute), Rule: "synthetic_topology_exposure"})
			if err := c.review(at, "synthetic-reviewer", d); err != nil {
				return nil, err
			}
			if c.Status == "simulated_isolation" {
				isolated = gate
			}
			for _, entry := range c.Audit {
				entryRound := round
				if entry.At.Before(at) {
					entryRound--
				}
				record(entryRound, gate, entry)
			}
		}
		next := make([]string, 0)
		for _, host := range frontier {
			if host == isolated {
				continue
			}
			for _, neighbor := range links[host] {
				if neighbor == isolated || seen[neighbor] {
					continue
				}
				seen[neighbor] = true
				next = append(next, neighbor)
				record(round, neighbor, auditEntry{at, "simulator", "node_reached"})
			}
		}
		frontier = next
	}
	record(round, "", auditEntry{start.Add(time.Duration(round) * time.Minute), "simulator", "scenario_complete"})
	return records, nil
}
