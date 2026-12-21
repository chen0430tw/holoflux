package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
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
	topologyPath := flags.String("topology", "", "synthetic topology JSON file")
	schedule := flags.String("rounds", "2", "comma-separated review rounds")
	summary := flags.Bool("summary", false, "emit a batch report instead of audit entries")
	if err := flags.Parse(args); err != nil {
		return err
	}
	d := decision(*review)
	if flags.NArg() != 0 || (d != approve && d != reject) {
		return fmt.Errorf("spider expects -review approved or -review rejected")
	}
	topology := sampleTopology()
	if *topologyPath != "" {
		file, err := os.Open(*topologyPath)
		if err != nil {
			return err
		}
		defer file.Close()
		topology, err = readSpiderTopology(file)
		if err != nil {
			return err
		}
	}
	nodes := topology.nodes()
	var rounds []int
	seenRounds := make(map[int]bool)
	for _, value := range strings.Split(*schedule, ",") {
		round, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || round < 1 || seenRounds[round] {
			return fmt.Errorf("rounds must contain distinct positive integers")
		}
		seenRounds[round] = true
		rounds = append(rounds, round)
	}
	enc := json.NewEncoder(stdout)
	baseline, err := spiderScenario(topology, "baseline", "", 0)
	if err != nil {
		return err
	}
	writeAudit := func(records []spiderRecord) error {
		for _, record := range records {
			if err := enc.Encode(record); err != nil {
				return err
			}
		}
		return nil
	}
	baselineCount := baseline[len(baseline)-1].Reached
	report := spiderReport{Nodes: len(nodes), Baseline: baselineCount, Review: d}
	if !*summary {
		if err := writeAudit(baseline); err != nil {
			return err
		}
	}
	for _, round := range rounds {
		name := "reviewed"
		if len(rounds) > 1 {
			name = fmt.Sprintf("reviewed-round-%d", round)
		}
		records, err := spiderScenario(topology, name, d, round)
		if err != nil {
			return err
		}
		if !*summary {
			if err := writeAudit(records); err != nil {
				return err
			}
			continue
		}
		result := spiderResult{Round: round, Reached: records[len(records)-1].Reached}
		result.Prevented = baselineCount - result.Reached
		for _, record := range records {
			result.ReviewApplied = result.ReviewApplied || record.Event == string(d)
		}
		report.Results = append(report.Results, result)
	}
	if *summary {
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return nil
}

type spiderReport struct {
	Nodes    int            `json:"nodes"`
	Baseline int            `json:"baseline_reached"`
	Review   decision       `json:"review"`
	Results  []spiderResult `json:"results"`
}

type spiderResult struct {
	Round         int  `json:"review_round"`
	Reached       int  `json:"reached"`
	Prevented     int  `json:"prevented"`
	ReviewApplied bool `json:"review_applied"`
}

type spiderTopology struct {
	Seed    string              `json:"seed"`
	Isolate string              `json:"isolate"`
	Links   map[string][]string `json:"links"`
}

func sampleTopology() spiderTopology {
	return spiderTopology{
		Seed:    "synthetic-entry",
		Isolate: "synthetic-gateway",
		Links: map[string][]string{
			"synthetic-entry":   {"synthetic-gateway", "synthetic-workstation"},
			"synthetic-gateway": {"synthetic-files", "synthetic-backup"},
			"synthetic-files":   {"synthetic-gateway"},
		},
	}
}

func (t spiderTopology) nodes() map[string]bool {
	nodes := map[string]bool{t.Seed: true}
	for from, targets := range t.Links {
		nodes[from] = true
		for _, target := range targets {
			nodes[target] = true
		}
	}
	return nodes
}

func readSpiderTopology(r io.Reader) (spiderTopology, error) {
	var topology spiderTopology
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&topology); err != nil {
		return topology, fmt.Errorf("read topology: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return topology, fmt.Errorf("expected one topology JSON object")
	}
	nodes := topology.nodes()
	for node := range nodes {
		if strings.TrimSpace(node) == "" {
			return topology, fmt.Errorf("topology contains an empty node label")
		}
	}
	if topology.Links == nil || !nodes[topology.Isolate] {
		return topology, fmt.Errorf("topology requires links and a known isolation node")
	}
	return topology, nil
}

func spiderScenario(topology spiderTopology, name string, d decision, reviewRound int) ([]spiderRecord, error) {
	seed, gate, links := topology.Seed, topology.Isolate, topology.Links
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
		if round == reviewRound && d != "" {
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
