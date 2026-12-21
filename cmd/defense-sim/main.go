package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

type event struct {
	at   time.Time
	host string
	kind string
}

type alert struct {
	Host     string    `json:"host"`
	At       time.Time `json:"at"`
	Rule     string    `json:"rule"`
	Failures int       `json:"failures"`
}

const window = 5 * time.Minute

// detect expects synthetic events in chronological order.
func detect(events []event) []alert {
	return detectWith(events, 3, window)
}

func detectWith(events []event, threshold int, period time.Duration) []alert {
	failures := make(map[string][]time.Time)
	alerts := make([]alert, 0)
	for _, e := range events {
		switch e.kind {
		case "login_failed":
			recent := append(failures[e.host], e.at)
			if len(recent) > threshold {
				recent = recent[1:]
			}
			failures[e.host] = recent
		case "privilege_changed":
			recent := failures[e.host]
			// This privilege change consumes the preceding failures for the host.
			delete(failures, e.host)
			if len(recent) == threshold && e.at.Sub(recent[0]) <= period {
				alerts = append(alerts, alert{e.host, e.at, "privilege_change_after_failed_logins", len(recent)})
			}
		}
	}
	return alerts
}

func sampleEvents() []event {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return []event{
		{start, "synthetic-workstation", "login_failed"},
		{start.Add(time.Minute), "synthetic-workstation", "login_failed"},
		{start.Add(2 * time.Minute), "synthetic-workstation", "login_failed"},
		{start.Add(3 * time.Minute), "synthetic-server", "privilege_changed"},
		{start.Add(4 * time.Minute), "synthetic-workstation", "privilege_changed"},
	}
}

func readEvents(r io.Reader) ([]event, error) {
	var records []struct {
		At   time.Time `json:"at"`
		Host string    `json:"host"`
		Kind string    `json:"kind"`
	}
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&records); err != nil {
		return nil, fmt.Errorf("read event array: %w", err)
	}
	if records == nil {
		return nil, fmt.Errorf("input must be a JSON array")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("expected one JSON array")
	}
	events := make([]event, 0, len(records))
	for i, r := range records {
		if r.At.IsZero() || strings.TrimSpace(r.Host) == "" {
			return nil, fmt.Errorf("event %d requires at and host", i+1)
		}
		switch r.Kind {
		case "login_failed", "privilege_changed":
			events = append(events, event{r.At, r.Host, r.Kind})
		default:
			return nil, fmt.Errorf("event %d: unknown kind %q", i+1, r.Kind)
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	return events, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "spider" {
		return runSpider(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "life" {
		return runLife(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "console" {
		return runConsole(args[1:], stdin, stdout)
	}
	flags := flag.NewFlagSet("defense-sim", flag.ContinueOnError)
	flags.SetOutput(stderr)
	input := flags.String("input", "", "synthetic JSON event array file, or - for stdin")
	review := flags.String("review", "", "simulate a review: approved or rejected")
	threshold := flags.Int("threshold", 3, "minimum failed logins")
	period := flags.Duration("window", window, "lookback window")
	audit := flags.Bool("audit", false, "emit only audit entries as JSON Lines")
	profile := flags.Bool("profile", false, "emit per-host synthetic environment profiles")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *threshold < 1 || *period <= 0 {
		return fmt.Errorf("expected flags only, with positive threshold and window")
	}
	d := decision(*review)
	if d != "" && d != approve && d != reject {
		return fmt.Errorf("review must be approved or rejected")
	}
	if *profile && (*audit || d != "") {
		return fmt.Errorf("profile output cannot be combined with review or audit")
	}
	if *audit && d == "" {
		return fmt.Errorf("audit export requires a review decision")
	}

	events := sampleEvents()
	if *input != "" {
		reader := stdin
		if *input != "-" {
			file, err := os.Open(*input)
			if err != nil {
				return err
			}
			defer file.Close()
			reader = file
		}
		var err error
		events, err = readEvents(reader)
		if err != nil {
			return err
		}
	}

	alerts := detectWith(events, *threshold, *period)
	encoder := json.NewEncoder(stdout)
	if *profile {
		encoder.SetIndent("", "  ")
		return encoder.Encode(buildProfiles(events, alerts))
	}
	if d == "" {
		encoder.SetIndent("", "  ")
		return encoder.Encode(alerts)
	}
	cases, err := simulateReviews(alerts, d)
	if err != nil {
		return err
	}
	if !*audit {
		encoder.SetIndent("", "  ")
		return encoder.Encode(cases)
	}
	return writeAudit(stdout, cases)
}

func writeAudit(out io.Writer, cases []responseCase) error {
	encoder := json.NewEncoder(out)
	for i, c := range cases {
		for _, entry := range c.Audit {
			record := struct {
				Case int    `json:"case"`
				Host string `json:"host"`
				auditEntry
			}{i + 1, c.Alert.Host, entry}
			if err := encoder.Encode(record); err != nil {
				return err
			}
		}
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && err != flag.ErrHelp {
		log.Fatal(err)
	}
}
