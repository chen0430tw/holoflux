package main

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

func TestSpiderComparison(t *testing.T) {
	for _, tc := range []struct {
		review   string
		reached  int
		isolated bool
	}{
		{"approved", 3, true},
		{"rejected", 5, false},
	} {
		t.Run(tc.review, func(t *testing.T) {
			var out bytes.Buffer
			if err := run([]string{"spider", "-review", tc.review}, nil, &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			decoder := json.NewDecoder(&out)
			counts := make(map[string]int)
			reviewed, isolated := false, false
			for {
				var record spiderRecord
				err := decoder.Decode(&record)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				switch record.Event {
				case "scenario_complete":
					counts[record.Scenario] = record.Reached
				case tc.review:
					reviewed = record.Scenario == "reviewed" && record.Round == 2
				case "host_isolation_simulated":
					isolated = record.Scenario == "reviewed" && record.Round == 2
				}
			}
			if counts["baseline"] != 5 || counts["reviewed"] != tc.reached || !reviewed || isolated != tc.isolated {
				t.Fatalf("counts=%v reviewed=%t isolated=%t", counts, reviewed, isolated)
			}
		})
	}
}
