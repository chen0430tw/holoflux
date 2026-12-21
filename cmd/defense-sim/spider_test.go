package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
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

func TestSpiderBatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.json")
	topology := `{"seed":"entry","isolate":"gate","links":{"entry":["gate"],"gate":["downstream"],"idle":[]}}`
	if err := os.WriteFile(path, []byte(topology), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"spider", "-topology", path, "-rounds", "1,2,9", "-summary"}
	if err := run(args, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got spiderReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := []spiderResult{{1, 1, 2, true}, {2, 2, 1, true}, {9, 3, 0, false}}
	if got.Baseline != 3 || got.Nodes != 4 || len(got.Results) != len(want) {
		t.Fatalf("unexpected report: %+v", got)
	}
	for i, result := range got.Results {
		if result != want[i] {
			t.Fatalf("result %d = %+v, want %+v", i, result, want[i])
		}
	}
}

func TestSpiderRejectsInvalidTopology(t *testing.T) {
	for _, input := range []string{
		`{"seed":"entry","isolate":"missing","links":{}}`,
		`{"seed":"","isolate":"gate","links":{"gate":[]}}`,
		`{"seed":"entry","isolate":"entry","links":{}} {}`,
	} {
		if _, err := readSpiderTopology(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted invalid topology %s", input)
		}
	}
}
