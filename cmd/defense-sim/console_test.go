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

func TestConsoleReviewAndExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit log.jsonl")
	for _, tc := range []struct {
		decision string
		status   string
		events   []string
	}{
		{"approved", "simulated_isolation", []string{"alert_opened", "approved", "host_isolation_simulated"}},
		{"rejected", "rejected", []string{"alert_opened", "rejected"}},
	} {
		t.Run(tc.decision, func(t *testing.T) {
			path := filepath.Join(filepath.Dir(path), tc.decision+" "+filepath.Base(path))
			input := strings.NewReader("profiles\ncases\nreview 1 " + tc.decision + "\nreview 1 approved\ncases\nexport " + path + "\nexport " + path + "\nquit\n")
			var out bytes.Buffer
			if err := run([]string{"console"}, input, &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"review_priority", "pending_review", "case 1: " + tc.status, "already been reviewed", "audit exported"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("console output missing %q: %s", want, out.String())
				}
			}
			if strings.Count(out.String(), "audit exported") != 1 {
				t.Fatalf("existing audit file was not protected: %s", out.String())
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			for _, want := range tc.events {
				var record struct {
					Case  int
					Event string
				}
				if err := dec.Decode(&record); err != nil || record.Case != 1 || record.Event != want {
					t.Fatalf("audit entry = %+v, error = %v, want %s", record, err, want)
				}
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				t.Fatalf("unexpected trailing audit data: %v", err)
			}
		})
	}
}
