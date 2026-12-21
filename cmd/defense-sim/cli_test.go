package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestCLIEventReplay(t *testing.T) {
	const input = `[
		{"at":"2026-01-01T00:02:00Z","host":"sim-a","kind":"privilege_changed"},
		{"at":"2026-01-01T00:01:00Z","host":"sim-a","kind":"login_failed"},
		{"at":"2026-01-01T00:00:00Z","host":"sim-a","kind":"login_failed"}
	]`
	var out bytes.Buffer
	args := []string{"-input", "-", "-threshold", "2", "-window", "2m", "-review", "approved", "-audit"}
	if err := run(args, strings.NewReader(input), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{"alert_opened", "approved", "host_isolation_simulated"}
	if len(lines) != len(want) {
		t.Fatalf("got %d audit entries, want %d", len(lines), len(want))
	}
	for i, line := range lines {
		var got struct {
			Case  int
			Host  string
			Event string
		}
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatal(err)
		}
		if got.Case != 1 || got.Host != "sim-a" || got.Event != want[i] {
			t.Fatalf("unexpected audit entry: %+v", got)
		}
	}
	out.Reset()
	if err := run([]string{"-input", "-", "-threshold", "2", "-window", "119s"}, strings.NewReader(input), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected no alert outside the configured window, got %s", out.String())
	}
}

func TestCLIRejectsInvalidInput(t *testing.T) {
	for _, input := range []string{"null", "[] []", `[{"host":"sim-a","kind":"login_failed"}]`} {
		var out bytes.Buffer
		if err := run([]string{"-input", "-"}, strings.NewReader(input), &out, io.Discard); err == nil || out.Len() != 0 {
			t.Fatalf("invalid input %q produced %q and error %v", input, out.String(), err)
		}
	}
}
