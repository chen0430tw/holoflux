package main

import (
	"testing"
	"time"
)

func TestDetect(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	prefix := []event{
		{start, "a", "login_failed"},
		{start.Add(time.Minute), "a", "login_failed"},
		{start.Add(2 * time.Minute), "a", "login_failed"},
	}
	for _, tc := range []struct {
		name   string
		offset time.Duration
		host   string
		want   int
	}{
		{"inside window", 4 * time.Minute, "a", 1},
		{"inclusive boundary", window, "a", 1},
		{"expired", window + time.Second, "a", 0},
		{"different host", 4 * time.Minute, "b", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := start.Add(tc.offset)
			events := append(append([]event(nil), prefix...),
				event{at, tc.host, "privilege_changed"},
				event{at.Add(time.Second), tc.host, "privilege_changed"},
			)
			got := detect(events)
			if len(got) != tc.want {
				t.Fatalf("detect() = %v, want %d alerts", got, tc.want)
			}
			if tc.want == 1 && (got[0].Host != tc.host || !got[0].At.Equal(at) || got[0].Failures != 3) {
				t.Fatalf("unexpected alert: %+v", got[0])
			}
		})
	}
}
