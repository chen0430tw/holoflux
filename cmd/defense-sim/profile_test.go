package main

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestSyntheticHostProfiles(t *testing.T) {
	const input = `[
		{"at":"2026-01-01T00:03:00Z","host":"c","kind":"login_failed"},
		{"at":"2026-01-01T00:02:00Z","host":"b","kind":"privilege_changed"},
		{"at":"2026-01-01T00:02:00Z","host":"a","kind":"privilege_changed"},
		{"at":"2026-01-01T00:01:00Z","host":"a","kind":"login_failed"}
	]`
	var out bytes.Buffer
	if err := run([]string{"-input", "-", "-threshold", "1", "-profile"}, strings.NewReader(input), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var profiles []hostProfile
	if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
		t.Fatal(err)
	}
	want := []hostProfile{
		{Host: "a", FailedLogins: 1, PrivilegeChanges: 1, Alerts: 1, Priority: "high"},
		{Host: "b", PrivilegeChanges: 1, Priority: "review"},
		{Host: "c", FailedLogins: 1, Priority: "routine"},
	}
	if !reflect.DeepEqual(profiles, want) {
		t.Fatalf("profiles = %+v, want %+v", profiles, want)
	}
}
