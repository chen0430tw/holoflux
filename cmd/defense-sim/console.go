package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const consoleHelp = "profiles | cases | review <case> <approved|rejected> | export <path> | help | quit"

func runConsole(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("defense-sim console", flag.ContinueOnError)
	flags.SetOutput(stdout)
	input := flags.String("input", "", "synthetic event JSON file")
	threshold := flags.Int("threshold", 3, "minimum failed logins")
	period := flags.Duration("window", window, "lookback window")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *threshold < 1 || *period <= 0 {
		return fmt.Errorf("expected flags only, with positive threshold and window")
	}

	events := sampleEvents()
	if *input != "" {
		var err error
		events, err = readConsoleEvents(*input)
		if err != nil {
			return err
		}
	}
	alerts := detectWith(events, *threshold, *period)
	profiles := buildProfiles(events, alerts)
	cases := make([]responseCase, 0, len(alerts))
	for _, a := range alerts {
		cases = append(cases, openCase(a))
	}

	if _, err := fmt.Fprintf(stdout, "HoloFlux defense console | events: %d | cases: %d\n%s\n", len(events), len(cases), consoleHelp); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdin)
	for {
		if _, err := fmt.Fprint(stdout, "defense> "); err != nil {
			return err
		}
		if !scanner.Scan() {
			return scanner.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		command, rest, _ := strings.Cut(line, " ")
		switch command {
		case "quit", "exit":
			return nil
		case "help":
			if _, err := fmt.Fprintln(stdout, consoleHelp); err != nil {
				return err
			}
		case "profiles":
			if err := json.NewEncoder(stdout).Encode(profiles); err != nil {
				return err
			}
		case "cases":
			for i, c := range cases {
				if _, err := fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\n", i+1, c.Alert.Host, c.Status, c.Alert.Rule); err != nil {
					return err
				}
			}
		case "review":
			if _, err := fmt.Fprintln(stdout, reviewConsoleCase(cases, strings.Fields(rest))); err != nil {
				return err
			}
		case "export":
			result := "audit exported"
			if err := exportConsoleAudit(strings.TrimSpace(rest), cases); err != nil {
				result = err.Error()
			}
			if _, err := fmt.Fprintln(stdout, result); err != nil {
				return err
			}
		default:
			if _, err := fmt.Fprintln(stdout, "unknown command; enter help"); err != nil {
				return err
			}
		}
	}
}

func readConsoleEvents(path string) ([]event, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readEvents(file)
}

func reviewConsoleCase(cases []responseCase, args []string) string {
	if len(args) != 2 {
		return "usage: review <case> <approved|rejected>"
	}
	number, err := strconv.Atoi(args[0])
	if err != nil || number < 1 || number > len(cases) {
		return "unknown case number"
	}
	c := &cases[number-1]
	if err := c.review(c.Alert.At.Add(time.Minute), "console-operator", decision(args[1])); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("case %d: %s", number, c.Status)
}

func exportConsoleAudit(path string, cases []responseCase) error {
	if path == "" {
		return fmt.Errorf("usage: export <path>")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	writeErr := writeAudit(file, cases)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("audit export may be incomplete: %w", writeErr)
	}
	return closeErr
}
