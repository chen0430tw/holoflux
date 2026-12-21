package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
)

const (
	patchCount = 3
	maxEnergy  = 24
	moveCost   = 2
)

var patchNames = [patchCount]string{"moss", "lichen", "fern"}

type patchMemory struct {
	Visits   int     `json:"visits"`
	Estimate float64 `json:"estimated_food"`
}

type creature struct {
	Energy int                     `json:"energy"`
	Age    int                     `json:"age"`
	Memory [patchCount]patchMemory `json:"memory"`
}

type lifeStep struct {
	Accessible  []string `json:"accessible_patches,omitempty"`
	Tick        int      `json:"tick"`
	RichPatch   string   `json:"rich_patch"`
	ChosenPatch string   `json:"chosen_patch"`
	Choice      string   `json:"choice"`
	Food        int      `json:"food"`
	State       creature `json:"state"`
}

// choose uses the individual’s observations only. The habitat supplies rewards afterward.
func (c creature) choose(rng *rand.Rand, accessible []int) (int, string) {
	for _, i := range accessible {
		if c.Memory[i].Visits == 0 {
			return i, "unvisited"
		}
	}
	if c.Age%5 == 0 {
		return accessible[rng.Intn(len(accessible))], "explore"
	}
	best := accessible[0]
	for _, i := range accessible[1:] {
		if c.Memory[i].Estimate > c.Memory[best].Estimate {
			best = i
		}
	}
	return best, "learned_preference"
}

func (c *creature) observe(patch, food int) {
	m := &c.Memory[patch]
	if m.Visits == 0 {
		m.Estimate = float64(food)
	} else {
		m.Estimate += 0.5 * (float64(food) - m.Estimate)
	}
	m.Visits++
	c.Age++
	c.Energy = max(0, min(maxEnergy, c.Energy-moveCost+food))
}

func runLife(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("defense-sim life", flag.ContinueOnError)
	flags.SetOutput(stderr)
	ticks := flags.Int("ticks", 40, "maximum number of simulated ticks")
	shift := flags.Int("shift", 21, "first tick with a different food-rich patch")
	seed := flags.Int64("seed", 7, "random seed for reproducible exploration")
	isolateAt := flags.Int("isolate-at", 0, "tick at which approved isolation affects habitat access; 0 disables isolation")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *ticks < 1 || *shift < 1 || *isolateAt < 0 {
		return fmt.Errorf("life expects flags only, with positive ticks and shift and a nonnegative isolation tick")
	}

	accessible := []int{0, 1, 2}
	var afterIsolation []int
	if *isolateAt > 0 {
		var err error
		afterIsolation, err = isolatedPatches()
		if err != nil {
			return err
		}
	}
	rng := rand.New(rand.NewSource(*seed))
	c := creature{Energy: maxEnergy}
	enc := json.NewEncoder(stdout)
	for c.Age < *ticks && c.Energy > 0 {
		tick := c.Age + 1
		rich := 0
		if tick >= *shift {
			rich = 2
		}
		if tick == *isolateAt {
			accessible = afterIsolation
		}
		patch, reason := c.choose(rng, accessible)
		food := 0
		if patch == rich {
			food = 5
		}
		c.observe(patch, food)
		step := lifeStep{Tick: tick, RichPatch: patchNames[rich], ChosenPatch: patchNames[patch], Choice: reason, Food: food, State: c}
		if *isolateAt > 0 {
			step.Accessible = make([]string, 0, len(accessible))
			for _, i := range accessible {
				step.Accessible = append(step.Accessible, patchNames[i])
			}
		}
		if err := enc.Encode(step); err != nil {
			return err
		}
	}
	return nil
}

func isolatedPatches() ([]int, error) {
	topology := sampleTopology()
	// The approved offline scenario determines accessibility from the seed.
	patchNodes := [patchCount]string{topology.Seed, "synthetic-workstation", "synthetic-files"}
	records, err := spiderScenario(topology, "habitat", approve, 1)
	if err != nil {
		return nil, err
	}
	reached := make(map[string]bool)
	for _, record := range records {
		if record.Event == "seed_reached" || record.Event == "node_reached" {
			reached[record.Host] = true
		}
	}
	var accessible []int
	for i, node := range patchNodes {
		if reached[node] {
			accessible = append(accessible, i)
		}
	}
	if len(accessible) == 0 {
		return nil, fmt.Errorf("no habitat patches remain accessible")
	}
	return accessible, nil
}
