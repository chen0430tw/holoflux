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
	Tick        int      `json:"tick"`
	RichPatch   string   `json:"rich_patch"`
	ChosenPatch string   `json:"chosen_patch"`
	Choice      string   `json:"choice"`
	Food        int      `json:"food"`
	State       creature `json:"state"`
}

// choose uses the individual’s observations only. The habitat supplies rewards afterward.
func (c creature) choose(rng *rand.Rand) (int, string) {
	for i, m := range c.Memory {
		if m.Visits == 0 {
			return i, "unvisited"
		}
	}
	if c.Age%5 == 0 {
		return rng.Intn(patchCount), "explore"
	}
	best := 0
	for i := 1; i < patchCount; i++ {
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
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *ticks < 1 || *shift < 1 {
		return fmt.Errorf("life expects flags only, with positive ticks and shift")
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
		patch, reason := c.choose(rng)
		food := 0
		if patch == rich {
			food = 5
		}
		c.observe(patch, food)
		if err := enc.Encode(lifeStep{tick, patchNames[rich], patchNames[patch], reason, food, c}); err != nil {
			return err
		}
	}
	return nil
}
