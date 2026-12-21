package main

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

func TestLifeLearnsAfterHabitatShift(t *testing.T) {
	var first, second bytes.Buffer
	for _, out := range []*bytes.Buffer{&first, &second} {
		if err := run([]string{"life"}, nil, out, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("identical seeds produced different histories")
	}

	var moss, fern, lastTick int
	decoder := json.NewDecoder(&first)
	for {
		var step lifeStep
		err := decoder.Decode(&step)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		lastTick = step.Tick
		if step.Tick >= 11 && step.Tick <= 20 && step.ChosenPatch == "moss" {
			moss++
		}
		if step.Tick >= 31 && step.ChosenPatch == "fern" && step.Choice == "learned_preference" {
			fern++
		}
	}
	if lastTick != 40 || moss < 7 || fern < 7 {
		t.Fatalf("last tick=%d, early moss choices=%d, later learned fern choices=%d", lastTick, moss, fern)
	}
}

func TestLifeTracksMemoryAndEnergy(t *testing.T) {
	c := creature{Energy: 2}
	c.observe(1, 0)
	if c.Energy != 0 || c.Age != 1 || c.Memory[1].Visits != 1 || c.Memory[0].Visits != 0 {
		t.Fatalf("unexpected state after an empty patch: %+v", c)
	}
	c = creature{Energy: maxEnergy}
	c.observe(0, 5)
	c.observe(0, 0)
	if c.Energy != maxEnergy-moveCost || c.Memory[0].Estimate != 2.5 || c.Memory[0].Visits != 2 {
		t.Fatalf("unexpected state after the food supply changed: %+v", c)
	}
}

func TestLifeTopologyIsolation(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"life", "-ticks", "45", "-isolate-at", "30", "-seed", "7"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(&out)
	last := lifeStep{}
	for {
		var step lifeStep
		err := decoder.Decode(&step)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if step.Tick == 29 && (len(step.Accessible) != 3 || step.State.Memory[2].Visits == 0) {
			t.Fatalf("expected three accessible patches and prior fern experience: %+v", step)
		}
		if step.Tick >= 30 {
			if len(step.Accessible) != 2 || step.ChosenPatch == "fern" || step.State.Memory[2] != last.State.Memory[2] {
				t.Fatalf("isolation did not preserve memory while fencing off fern: %+v", step)
			}
		}
		last = step
	}
	if last.Tick != 41 || last.State.Energy != 0 {
		t.Fatalf("expected energy exhaustion at tick 41: %+v", last)
	}
}
