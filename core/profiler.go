package core

import (
	"math"
	"runtime"
	"time"
)

// ── HoloNumber (全数环境编码) ────────────────────────────────────────────────

type HoloNumber struct {
	Dims []float64
}

func NewHoloNumber(dims ...float64) HoloNumber {
	return HoloNumber{Dims: dims}
}

func (h HoloNumber) Energy() float64 {
	sum := 0.0
	for _, d := range h.Dims {
		sum += d * d
	}
	return sum
}

func (h HoloNumber) Distance(other HoloNumber) float64 {
	sum := 0.0
	n := len(h.Dims)
	if len(other.Dims) < n {
		n = len(other.Dims)
	}
	for i := 0; i < n; i++ {
		diff := h.Dims[i] - other.Dims[i]
		sum += diff * diff
	}
	return math.Sqrt(sum)
}

// HDCT Compress — drop highest dimension, preserve energy via gamma factor
func (h HoloNumber) Compress() HoloNumber {
	if len(h.Dims) <= 1 {
		return h
	}
	newDims := make([]float64, len(h.Dims)-1)
	copy(newDims, h.Dims[:len(h.Dims)-1])

	oldE := h.Energy()
	newH := HoloNumber{Dims: newDims}
	newE := newH.Energy()

	if newE > 0 {
		gamma := math.Sqrt(oldE / newE)
		for i := range newH.Dims {
			newH.Dims[i] *= gamma
		}
	}
	return newH
}

// ── Risk Profile ─────────────────────────────────────────────────────────────

type RiskProfile struct {
	Score         int
	Platform      string
	IsVM          bool
	IsContainer   bool
	CloudProvider string
	EDRProducts   []string
	Privileges    string
	NetworkEgress bool
	ActiveHours   [2]int
}

// ── Environment Profiler ─────────────────────────────────────────────────────

type Profiler struct {
	env  HoloNumber
	risk RiskProfile
}

func NewProfiler() *Profiler {
	return &Profiler{}
}

func (p *Profiler) Scan() (HoloNumber, RiskProfile) {
	p.risk.Platform = runtime.GOOS

	// Dimension 0: Privilege level
	privilege := 0.1 // default: normal user
	// platform-specific detection deferred to plugins

	// Dimension 1: Platform
	platform := 0.0
	switch runtime.GOOS {
	case "windows":
		platform = 0.0
	case "linux":
		platform = 0.5
	case "darwin":
		platform = 1.0
	}

	// Dimension 7: Activity (time-based heuristic)
	hour := time.Now().Hour()
	activity := 0.3
	if hour >= 9 && hour <= 18 {
		activity = 0.9 // business hours
	} else if hour >= 0 && hour <= 5 {
		activity = 0.1 // low activity
	}

	// Other dimensions default to 0 — plugins will fill them
	p.env = NewHoloNumber(
		privilege, // 0: privilege
		platform,  // 1: platform
		0,         // 2: virtualization (plugin fills)
		0,         // 3: cloud (plugin fills)
		0,         // 4: EDR strength (plugin fills)
		0,         // 5: network egress (plugin fills)
		0,         // 6: kernel access (plugin fills)
		activity,  // 7: activity level
	)

	// Calculate risk score
	p.risk.Score = int(p.env.Dims[4] * 100) // EDR strength as primary risk
	p.risk.ActiveHours = [2]int{9, 18}

	return p.env, p.risk
}

func (p *Profiler) UpdateDimension(dim int, value float64) {
	if dim >= 0 && dim < len(p.env.Dims) {
		p.env.Dims[dim] = value
	}
}
