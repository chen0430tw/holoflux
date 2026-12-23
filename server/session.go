package server

import (
	"fmt"
	"sync"
	"time"

	"holoflux/core"
)

// ── Task (server-side representation) ───────────────────────────────────────

type Task struct {
	ID       string            `json:"id"`
	Plugin   string            `json:"plugin"`
	Args     map[string]string `json:"args"`
	Timeout  int               `json:"timeout"`   // seconds, 0 = no timeout
	Priority int               `json:"priority"`  // higher = execute sooner
	Status   string            `json:"status"`    // "pending" / "sent" / "complete" / "error"
	Result   *core.Result      `json:"result,omitempty"`
	Created  time.Time         `json:"created"`
}

// ── Session ─────────────────────────────────────────────────────────────────

// BeaconSession represents an active implant connection.
type BeaconSession struct {
	id        string
	agentInfo core.SysInfo
	transport string
	lastSeen  time.Time
	taskQueue []*Task
	mu        sync.Mutex
}

func NewSession(id string, info core.SysInfo, transport string) *BeaconSession {
	return &BeaconSession{
		id:        id,
		agentInfo: info,
		transport: transport,
		lastSeen:  time.Now(),
	}
}

func (s *BeaconSession) ID() string              { return s.id }
func (s *BeaconSession) Type() string             { return "beacon" }
func (s *BeaconSession) AgentInfo() core.SysInfo  { return s.agentInfo }
func (s *BeaconSession) TransportName() string    { return s.transport }

func (s *BeaconSession) LastSeen() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeen
}

func (s *BeaconSession) Touch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSeen = time.Now()
}

// QueueTask adds a task to be sent on next beacon checkin.
func (s *BeaconSession) QueueTask(t *Task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Status = "pending"
	t.Created = time.Now()
	s.taskQueue = append(s.taskQueue, t)
}

// NextPendingTask returns the highest-priority pending task and marks it "sent".
func (s *BeaconSession) NextPendingTask() *Task {
	s.mu.Lock()
	defer s.mu.Unlock()

	var best *Task
	bestIdx := -1
	for i, t := range s.taskQueue {
		if t.Status != "pending" {
			continue
		}
		if best == nil || t.Priority > best.Priority {
			best = t
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		s.taskQueue[bestIdx].Status = "sent"
	}
	return best
}

// CompleteTask records a result for a task.
func (s *BeaconSession) CompleteTask(taskID string, result core.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, t := range s.taskQueue {
		if t.ID == taskID {
			t.Result = &result
			if result.Error != "" {
				t.Status = "error"
			} else {
				t.Status = "complete"
			}
			return
		}
	}
}

func (s *BeaconSession) Tasks() []*Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Task, len(s.taskQueue))
	copy(out, s.taskQueue)
	return out
}

// ── Session Manager ─────────────────────────────────────────────────────────

type SessionEvent struct {
	Type    string         `json:"type"` // "created" / "checkin" / "task_queued" / "task_complete"
	Session *BeaconSession `json:"-"`
	Data    interface{}    `json:"data,omitempty"`
}

type SessionManager struct {
	sessions sync.Map // id → *BeaconSession
	events   chan SessionEvent
}

func NewSessionManager() *SessionManager {
	return &SessionManager{
		events: make(chan SessionEvent, 256),
	}
}

func (m *SessionManager) GetOrCreate(id string, info core.SysInfo, transport string) (*BeaconSession, bool) {
	if v, ok := m.sessions.Load(id); ok {
		s := v.(*BeaconSession)
		s.Touch()
		return s, false
	}

	s := NewSession(id, info, transport)
	m.sessions.Store(id, s)
	m.emit(SessionEvent{Type: "created", Session: s})
	return s, true
}

func (m *SessionManager) Get(id string) (*BeaconSession, error) {
	v, ok := m.sessions.Load(id)
	if !ok {
		return nil, fmt.Errorf("session %q not found", id)
	}
	return v.(*BeaconSession), nil
}

func (m *SessionManager) List() []*BeaconSession {
	var out []*BeaconSession
	m.sessions.Range(func(_, v interface{}) bool {
		out = append(out, v.(*BeaconSession))
		return true
	})
	return out
}

func (m *SessionManager) Remove(id string) {
	m.sessions.Delete(id)
}

func (m *SessionManager) Events() <-chan SessionEvent {
	return m.events
}

func (m *SessionManager) emit(e SessionEvent) {
	select {
	case m.events <- e:
	default: // drop if full
	}
}
