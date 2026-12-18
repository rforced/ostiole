package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"

	"ostiole/internal/model"
)

const (
	primaryAddr = "203.0.113.1"
	backupAddr  = "198.51.100.1"
)

func twoGateways(t *testing.T, router *fakeRouter, primary model.Gateway) (*Monitor, *fakeProber) {
	t.Helper()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{}}
	primary.Name, primary.Enabled, primary.Interface, primary.Address = "primary", true, "eth0", primaryAddr
	m := watched(t, p, router, &log, primary,
		model.Gateway{Name: "backup", Enabled: true, Interface: "eth1", Address: backupAddr, Priority: 1})
	return m, p
}

func (m *Monitor) isDemoted(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.states[name].demoted
	return d[0] || d[1]
}

// The event follows the monitor's decision: once when a gateway goes down
// beside one that is up, however many ticks ask for the same move, and once
// when it answers again.
func TestAFailoverIsNotedOnceEachWay(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}}
	m, p := twoGateways(t, r, model.Gateway{})
	tick(m, RiseAfter)
	if got := kinds(m.History); len(got) != 0 {
		t.Fatalf("events before anything failed = %v", got)
	}

	p.setFail(primaryAddr, true)
	tick(m, FailAfter+5)
	if got, want := kinds(m.History), []string{EventDown, EventDemoted + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if e := m.History.Events.Recent(1)[0]; e.Gateway != "primary" {
		t.Errorf("the event is for %q, want primary", e.Gateway)
	}

	p.setFail(primaryAddr, false)
	tick(m, RiseAfter+5)
	if got, want := kinds(m.History), []string{EventDown, EventDemoted + " " + FamilyIPv4, EventUp, EventRestored + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// networkd putting the route back is a move the monitor makes again, and
// the gateway's route was already set aside.
func TestARouteThatIsPutBackWhileTheGatewayStaysDownNotesNothing(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}}
	m, p := twoGateways(t, r, model.Gateway{})
	tick(m, RiseAfter)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter)
	before := kinds(m.History)

	r.putBack("primary")
	tick(m, 3)
	demoted, _ := r.calls()
	if len(demoted) != 2 {
		t.Fatalf("demoted %v, want the route moved again", demoted)
	}
	if got := kinds(m.History); !slices.Equal(got, before) {
		t.Errorf("events = %v after the re-demotion, want %v", got, before)
	}
}

// With no gateway online a dead line gets its routes back, and nothing
// has recovered.
func TestARestoreWithNoGatewayOnlineIsNotARecovery(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}}
	m, p := twoGateways(t, r, model.Gateway{})
	tick(m, RiseAfter)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter)
	if !m.isDemoted("primary") {
		t.Fatal("the primary is not marked as set aside")
	}

	p.setFail(backupAddr, true)
	tick(m, FailAfter+2)
	if _, restored := r.calls(); !slices.Contains(restored, "primary") {
		t.Fatalf("restored = %v, want the primary's route put back with nothing online", restored)
	}
	if m.isDemoted("primary") || m.isDemoted("backup") {
		t.Error("a flag outlived the last online gateway")
	}
	if got, want := kinds(m.History), []string{EventDown, EventDemoted + " " + FamilyIPv4, EventDown}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v and no restored", got, want)
	}

	// The backup answers again while the primary stays dead: the primary's
	// route is set aside once more, and that is news.
	p.setFail(backupAddr, false)
	tick(m, RiseAfter+1)
	want := []string{EventDown, EventDemoted + " " + FamilyIPv4, EventDown, EventUp, EventDemoted + " " + FamilyIPv4}
	if got := kinds(m.History); !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// failingRouter is a router whose Demote refuses while failDemote is set.
type failingRouter struct {
	*fakeRouter
	failDemote atomic.Bool
}

func (f *failingRouter) Demote(g Status, family string) (bool, error) {
	if f.failDemote.Load() {
		return false, errors.New("the kernel refused")
	}
	return f.fakeRouter.Demote(g, family)
}

func (m *Monitor) primarySeeded() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.states["primary"].seeded
	return s[0] || s[1]
}

func twoGatewaysOn(t *testing.T, router Router) (*Monitor, *fakeProber) {
	t.Helper()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{}}
	m := New(p, router, slog.New(slog.NewTextHandler(&log, nil)))
	m.History = NewHistory()
	m.Configure(&model.Config{Gateways: []model.Gateway{
		{Name: "primary", Enabled: true, Interface: "eth0", Address: primaryAddr},
		{Name: "backup", Enabled: true, Interface: "eth1", Address: backupAddr, Priority: 1},
	}})
	return m, p
}

// A gateway starts unknown, so the first judgment comes FailAfter probes
// in. A restart with the route already set aside notes nothing when the
// gateway is judged dead, and notes the way back when it answers.
func TestARestartWithTheRouteAlreadySetAsideNotesNothing(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}, down: map[string]bool{"primary " + FamilyIPv4: true}}
	m, p := twoGatewaysOn(t, r)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter-1)
	if m.primarySeeded() {
		t.Fatal("the decision was taken while the gateway was still unknown")
	}
	tick(m, 1)
	if s := m.Statuses()[0]; s.Online || s.Unknown {
		t.Fatalf("primary = %+v, want judged dead", s)
	}
	if !m.primarySeeded() || !m.isDemoted("primary") {
		t.Error("the first judgment did not take the route's state as the starting point")
	}
	tick(m, 3)
	if got, want := kinds(m.History), []string{EventNever}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}

	p.setFail(primaryAddr, false)
	tick(m, RiseAfter)
	if got, want := kinds(m.History), []string{EventNever, EventAnswered, EventRestored + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// A restart where the route was not moved yet: this is the move, and it is
// noted once it is made.
func TestARestartWithTheRouteNotYetMovedNotesTheMove(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}}
	m, p := twoGatewaysOn(t, r)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter+3)
	if got, want := kinds(m.History), []string{EventNever, EventDemoted + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
	p.setFail(primaryAddr, false)
	tick(m, RiseAfter)
	if got, want := kinds(m.History), []string{EventNever, EventDemoted + " " + FamilyIPv4, EventAnswered, EventRestored + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// A gateway that answers at its first judgment starts with no route set
// aside, and a route the kernel still holds demoted is put back without a
// word: the decision, not the kernel, is what the events follow.
func TestARestartWithAnAnsweringGatewayNotesNothing(t *testing.T) {
	t.Parallel()
	r := &fakeRouter{resolveTo: map[string]string{}, down: map[string]bool{"primary " + FamilyIPv4: true}}
	m, _ := twoGatewaysOn(t, r)
	tick(m, RiseAfter+2)
	if _, restored := r.calls(); !slices.Contains(restored, "primary") {
		t.Errorf("restored = %v, want the route put back as before", restored)
	}
	if got := kinds(m.History); len(got) != 0 {
		t.Errorf("events = %v, want none", got)
	}
	if !m.primarySeeded() || m.isDemoted("primary") {
		t.Error("the first judgment did not seed the flag as not set aside")
	}
}

// The flag is written only once Demote has gone through. A refused move
// leaves it clear, notes nothing, and a later recovery is not a restore.
func TestARefusedDemoteLeavesNoFlagAndNoRestoredEvent(t *testing.T) {
	t.Parallel()
	for name, wait := range map[string]int{"before the first judgment": 0, "after answering first": RiseAfter} {
		r := &failingRouter{fakeRouter: &fakeRouter{resolveTo: map[string]string{}}}
		r.failDemote.Store(true)
		m, p := twoGatewaysOn(t, r)
		tick(m, wait)
		p.setFail(primaryAddr, true)
		tick(m, FailAfter+3)
		if m.isDemoted("primary") {
			t.Errorf("%s: the flag was written before Demote succeeded", name)
		}
		if wait == 0 && m.primarySeeded() {
			t.Errorf("%s: the state was seeded by a refused Demote", name)
		}
		if hasKind(m, EventDemoted) {
			t.Errorf("%s: a refused move was noted: %v", name, kinds(m.History))
		}

		p.setFail(primaryAddr, false)
		tick(m, RiseAfter+2)
		if hasKind(m, EventDemoted) || hasKind(m, EventRestored) {
			t.Errorf("%s: a recovery after a refused move noted %v", name, kinds(m.History))
		}
	}
}

// A move that fails and then goes through is noted once, when it is made.
func TestADemoteThatSucceedsLaterIsNotedThen(t *testing.T) {
	t.Parallel()
	r := &failingRouter{fakeRouter: &fakeRouter{resolveTo: map[string]string{}}}
	r.failDemote.Store(true)
	m, p := twoGatewaysOn(t, r)
	tick(m, RiseAfter)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter+2)
	if got, want := kinds(m.History), []string{EventDown}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	r.failDemote.Store(false)
	tick(m, 3)
	if got, want := kinds(m.History), []string{EventDown, EventDemoted + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
	p.setFail(primaryAddr, false)
	tick(m, RiseAfter)
	if got, want := kinds(m.History), []string{EventDown, EventDemoted + " " + FamilyIPv4, EventUp, EventRestored + " " + FamilyIPv4}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// A gateway alone has no other line to fail over to.
func TestASingleGatewayGoingDownNotesNoFailover(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	p := &fakeProber{fail: map[string]bool{}}
	m := watched(t, p, &fakeRouter{resolveTo: map[string]string{}}, &log,
		model.Gateway{Name: "wan", Enabled: true, Interface: "eth0", Address: primaryAddr})
	tick(m, RiseAfter)
	p.setFail(primaryAddr, true)
	tick(m, FailAfter+2)
	p.setFail(primaryAddr, false)
	tick(m, RiseAfter)
	if got, want := kinds(m.History), []string{EventDown, EventUp}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

func TestTheFailoverEventsHaveWordsAndReadBack(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]string{
		EventDemoted:  "default route set aside",
		EventRestored: "default route put back",
	} {
		if got := eventWords[kind]; got != want {
			t.Errorf("words for %q = %q, want %q", kind, got, want)
		}
		raw, err := json.Marshal(Event{Gateway: "wan", Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		var back Event
		if err := json.Unmarshal(raw, &back); err != nil || back.Kind != kind || back.Gateway != "wan" {
			t.Errorf("%q read back as %+v, %v", kind, back, err)
		}
	}
	for _, kind := range []string{EventDown, EventUp, EventNever, EventAnswered, EventFamilyDown, EventFamilyUp,
		EventFamilyNever, EventMonitor, EventSlow, EventSlowEnd, EventLossy, EventLossyEnd, EventDemoted, EventRestored} {
		if eventWords[kind] == "" {
			t.Errorf("event kind %q has no words", kind)
		}
	}
}
