package waf

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
)

const alertWindow = time.Minute

// alerter logs events to the system log. Repeats from the same client and
// CRS rule within a minute are summed into one line at the end of the minute.
type alerter struct {
	log   *logger.Logger
	mu    sync.Mutex
	seen  map[string]*alertState
	once  map[string]bool
	now   func() time.Time
	print func(string)
	done  chan struct{}
}

type alertState struct {
	start      time.Time
	suppressed int
	ev         *Event
}

func newAlerter(l *logger.Logger) *alerter {
	a := &alerter{log: l, seen: map[string]*alertState{}, once: map[string]bool{}, now: time.Now, done: make(chan struct{})}
	a.print = func(line string) {
		if a.log != nil {
			a.log.PrintAndLog("waf", line, nil)
		}
	}
	go a.run()
	return a
}

func (a *alerter) run() {
	t := time.NewTicker(alertWindow / 4)
	defer t.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-t.C:
			a.flush(false)
		}
	}
}

func (a *alerter) stop() {
	close(a.done)
	a.flush(true)
}

// flush logs the repeat counts of ended windows, or of all windows.
func (a *alerter) flush(all bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for k, st := range a.seen {
		if !all && now.Sub(st.start) < alertWindow {
			continue
		}
		if st.suppressed > 0 {
			a.print(repeatLine(st))
		}
		delete(a.seen, k)
	}
}

func (a *alerter) event(ev *Event) {
	rule := 0
	if len(ev.Matches) > 0 {
		rule = ev.Matches[0].RuleID
	}
	key := fmt.Sprintf("%s|%d", ev.Client, rule)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, ok := a.seen[key]; ok && now.Sub(st.start) < alertWindow {
		st.suppressed++
		st.ev = ev
		return
	} else if ok && st.suppressed > 0 {
		a.print(repeatLine(st))
	}
	a.seen[key] = &alertState{start: now, ev: ev}
	a.print(eventLine(ev))
}

// logOnce logs a problem the first time it happens.
func (a *alerter) logOnce(key, msg string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.once[key] {
		return
	}
	a.once[key] = true
	if a.log != nil {
		a.log.PrintAndLog("waf", msg, err)
	}
}

func eventLine(ev *Event) string {
	var rules strings.Builder
	if len(ev.Matches) > 0 {
		fmt.Fprintf(&rules, "%d %s", ev.Matches[0].RuleID, ev.Matches[0].Message)
		if n := distinctRules(ev) - 1; n > 0 {
			fmt.Fprintf(&rules, " (+%d more)", n)
		}
	}
	return fmt.Sprintf("%s %s %s%s from %s: %s; score %d/%d; event %s",
		ev.Action, ev.Method, ev.Host, ev.URI, ev.Client, rules.String(), ev.Score, ev.Threshold, ev.ID)
}

func repeatLine(st *alertState) string {
	rule := 0
	if len(st.ev.Matches) > 0 {
		rule = st.ev.Matches[0].RuleID
	}
	return fmt.Sprintf("%d more requests from %s matched rule %d in the last minute (last event %s)", st.suppressed, st.ev.Client, rule, st.ev.ID)
}

func distinctRules(ev *Event) int {
	ids := map[int]bool{}
	for _, m := range ev.Matches {
		ids[m.RuleID] = true
	}
	return len(ids)
}
