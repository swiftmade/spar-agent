package maintenance

import (
	"testing"
	"time"
)

func TestDue(t *testing.T) {
	ams, _ := time.LoadLocation("Europe/Amsterdam")
	at := func(s string) time.Time {
		tm, err := time.ParseInLocation("2006-01-02 15:04", s, ams)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	// Tuesdays and Thursdays, 23:00 for 2 hours: crosses midnight. 2026-12-22 is a Tuesday.
	w := Window{Days: []int{2, 4}, Start: "23:00", Minutes: 120, TimeZone: "Europe/Amsterdam"}
	host := "web-1"
	stagger := w.Stagger(host)
	if stagger < 0 || stagger >= 60*time.Minute {
		t.Fatalf("stagger %v outside the first half", stagger)
	}
	cases := []struct {
		at  time.Time
		due bool
	}{
		{at("2026-12-22 22:59"), false},
		{at("2026-12-22 23:00").Add(stagger), true},
		{at("2026-12-23 00:59"), true},  // after midnight, still Tuesday's window
		{at("2026-12-23 01:00"), false}, // closed
		{at("2026-12-23 23:30"), false}, // Wednesday: no window
		{at("2026-12-22 23:00").Add(stagger - time.Minute), stagger == 0},
	}
	for _, c := range cases {
		got, err := w.Due(c.at, host)
		if err != nil || got != c.due {
			t.Errorf("Due(%v) = %v, %v; want %v", c.at, got, err, c.due)
		}
	}
	// The same instant in UTC gives the same answer: the window is in its own time zone.
	if got, _ := w.Due(at("2026-12-23 00:30").UTC(), host); !got {
		t.Error("UTC clock misread the window")
	}
}

func TestStaggerSpreadsHosts(t *testing.T) {
	w := Window{Days: []int{1}, Start: "03:00", Minutes: 120, TimeZone: "UTC"}
	seen := map[time.Duration]bool{}
	for _, h := range []string{"web-1", "web-2", "web-3", "db-1", "worker-1"} {
		seen[w.Stagger(h)] = true
	}
	if len(seen) < 3 {
		t.Fatalf("hosts barely spread: %v", seen)
	}
}

func TestInvalidWindow(t *testing.T) {
	for _, w := range []Window{{Days: []int{1}, Start: "25:00", Minutes: 60, TimeZone: "UTC"}, {Days: []int{1}, Start: "03:00", Minutes: 60, TimeZone: "Mars/Olympus"}} {
		if _, err := w.Due(time.Now(), "h"); err == nil {
			t.Errorf("%+v accepted", w)
		}
	}
}
