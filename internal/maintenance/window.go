// Package maintenance reboots the host when a kernel update waits for one, inside a maintenance window set
// in spar, and only if this host's own config allows it. Both sides must opt in: a window set in spar does
// nothing on a host whose config says no.
package maintenance

import (
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // windows are in the team's time zone; minimal hosts may have no zoneinfo
)

// Window is when the host may reboot: on these weekdays (0 = Sunday), from Start ("03:00") for Minutes,
// in TimeZone. spar sends it with its answer to every report.
type Window struct {
	Days     []int  `json:"days"`
	Start    string `json:"start"`
	Minutes  int    `json:"durationMinutes"`
	TimeZone string `json:"timeZone"`
}

// Due reports whether now is in the window and past this host's own point in it. Hosts sharing a window
// spread over its first half (by hostname), so a group of servers does not go down at once.
func (w Window) Due(now time.Time, hostname string) (bool, error) {
	start, err := w.openedAt(now)
	if err != nil || start.IsZero() {
		return false, err
	}
	return !now.Before(start.Add(w.Stagger(hostname))), nil
}

// Stagger is how far into the window this host waits: the same every time, within the first half.
func (w Window) Stagger(hostname string) time.Duration {
	half := w.Minutes / 2
	if half <= 0 {
		return 0
	}
	h := fnv.New32a()
	h.Write([]byte(hostname))
	return time.Duration(int(h.Sum32()%uint32(half))) * time.Minute
}

// openedAt returns when the window that contains now opened, or zero if now is outside every window. A
// window may cross midnight, so yesterday's is checked too.
func (w Window) openedAt(now time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(w.TimeZone)
	if err != nil {
		return time.Time{}, fmt.Errorf("time zone %q: %w", w.TimeZone, err)
	}
	hh, mm, ok := strings.Cut(w.Start, ":")
	h, err1 := strconv.Atoi(hh)
	m, err2 := strconv.Atoi(mm)
	if !ok || err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 || w.Minutes <= 0 {
		return time.Time{}, fmt.Errorf("invalid window %q for %d minutes", w.Start, w.Minutes)
	}
	local := now.In(loc)
	for back := 0; back <= 1; back++ {
		day := local.AddDate(0, 0, -back)
		start := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
		if !w.onDay(start.Weekday()) {
			continue
		}
		if !now.Before(start) && now.Before(start.Add(time.Duration(w.Minutes)*time.Minute)) {
			return start, nil
		}
	}
	return time.Time{}, nil
}

func (w Window) onDay(d time.Weekday) bool {
	for _, x := range w.Days {
		if x == int(d) {
			return true
		}
	}
	return false
}
