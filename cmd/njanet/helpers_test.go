package main

import (
	"errors"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/MAliffadlan/njanet/internal/db"
)

func TestRunThrottleWatchdogReappliesAndWarns(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	var mu sync.Mutex
	reapplies, warns := 0, 0
	go func() {
		defer close(done)
		runThrottleWatchdog(time.Millisecond, stop,
			func() bool { return false },
			func() error {
				mu.Lock()
				reapplies++
				mu.Unlock()
				return errors.New("tc gagal")
			},
			func(msg string) {
				mu.Lock()
				warns++
				mu.Unlock()
			},
		)
	}()
	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		w := warns
		mu.Unlock()
		if w > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("watchdog never warned after repeated failures")
		case <-time.After(time.Millisecond):
		}
	}
	close(stop)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if reapplies < 3 {
		t.Fatalf("reapplies = %d, want >= 3", reapplies)
	}
}

func TestFormatTableKeepsFullCells(t *testing.T) {
	out := formatTable(
		[]string{"IP", "Hostname", "Vendor"},
		[][]string{
			{"192.168.1.1", "gateway/router", "Fiberhome Telecommunication"},
			{"192.168.1.6", "tanpa-nama (Jetway)", "Jetway"},
		},
	)
	if strings.Contains(out, "...") {
		t.Fatalf("table truncated content:\n%s", out)
	}
	for _, want := range []string{"Fiberhome Telecommunication", "tanpa-nama (Jetway)", "192.168.1.1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestTruncateKeepsValidUTF8(t *testing.T) {
	got := truncate("ééééé", 4)
	if got != "é..." {
		t.Fatalf("got %q, want %q", got, "é...")
	}
	if !utf8.ValidString(got) {
		t.Fatalf("invalid UTF-8: %q", got)
	}
}

func TestNotifyShutdownSignalsIncludesSIGHUP(t *testing.T) {
	ch := make(chan os.Signal, 1)
	notifyShutdownSignals(ch)
	defer signal.Stop(ch)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill SIGHUP: %v", err)
	}
	select {
	case s := <-ch:
		if s != syscall.SIGHUP {
			t.Fatalf("got %v, want SIGHUP", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SIGHUP was not delivered to the shutdown channel")
	}
}

func TestARPFromDevices(t *testing.T) {
	devices := []*db.Device{
		{IP: "192.168.1.6", MAC: "00:30:18:c8:d7:76"},
		{IP: "", MAC: "aa:bb:cc:dd:ee:ff"},
		{IP: "192.168.1.9", MAC: ""},
		nil,
	}
	got := arpFromDevices(devices)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1 (invalid entries dropped): %#v", len(got), got)
	}
	if got[0].IP != "192.168.1.6" || got[0].MAC != "00:30:18:C8:D7:76" {
		t.Fatalf("entry = %#v, want {192.168.1.6 00:30:18:C8:D7:76}", got[0])
	}
}

func TestWatchedAddress(t *testing.T) {
	const mac = "00:30:18:C8:D7:76"

	// Nothing in ARP for the MAC: no answer, keep looking.
	if got, ok := watchedAddress(mac, "192.168.1.6", nil); ok {
		t.Fatalf("empty ARP gave %q; want no move", got)
	}
	// Only the tracked address: not a move.
	one := []arpEntry{{IP: "192.168.1.6", MAC: mac}}
	if got, ok := watchedAddress(mac, "192.168.1.6", one); ok {
		t.Fatalf("same address gave %q; want no move", got)
	}
	// The old address is gone and a new one is present: a real move.
	moved := []arpEntry{{IP: "192.168.1.7", MAC: mac}}
	if got, ok := watchedAddress(mac, "192.168.1.6", moved); !ok || got != "192.168.1.7" {
		t.Fatalf("got %q, %v; want 192.168.1.7, true", got, ok)
	}
	// Both addresses present (second lease or stale neighbour entry): the
	// tracked address wins, so the watcher does not flip between them.
	two := []arpEntry{{IP: "192.168.1.6", MAC: mac}, {IP: "192.168.1.7", MAC: mac}}
	if got, ok := watchedAddress(mac, "192.168.1.6", two); ok {
		t.Fatalf("old address still listed gave %q; want no move", got)
	}
	// Order in the ARP table must not matter.
	twoRev := []arpEntry{{IP: "192.168.1.7", MAC: mac}, {IP: "192.168.1.6", MAC: mac}}
	if got, ok := watchedAddress(mac, "192.168.1.6", twoRev); ok {
		t.Fatalf("reversed ARP gave %q; want no move", got)
	}
	// A different MAC never causes a move for this one.
	other := []arpEntry{{IP: "192.168.1.9", MAC: "AA:BB:CC:DD:EE:FF"}}
	if got, ok := watchedAddress(mac, "192.168.1.6", other); ok {
		t.Fatalf("unrelated MAC gave %q; want no move", got)
	}
}

func TestFilterWatchByMAC(t *testing.T) {
	entries := []*db.WatchEntry{
		{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.6", SpeedKbps: 32},
		{MAC: "AA:BB:CC:DD:EE:FF", IP: "192.168.1.9", SpeedKbps: 64},
		nil,
	}
	// Only the throttled device is kept, even when another entry is active.
	got := filterWatchByMAC(entries, "00:30:18:C8:D7:76")
	if len(got) != 1 || got[0].IP != "192.168.1.6" {
		t.Fatalf("got %+v; want only 192.168.1.6 entry", got)
	}
	// Case-insensitive match, like the rest of the watch code.
	if got := filterWatchByMAC(entries, "00:30:18:c8:d7:76"); len(got) != 1 {
		t.Fatalf("lowercase MAC matched %d entries, want 1", len(got))
	}
	// Unknown MAC and empty MAC must not match anything.
	if got := filterWatchByMAC(entries, "11:22:33:44:55:66"); len(got) != 0 {
		t.Fatalf("unknown MAC matched %+v; want none", got)
	}
	if got := filterWatchByMAC(entries, ""); len(got) != 0 {
		t.Fatalf("empty MAC matched %+v; want none", got)
	}
}
