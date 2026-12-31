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

func TestFindWatchedIPMove(t *testing.T) {
	entries := []arpEntry{
		{IP: "192.168.1.16", MAC: "3A:3B:6F:AD:49:C6"},
		{IP: "192.168.1.20", MAC: "22:64:25:31:9C:B9"},
	}
	if _, ok := findWatchedIPMove("3A:3B:6F:AD:49:C6", "192.168.1.16", entries); ok {
		t.Fatal("same IP must not count as a move")
	}
	if got, ok := findWatchedIPMove("22:64:25:31:9C:B9", "192.168.1.2", entries); !ok || got != "192.168.1.20" {
		t.Fatalf("move = %q, %v; want 192.168.1.20, true", got, ok)
	}
	// MAC comparison is case-insensitive and a missing MAC is not a move.
	if _, ok := findWatchedIPMove("aa:bb:cc:dd:ee:ff", "192.168.1.9", entries); ok {
		t.Fatal("unknown MAC must not count as a move")
	}
	if !arpHasMAC(entries, "3a:3b:6f:ad:49:c6") {
		t.Fatal("arpHasMAC should match case-insensitively")
	}
	if arpHasMAC(entries, "aa:bb:cc:dd:ee:ff") {
		t.Fatal("arpHasMAC matched unknown MAC")
	}
}
