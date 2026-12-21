package main

import (
	"errors"
	"strings"
	"sync"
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
