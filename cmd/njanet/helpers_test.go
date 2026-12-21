package main

import (
	"strings"
	"testing"
)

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
