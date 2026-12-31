package main

import (
	"strings"
	"testing"
)

func TestExtractHTMLTitle(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"plain", "<html><head><title>Router Login</title></head></html>", "Router Login"},
		{"uppercase", "<TITLE>TP-Link Router</TITLE>", "TP-Link Router"},
		{"whitespace", "<title>\n  My Router \n  Admin </title>", "My Router Admin"},
		{"missing", "<html><body>no title</body></html>", ""},
		{"unclosed", "<title>broken", ""},
	}
	for _, tc := range cases {
		if got := extractHTMLTitle(tc.body); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	long := "<title>" + strings.Repeat("a", 100) + "</title>"
	got := extractHTMLTitle(long)
	if n := len([]rune(got)); n > 60 || !strings.HasSuffix(got, "...") {
		t.Errorf("long title not truncated safely: %q (%d runes)", got, n)
	}
}
