package main

import (
	"os"
	"os/user"
	"strconv"
	"testing"
)

func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestInvokingUserHome(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skipf("user.Current: %v", err)
	}

	// sudo sets SUDO_USER: that user's home wins over HOME.
	if got := invokingUserHome(envFunc(map[string]string{
		"SUDO_USER": cur.Username,
		"HOME":      "/root",
	})); got != cur.HomeDir {
		t.Fatalf("SUDO_USER gave %q, want %q", got, cur.HomeDir)
	}

	// pkexec sets PKEXEC_UID and keeps HOME=/root: the caller's home must win.
	if got := invokingUserHome(envFunc(map[string]string{
		"PKEXEC_UID": strconv.Itoa(os.Getuid()),
		"HOME":       "/root",
	})); got != cur.HomeDir {
		t.Fatalf("PKEXEC_UID gave %q, want %q", got, cur.HomeDir)
	}

	// SUDO_USER takes precedence when both are present.
	if got := invokingUserHome(envFunc(map[string]string{
		"SUDO_USER":  cur.Username,
		"PKEXEC_UID": "0",
		"HOME":       "/root",
	})); got != cur.HomeDir {
		t.Fatalf("SUDO_USER+PKEXEC_UID gave %q, want %q", got, cur.HomeDir)
	}

	// Plain run: HOME is used.
	if got := invokingUserHome(envFunc(map[string]string{"HOME": "/home/someone"})); got != "/home/someone" {
		t.Fatalf("HOME gave %q, want /home/someone", got)
	}

	// Nothing set: empty, so init() falls back to os.UserHomeDir.
	if got := invokingUserHome(envFunc(nil)); got != "" {
		t.Fatalf("empty env gave %q, want empty", got)
	}

	// Unknown uid falls back to HOME instead of returning a bogus path.
	if got := invokingUserHome(envFunc(map[string]string{
		"PKEXEC_UID": "99999999",
		"HOME":       "/root",
	})); got != "/root" {
		t.Fatalf("unknown PKEXEC_UID gave %q, want /root", got)
	}
}
