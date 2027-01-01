package db

import (
	"os"
	"os/user"
	"strconv"
	"testing"
)

func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestInvokingUser(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skipf("user.Current: %v", err)
	}
	curUID, _ := strconv.Atoi(cur.Uid)

	// sudo: SUDO_UID/SUDO_GID are honoured as-is.
	uid, gid, home, ok := invokingUser(envFunc(map[string]string{
		"SUDO_UID": cur.Uid,
		"SUDO_GID": cur.Gid,
	}))
	if !ok || uid != curUID || home != cur.HomeDir {
		t.Fatalf("SUDO_UID gave uid=%d gid=%d home=%q ok=%v; want %d/%s ok", uid, gid, home, ok, curUID, cur.HomeDir)
	}

	// pkexec: only PKEXEC_UID is set; gid falls back to the user's primary gid.
	uid, gid, home, ok = invokingUser(envFunc(map[string]string{
		"PKEXEC_UID": cur.Uid,
	}))
	if !ok || uid != curUID || home != cur.HomeDir {
		t.Fatalf("PKEXEC_UID gave uid=%d gid=%d home=%q ok=%v; want %d/%s ok", uid, gid, home, ok, curUID, cur.HomeDir)
	}
	if wantGID, err := strconv.Atoi(cur.Gid); err == nil && gid != wantGID {
		t.Fatalf("PKEXEC_UID gid = %d, want primary gid %d", gid, wantGID)
	}

	// Nothing set: not a root-invoked state, so no chown.
	if _, _, _, ok := invokingUser(envFunc(nil)); ok {
		t.Fatal("empty env must not resolve a user")
	}

	// Garbage uid is ignored rather than chowning to a wrong owner.
	if _, _, _, ok := invokingUser(envFunc(map[string]string{"PKEXEC_UID": "not-a-number"})); ok {
		t.Fatal("non-numeric PKEXEC_UID must not resolve a user")
	}
	if _, _, _, ok := invokingUser(envFunc(map[string]string{"PKEXEC_UID": "99999999"})); ok {
		t.Fatal("unknown PKEXEC_UID must not resolve a user")
	}

	// ownerForPath: a path outside the invoking user's home is refused.
	if os.Geteuid() == 0 {
		t.Setenv("PKEXEC_UID", cur.Uid)
		if o := ownerForPath("/etc"); o != nil {
			t.Fatalf("ownerForPath(/etc) = %+v, want nil", o)
		}
		if o := ownerForPath(cur.HomeDir + "/.njanet"); o == nil {
			t.Fatalf("ownerForPath(%s/.njanet) = nil, want owner", cur.HomeDir)
		}
	}
}
