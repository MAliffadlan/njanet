package controller

import (
	"fmt"
	"testing"
)

func TestTCHasClassID(t *testing.T) {
	classes := "class htb 1:10 root prio 0 rate 64Kbit ceil 64Kbit\nclass htb 1:100 parent 1:1\n"
	if !tcHasClassID(classes, 10) {
		t.Fatal("class 1:10 not found")
	}
	if tcHasClassID(classes, 11) {
		t.Fatal("class 1:11 reported present")
	}
	if tcHasClassID("class htb 1:100 parent 1:1\n", 10) {
		t.Fatal("1:10 matched inside 1:100")
	}
	filters := "filter parent 1: protocol ip pref 1 u32 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:10\n"
	if !tcHasClassID(filters, 10) {
		t.Fatal("flowid 1:10 not found")
	}
}

func TestThrottleAliveWithoutState(t *testing.T) {
	c := &Controller{iface: "lo", stateDir: t.TempDir(), tcPath: "tc"}
	if c.ThrottleAlive("192.168.1.8") {
		t.Fatal("ThrottleAlive = true without state files")
	}
}

// Regresi: tiap perintah njanet adalah proses baru, jadi class ID throttle
// harus bertahan di disk. Sebelumnya perangkat kedua mendapat class yang sama
// dan menimpa rate perangkat pertama.
func TestThrottleStatePersistsAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	c := &Controller{iface: "enp2s0", stateDir: dir, activeDevices: map[string]*DeviceRule{}}
	c.saveThrottleState("192.168.1.10", 11, 200)

	c2 := &Controller{iface: "enp2s0", stateDir: dir, activeDevices: map[string]*DeviceRule{}}
	st := c2.loadThrottleState("192.168.1.10")
	if st == nil || st.ClassID != 11 || st.Speed != 200 {
		t.Fatalf("state lintas proses tidak terbaca: %+v", st)
	}
	if got, err := c2.nextClassID(); err != nil || got == 11 {
		t.Fatalf("class 11 dipakai ulang untuk perangkat lain (id=%d err=%v)", got, err)
	}
	if !c2.hasActiveThrottleRules() {
		t.Fatalf("throttle aktif tidak terdeteksi dari state di disk")
	}

	c2.clearThrottleState("192.168.1.10")
	if c2.hasActiveThrottleRules() {
		t.Fatalf("state yang sudah dilepas masih dianggap aktif")
	}
	if got, err := c2.nextClassID(); err != nil || got != 11 {
		t.Fatalf("class 11 tidak dipakai lagi setelah dilepas, dapat %d (err=%v)", got, err)
	}
}

// Regresi: saat IP target berubah (mis. lewat --watch), state IP lama harus
// dilepas. Kalau tidak, hasActiveThrottleRules() tetap true dan qdisc tidak
// pernah dihapus setelah sesi selesai.
func TestMoveThrottleStateDropsOldIP(t *testing.T) {
	c := &Controller{iface: "enp2s0", stateDir: t.TempDir(), activeDevices: map[string]*DeviceRule{}}
	c.saveThrottleState("192.168.1.10", 11, 200)

	c.moveThrottleState("192.168.1.10", "192.168.1.20", 11, 200)

	if st := c.loadThrottleState("192.168.1.10"); st != nil {
		t.Fatalf("state IP lama masih ada: %+v", st)
	}
	st := c.loadThrottleState("192.168.1.20")
	if st == nil || st.ClassID != 11 || st.Speed != 200 {
		t.Fatalf("state IP baru tidak tersimpan: %+v", st)
	}
	if got, err := c.nextClassID(); err != nil || got != 12 {
		t.Fatalf("class 11 harus dianggap terpakai, dapat %d (err=%v)", got, err)
	}

	c.clearThrottleState("192.168.1.20")
	if c.hasActiveThrottleRules() {
		t.Fatalf("tidak ada state tersisa, tapi masih dianggap ada throttle aktif")
	}
}

// Regresi: semua class ID 11..99 terpakai -> harus error, bukan mengembalikan
// 99 yang bisa menimpa throttle perangkat lain.
func TestNextClassIDErrorsWhenFull(t *testing.T) {
	c := &Controller{iface: "enp2s0", stateDir: t.TempDir(), activeDevices: map[string]*DeviceRule{}}
	for id := 11; id <= 99; id++ {
		c.saveThrottleState(fmt.Sprintf("10.0.0.%d", id), id, 64)
	}
	if got, err := c.nextClassID(); err == nil {
		t.Fatalf("nextClassID = %d, want error when all IDs are used", got)
	}
}
