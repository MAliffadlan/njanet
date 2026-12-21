package controller

import "testing"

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
	if got := c2.nextClassID(); got == 11 {
		t.Fatalf("class 11 dipakai ulang untuk perangkat lain")
	}
	if !c2.hasActiveThrottleRules() {
		t.Fatalf("throttle aktif tidak terdeteksi dari state di disk")
	}

	c2.clearThrottleState("192.168.1.10")
	if c2.hasActiveThrottleRules() {
		t.Fatalf("state yang sudah dilepas masih dianggap aktif")
	}
	if got := c2.nextClassID(); got != 11 {
		t.Fatalf("class 11 tidak dipakai lagi setelah dilepas, dapat %d", got)
	}
}
