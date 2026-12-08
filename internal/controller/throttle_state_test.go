package controller

import "testing"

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
