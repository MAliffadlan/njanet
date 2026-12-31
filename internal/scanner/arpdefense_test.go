package scanner

import (
	"strings"
	"testing"
	"time"
)

func TestNewARPDefenderNormalizesMAC(t *testing.T) {
	d := NewARPDefender("eth0", "192.168.1.1", "aa:bb:cc:dd:ee:ff", "192.168.1.10", "11:22:33:44:55:66")
	if d.gatewayMAC != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("gatewayMAC = %q, want uppercase", d.gatewayMAC)
	}
	if d.myMAC != "11:22:33:44:55:66" {
		t.Errorf("myMAC = %q, want uppercase", d.myMAC)
	}
}

// Start/Stop berulang di bawah -race detector: flag running harus aman
// diakses lintas goroutine (dulu bool biasa = data race).
func TestARPDefenderStartStop(t *testing.T) {
	for i := 0; i < 20; i++ {
		d := NewARPDefender("eth0", "192.168.1.1", "AA:BB:CC:DD:EE:FF", "192.168.1.10", "11:22:33:44:55:66")
		d.Start(false)
		time.Sleep(time.Millisecond)
		d.Stop()
		if d.running.Load() {
			t.Fatal("running should be false after Stop")
		}
	}
}

// Regresi: satu MAC dengan banyak IP (umum di jaringan VM/proxy ARP) hanya
// informasi. Dulu alert ini jalan arp -d <entri sah> lalu arp -s ... unknown.
func TestMultipleIPsAlertDoesNotRunArp(t *testing.T) {
	d := NewARPDefender("eth0", "192.168.1.1", "AA:BB:CC:DD:EE:FF", "192.168.1.10", "11:22:33:44:55:66")
	var calls []string
	d.runFn = func(name string, args ...string) {
		calls = append(calls, name+" "+strings.Join(args, " "))
	}

	current := map[string]string{
		"192.168.1.1":  "AA:BB:CC:DD:EE:FF",
		"192.168.1.10": "11:22:33:44:55:66",
		"192.168.1.21": "22:33:44:55:66:77",
		"192.168.1.22": "22:33:44:55:66:77",
		"192.168.1.23": "22:33:44:55:66:77",
	}
	alerts := d.checkARPTable(current)
	if len(alerts) != 1 || alerts[0].SpooferIP != "multiple" {
		t.Fatalf("alerts = %+v, want one multiple-IP alert", alerts)
	}
	d.handleAlert(alerts[0])
	if len(calls) != 0 {
		t.Fatalf("multiple-IP alert ran commands: %v", calls)
	}
}

// Regresi: gateway spoof harus memulihkan entri lewat arp -d + ping (belajar
// ulang MAC asli), bukan arp -s permanen; dan alert berulang dibatasi cooldown.
func TestGatewaySpoofCountersWithDeleteAndPing(t *testing.T) {
	d := NewARPDefender("eth0", "192.168.1.1", "AA:BB:CC:DD:EE:FF", "192.168.1.10", "11:22:33:44:55:66")
	var calls []string
	d.runFn = func(name string, args ...string) {
		calls = append(calls, name+" "+strings.Join(args, " "))
	}

	current := map[string]string{
		"192.168.1.1":  "DE:AD:BE:EF:00:01", // gateway MAC berubah
		"192.168.1.10": "11:22:33:44:55:66",
		"192.168.1.99": "DE:AD:BE:EF:00:01", // pelaku
	}
	alerts := d.checkARPTable(current)
	if len(alerts) != 1 || alerts[0].RealMAC != d.gatewayMAC || alerts[0].SpooferIP != "192.168.1.99" {
		t.Fatalf("alerts = %+v, want gateway spoof by 192.168.1.99", alerts)
	}
	d.handleAlert(alerts[0])

	want := []string{"arp -d 192.168.1.1", "ping -c 1 -W 1 192.168.1.1"}
	if len(calls) != len(want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("calls[%d] = %q, want %q", i, calls[i], want[i])
		}
	}

	// Alert yang sama dalam cooldown tidak boleh menjalankan perintah lagi.
	d.handleAlert(alerts[0])
	if len(calls) != len(want) {
		t.Fatalf("repeat alert within cooldown executed again: %v", calls)
	}
}
