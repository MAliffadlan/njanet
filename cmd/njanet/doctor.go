package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// doctorDep is one system dependency checked by `njanet doctor`.
type doctorDep struct {
	name    string   // label shown to the user
	bins    []string // satisfied when any of these is found in PATH
	level   string   // "wajib", "disarankan" or "opsional"
	aptPkg  string   // Debian/Ubuntu package providing it ("" = none)
	purpose string
}

var doctorDeps = []doctorDep{
	{"ip", []string{"ip"}, "wajib", "iproute2", "baca alamat & interface"},
	{"tc", []string{"tc"}, "wajib", "iproute2", "throttle (batasi kecepatan)"},
	{"iptables", []string{"iptables"}, "wajib", "iptables", "block/unblock & defend"},
	{"ping", []string{"ping"}, "wajib", "iputils-ping", "cek perangkat hidup"},
	{"timeout", []string{"timeout"}, "wajib", "coreutils", "batas waktu scan"},
	{"arp-scan", []string{"arp-scan"}, "disarankan", "arp-scan", "scan jaringan cepat"},
	{"arpspoof/python3", []string{"arpspoof", "python3"}, "disarankan", "dsniff", "ARP spoof untuk throttle/block"},
	{"nmap", []string{"nmap"}, "opsional", "nmap", "scan cadangan"},
	{"avahi", []string{"avahi-browse", "avahi-resolve"}, "opsional", "avahi-utils", "nama host mDNS"},
	{"nmblookup", []string{"nmblookup"}, "opsional", "samba-common-bin", "nama host NetBIOS"},
	{"resolvectl", []string{"resolvectl"}, "opsional", "systemd-resolved", "resolve nama via systemd"},
}

// cmdDoctor checks that the programs and environment njanet needs are ready.
func cmdDoctor(ifaceName string) {
	fmt.Println("🩺 NjaNet doctor — cek kesiapan sistem")
	fmt.Println()

	missingRequired := 0
	var install []string
	seenPkg := map[string]bool{}
	for _, d := range doctorDeps {
		found := ""
		for _, b := range d.bins {
			if _, err := exec.LookPath(b); err == nil {
				found = b
				break
			}
		}
		if found != "" {
			fmt.Printf("  ✔ %-18s %-12s %s\n", d.name, "("+d.level+")", d.purpose)
			continue
		}
		label := d.name
		if len(d.bins) > 1 {
			label = strings.Join(d.bins, "/")
		}
		fmt.Printf("  ✘ %-18s %-12s %s (butuh: %s)\n", label, "("+d.level+")", d.purpose, d.aptPkg)
		if d.level == "wajib" {
			missingRequired++
		}
		if d.level != "opsional" && d.aptPkg != "" && !seenPkg[d.aptPkg] {
			seenPkg[d.aptPkg] = true
			install = append(install, d.aptPkg)
		}
	}

	fmt.Println()
	fmt.Println("Lingkungan:")
	if os.Geteuid() == 0 {
		fmt.Println("  ✔ root — throttle/block/defend siap dijalankan")
	} else {
		fmt.Println("  ⚠ bukan root — jalankan perintah bertanda (*) dengan sudo")
	}
	if ifaceName == "" {
		fmt.Println("  ✘ interface tidak terdeteksi — set NJANET_IFACE (mis. wlan0)")
	} else {
		fmt.Printf("  ✔ interface: %s\n", ifaceName)
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		v := strings.TrimSpace(string(b))
		if v == "1" {
			fmt.Println("  ✔ ip_forward = 1 (routing aktif)")
		} else {
			fmt.Printf("  ⚠ ip_forward = %s — njanet mengaktifkannya saat throttle/block\n", v)
		}
	} else {
		fmt.Println("  ⚠ tidak bisa membaca /proc/sys/net/ipv4/ip_forward")
	}
	if _, err := os.Stat(dbPath); err == nil {
		fmt.Printf("  ✔ database: %s\n", dbPath)
	} else {
		fmt.Printf("  ⚠ database belum ada: %s (jalankan `njanet scan`)\n", dbPath)
	}

	fmt.Println()
	if missingRequired > 0 {
		fmt.Printf("❌ %d program wajib belum terpasang.\n", missingRequired)
	} else {
		fmt.Println("✅ Semua program wajib tersedia — njanet siap dipakai.")
	}
	if len(install) > 0 {
		fmt.Printf("Pasang yang kurang: sudo apt install %s\n", strings.Join(install, " "))
	}
	if missingRequired > 0 {
		os.Exit(1)
	}
}
