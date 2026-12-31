package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

type ARPDefender struct {
	iface      string
	gatewayIP  string
	gatewayMAC string
	myIP       string
	myMAC      string
	running    atomic.Bool
	verbose    bool
	alertFunc  func(alert ARPSpoofAlert)
	lastAlert  map[string]time.Time
	runFn      func(name string, args ...string)
}

type ARPSpoofAlert struct {
	Time      time.Time
	VictimIP  string
	RealMAC   string
	FakeMAC   string
	SpooferIP string
}

func NewARPDefender(iface, gatewayIP, gatewayMAC, myIP, myMAC string) *ARPDefender {
	// Normalisasi ke uppercase: tabel ARP dibaca dalam uppercase,
	// sementara MAC lokal dari /sys biasanya lowercase. Tanpa ini
	// laptop sendiri selalu dikira perangkat asing (false positive).
	return &ARPDefender{
		iface:      iface,
		gatewayIP:  gatewayIP,
		gatewayMAC: strings.ToUpper(gatewayMAC),
		myIP:       myIP,
		myMAC:      strings.ToUpper(myMAC),
		lastAlert:  make(map[string]time.Time),
	}
}

func (d *ARPDefender) SetAlertFunc(f func(alert ARPSpoofAlert)) {
	d.alertFunc = f
}

// Start begins defense monitoring
func (d *ARPDefender) Start(verbose bool) {
	d.running.Store(true)
	d.verbose = verbose

	if d.verbose {
		fmt.Println("🛡️ Starting ARP defense...")
		fmt.Printf("   Gateway:  %s = %s (trusted)\n", d.gatewayIP, d.gatewayMAC)
		fmt.Printf("   You:      %s = %s\n", d.myIP, d.myMAC)
		fmt.Println()
	}

	go func() {
		for d.running.Load() {
			alerts := d.checkARP()
			if d.verbose {
				fmt.Printf("\r🛡️ ARP Defense active (%s)      ", time.Now().Format("15:04:05"))
			}

			for _, alert := range alerts {
				d.handleAlert(alert)
			}
			time.Sleep(2 * time.Second)
		}
	}()
}

// Stop stops defense monitoring
func (d *ARPDefender) Stop() {
	d.running.Store(false)
	if d.verbose {
		fmt.Println()
		fmt.Println("🛡️ ARP defense stopped")
	}
}

// readARP reads the current ARP table as map[IP]MAC
func (d *ARPDefender) readARP() map[string]string {
	table := make(map[string]string)
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return table
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[3] != "(incomplete)" && fields[3] != "00:00:00:00:00:00" {
			table[fields[0]] = strings.ToUpper(fields[3])
		}
	}
	return table
}

// checkARP compares the current ARP table against the expected gateway MAC.
func (d *ARPDefender) checkARP() []ARPSpoofAlert {
	return d.checkARPTable(d.readARP())
}

// checkARPTable is the pure detection core: it classifies the given table
// without touching the system. It reports gateway spoofing (a real victim with
// a known correct MAC) and one-MAC-many-IPs anomalies (informational only).
func (d *ARPDefender) checkARPTable(current map[string]string) []ARPSpoofAlert {
	var alerts []ARPSpoofAlert

	// 1. Check: gateway MAC changed? = Someone spoofing the gateway
	if currentMAC, ok := current[d.gatewayIP]; ok {
		if currentMAC != d.gatewayMAC {
			// Find who is spoofing
			spooferIP := ""
			for ip, mac := range current {
				if mac == currentMAC && ip != d.gatewayIP {
					spooferIP = ip
					break
				}
			}

			alert := ARPSpoofAlert{
				Time:      time.Now(),
				VictimIP:  d.gatewayIP,
				RealMAC:   d.gatewayMAC,
				FakeMAC:   currentMAC,
				SpooferIP: spooferIP,
			}
			alerts = append(alerts, alert)
		}
	}

	// 2. Check: multiple IPs with same MAC = spoofing
	macToIPs := make(map[string][]string)
	for ip, mac := range current {
		if mac != "00:00:00:00:00:00" && mac != d.gatewayMAC {
			macToIPs[mac] = append(macToIPs[mac], ip)
		}
	}
	for mac, ips := range macToIPs {
		if mac != d.myMAC && len(ips) > 2 {
			// Same MAC claiming multiple IPs — suspicious
			alerts = append(alerts, ARPSpoofAlert{
				Time:      time.Now(),
				VictimIP:  ips[0],
				RealMAC:   "unknown",
				FakeMAC:   mac,
				SpooferIP: "multiple",
			})
		}
	}

	return alerts
}

func (d *ARPDefender) handleAlert(alert ARPSpoofAlert) {
	key := alert.VictimIP + "|" + alert.FakeMAC
	if last, ok := d.lastAlert[key]; ok && time.Since(last) < 10*time.Second {
		return
	}
	if d.lastAlert == nil {
		d.lastAlert = make(map[string]time.Time)
	}
	d.lastAlert[key] = time.Now()

	if d.verbose {
		if alert.RealMAC == "unknown" {
			fmt.Printf("\n⚠️  [%s] ARP ANOMALY: MAC %s claims multiple IPs (first: %s)\n",
				alert.Time.Format("15:04:05"), alert.FakeMAC, alert.VictimIP)
		} else {
			fmt.Printf("\n⚠️  [%s] ARP SPOOF DETECTED!\n", alert.Time.Format("15:04:05"))
			fmt.Printf("   Gateway %s is being spoofed!\n", alert.VictimIP)
			fmt.Printf("   Real MAC:   %s\n", alert.RealMAC)
			fmt.Printf("   Fake MAC:   %s\n", alert.FakeMAC)
			if alert.SpooferIP != "" {
				fmt.Printf("   Sniffer:     %s\n", alert.SpooferIP)
			}
		}
	}

	// Only a gateway alert has a known real MAC to restore. Multi-IP alerts
	// are common on VM/proxy-ARP networks and have no single correct entry,
	// so repairing them would delete legitimate ARP entries.
	if alert.VictimIP == d.gatewayIP && alert.RealMAC != "" && alert.RealMAC != "unknown" {
		d.counterMeasure(alert)
	}

	if d.alertFunc != nil {
		d.alertFunc(alert)
	}
}

// run executes a helper command, going through runFn in tests.
func (d *ARPDefender) run(name string, args ...string) {
	if d.runFn != nil {
		d.runFn(name, args...)
		return
	}
	exec.Command(name, args...).Run()
}

// counterMeasure restores the correct gateway ARP entry: delete the poisoned
// one and ping the gateway so the kernel re-learns the real MAC. Unlike
// `arp -s` this does not leave a permanent static entry behind if the
// router's MAC legitimately changes later (router swap, AP roaming).
func (d *ARPDefender) counterMeasure(alert ARPSpoofAlert) {
	if d.verbose {
		fmt.Println("   🔧 Restoring ARP...")
	}

	d.run("arp", "-d", alert.VictimIP)
	d.run("ping", "-c", "1", "-W", "1", alert.VictimIP)

	if d.verbose {
		fmt.Printf("   ✅ Fixed: %s → %s\n", alert.VictimIP, alert.RealMAC)
	}
}
