package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/MAliffadlan/njanet/internal/db"
)

// notifyShutdownSignals registers the signals that must end in a clean
// restore: Ctrl+C, kill, and SIGHUP (terminal closed or SSH session dropped).
func notifyShutdownSignals(ch chan os.Signal) {
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

func isValidMAC(mac string) bool {
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
		for _, c := range p {
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}

type arpEntry struct {
	IP  string
	MAC string
}

func readARPEntries() []arpEntry {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	var entries []arpEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		ip := f[0]
		mac := strings.ToUpper(f[3])
		if net.ParseIP(ip) == nil || mac == "(INCOMPLETE)" ||
			mac == "00:00:00:00:00:00" || !isValidMAC(mac) {
			continue
		}
		entries = append(entries, arpEntry{IP: ip, MAC: mac})
	}
	return entries
}

func arpHasMAC(entries []arpEntry, mac string) bool {
	for _, e := range entries {
		if strings.EqualFold(e.MAC, mac) {
			return true
		}
	}
	return false
}

// arpFromDevices adapts a scanner result to the same shape as
// readARPEntries, so the move check is identical for both data sources.
func arpFromDevices(devices []*db.Device) []arpEntry {
	entries := make([]arpEntry, 0, len(devices))
	for _, d := range devices {
		if d == nil || d.IP == "" || d.MAC == "" {
			continue
		}
		entries = append(entries, arpEntry{IP: d.IP, MAC: strings.ToUpper(d.MAC)})
	}
	return entries
}

// watchedAddress decides which address a watched MAC is really using.
//
// A device can show up under more than one address (a second lease, an alias,
// or a stale neighbour entry next to the fresh one). Trusting any second entry
// makes the watcher flip the throttle between those addresses, and every flip
// tears down and recreates the spoof -- which itself drops a few packets, so
// probing with ping makes the flapping worse instead of better. The rule is
// therefore ARP-only: the current address wins for as long as it is still in
// the table, and a move is reported only once it is gone.
func watchedAddress(mac, oldIP string, entries []arpEntry) (string, bool) {
	var candidates []string
	for _, e := range entries {
		if !strings.EqualFold(e.MAC, mac) || e.IP == "" {
			continue
		}
		dup := false
		for _, c := range candidates {
			if c == e.IP {
				dup = true
				break
			}
		}
		if !dup {
			candidates = append(candidates, e.IP)
		}
	}
	if len(candidates) == 0 {
		return "", false
	}
	if containsString(candidates, oldIP) {
		return "", false
	}
	return candidates[0], true
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// filterWatchByMAC keeps only the entries for one device. The throttle command
// watches exactly the device it throttled; a leftover active entry for another
// MAC must never be re-applied from this process.
func filterWatchByMAC(entries []*db.WatchEntry, mac string) []*db.WatchEntry {
	if mac == "" {
		return nil
	}
	out := make([]*db.WatchEntry, 0, 1)
	for _, e := range entries {
		if e != nil && strings.EqualFold(e.MAC, mac) {
			out = append(out, e)
		}
	}
	return out
}

// moveCandidate tracks how many consecutive watch ticks want to move a MAC to
// the same new address. A move is only applied once the same target is seen
// twice in a row: one dropped ping or one stale neighbour entry is common on
// WiFi and must not move a healthy throttle (moving it stops and re-creates
// the spoof, which briefly cuts the device off).
type moveCandidate struct {
	IP    string
	Ticks int
}

// confirmMove records candidate as the wanted address for mac and reports
// whether it has now been stable long enough to apply.
func confirmMove(state map[string]*moveCandidate, mac, candidate string) bool {
	cur := state[mac]
	if cur == nil || cur.IP != candidate {
		state[mac] = &moveCandidate{IP: candidate, Ticks: 1}
		return false
	}
	cur.Ticks++
	return cur.Ticks >= 2
}

// clearMove forgets a pending move, used when the device stops looking moved.
func clearMove(state map[string]*moveCandidate, mac string) {
	delete(state, mac)
}

func findDevice(target string, database *db.Database) *db.Device {
	devices, _ := database.GetAllDevices()
	for _, d := range devices {
		if d.IP == target || d.MAC == target {
			return d
		}
	}
	if net.ParseIP(target) != nil {
		mac := resolveMAC(target)
		if mac != "" {
			return findDeviceByMAC(database, mac)
		}
	}
	return nil
}

func findDeviceByMAC(database *db.Database, mac string) *db.Device {
	devices, _ := database.GetAllDevices()
	for _, d := range devices {
		if strings.EqualFold(d.MAC, mac) {
			return d
		}
	}
	return nil
}

// resolveLiveTarget maps a user-supplied IP or MAC to the device that
// currently owns that address in the live ARP table. Stale DB rows must not
// decide which device receives a block or throttle rule.
func resolveLiveTarget(target string, database *db.Database, entries []arpEntry) (*db.Device, error) {
	var ip, mac string
	switch {
	case isValidIP(target):
		ip = target
		for _, e := range entries {
			if e.IP == ip {
				mac = e.MAC
				break
			}
		}
		if mac == "" {
			return nil, fmt.Errorf("target %s tidak ada di ARP (offline atau beda interface)", target)
		}
	case isValidMAC(target):
		mac = strings.ToUpper(target)
		for _, e := range entries {
			if strings.EqualFold(e.MAC, mac) {
				ip = e.IP
				mac = e.MAC
				break
			}
		}
		if ip == "" {
			return nil, fmt.Errorf("MAC %s tidak ada di ARP (offline)", mac)
		}
	default:
		return nil, fmt.Errorf("IP atau MAC tidak valid: %s", target)
	}

	dev := findDeviceByMAC(database, mac)
	if dev == nil {
		dev = &db.Device{MAC: mac}
	}
	dev.MAC = mac
	dev.IP = ip
	dev.Online = true
	if _, err := database.UpsertDevice(dev); err != nil {
		return nil, err
	}
	return dev, nil
}

func findVerifiedDeviceByMAC(database *db.Database, mac string, entries []arpEntry) *db.Device {
	dev := findDeviceByMAC(database, mac)
	if dev == nil || !isValidIP(dev.IP) {
		return nil
	}
	for _, e := range entries {
		if e.IP == dev.IP && strings.EqualFold(e.MAC, mac) {
			return dev
		}
	}
	return nil
}

func resolveMAC(ip string) string {
	for _, e := range readARPEntries() {
		if e.IP == ip {
			return e.MAC
		}
	}
	return ""
}

// resolveCleanupDevice allows an offline IP/MAC for removing an existing
// throttle. It never uses a stored IP to create a new rule.
func resolveCleanupDevice(target string, database *db.Database) (*db.Device, error) {
	if isValidIP(target) {
		if dev := findDevice(target, database); dev != nil {
			dev.IP = target
			return dev, nil
		}
		return &db.Device{IP: target}, nil
	}
	if isValidMAC(target) {
		mac := strings.ToUpper(target)
		if dev := findDeviceByMAC(database, mac); dev != nil && isValidIP(dev.IP) {
			return dev, nil
		}
		return nil, fmt.Errorf("MAC %s offline dan tidak punya IP tersimpan; gunakan 'sudo njanet reset'", mac)
	}
	return nil, fmt.Errorf("IP atau MAC tidak valid: %s", target)
}

// guardSelfTarget menolak operasi yang akan mematikan konektivitas sendiri:
// target = IP laptop ini atau IP gateway. Mengembalikan true jika pemanggil
// harus batal (pesan sudah dicetak).
func guardSelfTarget(candidates []string, ifaceName string) bool {
	myIP := getMyIP(ifaceName)
	gw := getGatewayIP()
	for _, ip := range candidates {
		if ip == "" {
			continue
		}
		if ip == myIP {
			fmt.Fprintf(os.Stderr, "Ditolak: %s adalah IP laptop ini.\n", ip)
			return true
		}
		if ip == gw {
			fmt.Fprintf(os.Stderr, "Ditolak: %s adalah gateway — memblokirnya mematikan seluruh jaringan.\n", ip)
			return true
		}
	}
	return false
}

func parseInt(s string) (int, error) {
	return strconv.Atoi(s)
}

// runThrottleWatchdog periodically checks that the throttle is still live and
// re-applies it when it is not. It warns once after 3 consecutive failures and
// then every 10 more, so a dead interface does not spam the terminal. Returns
// when stop is closed.
func runThrottleWatchdog(every time.Duration, stop <-chan struct{}, alive func() bool, reapply func() error, warn func(string)) {
	if every <= 0 {
		every = 5 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	fails := 0
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if alive() {
				fails = 0
				continue
			}
			if err := reapply(); err != nil {
				fails++
				if fails == 3 || (fails > 3 && (fails-3)%10 == 0) {
					warn(fmt.Sprintf("⚠️  Throttle tidak aktif dan gagal dipulihkan (%d kali): %v", fails, err))
				}
				continue
			}
			fails = 0
		}
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// formatTable lays out a table with column widths sized to the content, so
// long hostnames and vendor names are shown in full instead of cut off.
// Column width is measured in runes; the last column is never padded.
func formatTable(headers []string, rows [][]string) string {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, r := range rows {
		for i := 0; i < len(r) && i < len(widths); i++ {
			if n := utf8.RuneCountInString(r[i]); n > widths[i] {
				widths[i] = n
			}
		}
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		for i, cell := range cells {
			if i == len(cells)-1 {
				b.WriteString(cell)
				b.WriteByte('\n')
				return
			}
			fmt.Fprintf(&b, "%-*s ", widths[i]+2, cell)
		}
		b.WriteByte('\n')
	}
	writeRow(headers)
	total := 0
	for _, w := range widths {
		total += w + 2
	}
	b.WriteString(strings.Repeat("-", total))
	b.WriteByte('\n')
	for _, r := range rows {
		writeRow(r)
	}
	return b.String()
}
