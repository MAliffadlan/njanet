package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MAliffadlan/njanet/internal/db"
	"github.com/MAliffadlan/njanet/internal/scanner"
)

// --- Scan ---

func cmdScan(ifaceName string) {
	database := initDB()
	sc := initScanner(ifaceName)
	defer database.Close()

	fmt.Println("🔍 Scanning network...")
	fmt.Printf("   Interface: %s\n", ifaceName)
	fmt.Printf("   Subnet:    %s\n", sc.Subnet())
	fmt.Println()

	ctx := context.Background()
	scanStart := time.Now()
	result, err := sc.Scan(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		os.Exit(1)
	}

	for _, dev := range result.Devices {
		database.UpsertScannedDevice(dev)
	}
	// Perangkat yang tidak muncul di scan ini sudah tidak ada di jaringan.
	database.MarkOfflineBefore(scanStart)
	database.LogScan(result.Total, result.Online)

	fmt.Printf("✅ Scan completed in %s\n", result.Duration)
	fmt.Printf("   Devices found: %d (%d online)\n", result.Total, result.Online)
	fmt.Println()

	rows := make([][]string, 0, len(result.Devices))
	for _, dev := range result.Devices {
		status := "🟢"
		if !dev.Online {
			status = "⚪"
		}
		hostname := dev.Nickname
		if hostname == "" {
			hostname = dev.Hostname
		}
		if hostname == "" {
			hostname = "-"
		}
		vendor := dev.Vendor
		if vendor == "" {
			vendor = "-"
		}
		rows = append(rows, []string{dev.IP, dev.MAC, hostname, vendor, status})
	}
	fmt.Print(formatTable([]string{"IP", "MAC", "Hostname", "Vendor", "Status"}, rows))
}

// --- List ---

func cmdList(ifaceName string) {
	database := initDB()
	defer database.Close()

	devices, err := database.GetAllDevices()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if len(devices) == 0 {
		fmt.Println("No devices found. Run 'njanet scan' first.")
		return
	}

	rows := make([][]string, 0, len(devices))
	for i, dev := range devices {
		status := ""
		if dev.Blocked {
			status = "🔴 BLOCKED"
		} else if dev.SpeedLimit > 0 {
			status = fmt.Sprintf("🐢 %dKbps", dev.SpeedLimit)
		} else {
			status = "⚡ FULL"
		}
		// Baris lama tetap disimpan, jadi tanpa penanda ini perangkat yang
		// sudah lama hilang terlihat sama hidupnya dengan yang baru dipindai.
		state := "⚪ offline"
		if dev.Online {
			state = "🟢 online"
		}
		hostname := dev.Nickname
		if hostname == "" {
			hostname = dev.Hostname
		}
		if hostname == "" {
			hostname = "-"
		}
		rows = append(rows, []string{
			strconv.Itoa(i + 1), dev.IP, dev.MAC, hostname, dev.DeviceType, state, status,
		})
	}
	fmt.Print(formatTable([]string{"#", "IP", "MAC", "Hostname", "Type", "State", "Speed"}, rows))
	fmt.Printf("\n%d devices total\n", len(devices))
}

// --- Protect ---

func cmdProtect(ifaceName string) {
	database := initDB()
	defer database.Close()

	if len(os.Args) < 3 {
		macs, _ := database.GetProtectedMACs()
		if len(macs) == 0 {
			fmt.Println("No protected devices.")
			fmt.Println("Usage: njanet protect add <ip> [label]  (p a)")
			fmt.Println("       njanet protect remove <ip>       (p r)")
			fmt.Println("       njanet protect list              (p l)")
			return
		}
		fmt.Println("Protected devices (excluded from hog):")
		devices, _ := database.GetAllDevices()
		byMAC := make(map[string]*db.Device, len(devices))
		for _, d := range devices {
			byMAC[d.MAC] = d
		}
		for _, m := range macs {
			label := m
			if d, ok := byMAC[m]; ok {
				name := d.Nickname
				if name == "" {
					name = d.Hostname
				}
				if name != "" {
					label = fmt.Sprintf("%s (%s)", name, d.IP)
				} else {
					label = fmt.Sprintf("%s (%s)", d.IP, m)
				}
			}
			fmt.Printf("  - %s\n", label)
		}
		return
	}

	sub := os.Args[2]
	switch sub {
	case "add", "a":
		if len(os.Args) < 4 {
			fmt.Println("Usage: njanet protect add <ip>")
			return
		}
		target := os.Args[3]
		if !isValidIP(target) && !isValidMAC(target) {
			fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
			os.Exit(1)
		}
		label := ""
		if len(os.Args) >= 5 {
			label = os.Args[4]
		}

		mac, err := database.FindMACByIP(target)
		if err == nil && mac != "" {
			database.AddProtectedMAC(mac, label)
			fmt.Printf("Protected: %s (MAC: %s)\n", target, mac)
		} else if len(target) == 17 && strings.Contains(target, ":") {
			database.AddProtectedMAC(target, label)
			fmt.Printf("Protected: %s\n", target)
		} else {
			database.AddProtectedMAC(target, label)
			fmt.Printf("Protected: %s (IP based - may not work across networks)\n", target)
		}

	case "remove", "rm", "delete", "r":
		if len(os.Args) < 4 {
			fmt.Println("Usage: njanet protect remove <ip>")
			return
		}
		target := os.Args[3]
		if !isValidIP(target) && !isValidMAC(target) {
			fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
			os.Exit(1)
		}
		mac, _ := database.FindMACByIP(target)
		if mac != "" {
			database.RemoveProtectedMAC(mac)
		}
		database.RemoveProtectedByIP(target)
		fmt.Printf("Removed protection: %s\n", target)

	case "list", "ls", "l":
		macs, _ := database.GetProtectedMACs()
		if len(macs) == 0 {
			fmt.Println("No protected devices.")
			return
		}
		fmt.Println("Protected devices:")
		devices, _ := database.GetAllDevices()
		byMAC := make(map[string]*db.Device, len(devices))
		for _, d := range devices {
			byMAC[d.MAC] = d
		}
		for _, m := range macs {
			label := m
			if d, ok := byMAC[m]; ok {
				name := d.Nickname
				if name == "" {
					name = d.Hostname
				}
				if name != "" {
					label = fmt.Sprintf("%s (%s - %s)", name, d.IP, m)
				} else {
					label = fmt.Sprintf("%s (%s)", d.IP, m)
				}
			}
			fmt.Printf("  - %s\n", label)
		}

	default:
		fmt.Println("Usage: njanet protect add <ip> [label]  (p a)")
		fmt.Println("       njanet protect remove <ip>       (p r)")
		fmt.Println("       njanet protect list              (p l)")
	}
}

// --- Rename ---

func cmdRename(ifaceName string) {
	if len(os.Args) < 4 {
		fmt.Println("Usage: njanet rename <ip|mac> <nickname>")
		return
	}
	target := os.Args[2]
	if !isValidIP(target) && !isValidMAC(target) {
		fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
		os.Exit(1)
	}
	if isValidMAC(target) {
		// MAC di database selalu huruf besar, jadi input huruf kecil disamakan dulu.
		target = strings.ToUpper(target)
	}
	// Nama boleh lebih dari satu kata: njanet rn <target> hp adik
	name := strings.Join(os.Args[3:], " ")

	database := initDB()
	defer database.Close()

	devices, _ := database.GetAllDevices()
	for _, d := range devices {
		if d.IP == target || d.MAC == target {
			database.UpdateDeviceNickname(d.MAC, name)
			fmt.Printf("✅ %s (%s) renamed to: %s\n", d.IP, d.MAC, name)
			return
		}
	}
	fmt.Printf("Device %s not found. Run 'njanet scan' first.\n", target)
}

// --- Block / Unblock ---

func cmdBlock(ifaceName string) {
	if len(os.Args) < 3 {
		fmt.Println("Usage: njanet block <ip-address|mac-address>")
		return
	}
	target := os.Args[2]
	if !isValidIP(target) && !isValidMAC(target) {
		fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
		os.Exit(1)
	}

	database := initDB()
	defer database.Close()
	unlock, err := acquireControllerLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer unlock()
	ctrl := initController(ifaceName)

	dev, resolveErr := resolveLiveTarget(target, database, readARPEntries())
	if resolveErr != nil {
		fmt.Fprintf(os.Stderr, "Block ditolak: %v\n", resolveErr)
		os.Exit(1)
	}
	if guardSelfTarget([]string{target, dev.IP}, ifaceName) {
		os.Exit(1)
	}

	if err := ctrl.BlockDevice(dev); err != nil {
		fmt.Fprintf(os.Stderr, "Block failed: %v\n", err)
		os.Exit(1)
	}
	if err := database.UpdateDeviceBlock(dev.MAC, true); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: gagal update status DB: %v\n", err)
	}
	fmt.Printf("🔴 Blocked: %s (%s)\n", dev.IP, dev.MAC)
}

func cmdUnblock(ifaceName string) {
	if len(os.Args) < 3 {
		fmt.Println("Usage: njanet unblock <ip-address|mac-address>")
		return
	}
	target := os.Args[2]
	if !isValidIP(target) && !isValidMAC(target) {
		fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
		os.Exit(1)
	}

	database := initDB()
	defer database.Close()
	unlock, err := acquireControllerLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer unlock()
	ctrl := initController(ifaceName)

	if isValidMAC(target) {
		mac := strings.ToUpper(target)
		removed, macErr := ctrl.UnblockMAC(mac)
		if macErr != nil {
			fmt.Fprintf(os.Stderr, "Unblock by MAC gagal: %v\n", macErr)
			os.Exit(1)
		}
		if removed > 0 {
			if err := database.UpdateDeviceBlock(mac, false); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: gagal update status DB: %v\n", err)
			}
			fmt.Printf("🟢 Unblocked: %s (%d IP tercatat)\n", mac, removed)
			return
		}
		entries := readARPEntries()
		dev := findVerifiedDeviceByMAC(database, mac, entries)
		if dev == nil {
			if live, err := resolveLiveTarget(target, database, entries); err == nil {
				dev = live
			}
		}
		if dev == nil || !isValidIP(dev.IP) {
			fmt.Fprintf(os.Stderr, "MAC %s offline dan tidak punya IP tersimpan; gunakan IP atau 'sudo njanet reset'.\n", mac)
			os.Exit(1)
		}
		if err := ctrl.UnblockDevice(dev); err != nil {
			fmt.Fprintf(os.Stderr, "Unblock failed: %v\n", err)
			os.Exit(1)
		}
		if err := database.UpdateDeviceBlock(mac, false); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: gagal update status DB: %v\n", err)
		}
		fmt.Printf("🟢 Unblocked: %s (%s)\n", dev.IP, mac)
		return
	}

	var dev *db.Device
	if live, err := resolveLiveTarget(target, database, readARPEntries()); err == nil {
		dev = live
	} else if stored := findDevice(target, database); stored != nil {
		dev = stored
		dev.IP = target
	} else {
		dev = &db.Device{IP: target}
	}
	if err := ctrl.UnblockDevice(dev); err != nil {
		fmt.Fprintf(os.Stderr, "Unblock failed: %v\n", err)
		os.Exit(1)
	}
	if dev.MAC != "" {
		if err := database.UpdateDeviceBlock(dev.MAC, false); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: gagal update status DB: %v\n", err)
		}
		fmt.Printf("🟢 Unblocked: %s (%s)\n", dev.IP, dev.MAC)
	} else {
		fmt.Printf("🟢 Unblocked: %s\n", dev.IP)
	}
}

// --- Throttle ---

func cmdThrottle(ifaceName string) {
	if len(os.Args) < 4 {
		fmt.Println("Usage: njanet throttle <ip-address|mac-address> <speed-kbps>")
		fmt.Println("       njanet throttle <ip-address|mac-address> 0  (unlimited)")
		return
	}
	target := os.Args[2]
	if !isValidIP(target) && !isValidMAC(target) {
		fmt.Fprintf(os.Stderr, "Invalid IP or MAC address: %s\n", target)
		os.Exit(1)
	}
	speed, err := parseInt(os.Args[3])
	if err != nil || speed < 0 {
		fmt.Fprintf(os.Stderr, "Invalid speed: %s\n", os.Args[3])
		os.Exit(1)
	}

	database := initDB()
	defer database.Close()
	unlock, lockErr := acquireControllerLock()
	if lockErr != nil {
		fmt.Fprintln(os.Stderr, lockErr)
		os.Exit(1)
	}
	defer unlock()
	ctrl := initController(ifaceName)

	var dev *db.Device
	if speed == 0 {
		dev, err = resolveCleanupDevice(target, database)
	} else {
		dev, err = resolveLiveTarget(target, database, readARPEntries())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Throttle ditolak: %v\n", err)
		os.Exit(1)
	}
	if speed > 0 && guardSelfTarget([]string{target, dev.IP}, ifaceName) {
		os.Exit(1)
	}

	// Default: ikuti perangkat lewat MAC-nya, jadi kalau HP reconnect dan
	// dapat IP baru dari DHCP, throttle-nya ikut pindah. --no-watch buat
	// mematikan perilaku ini.
	watchMode := true
	for _, a := range os.Args {
		switch a {
		case "--watch", "-w":
			watchMode = true
		case "--no-watch", "-n":
			watchMode = false
		}
	}

	if speed == 0 {
		if err := ctrl.ThrottleDevice(dev, 0); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to remove throttle: %v\n", err)
			os.Exit(1)
		}
		if dev.MAC != "" {
			if err := database.UpdateDeviceSpeed(dev.MAC, 0); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: gagal update status DB: %v\n", err)
			}
			// Lepas throttle juga menghentikan watch: kalau tidak, entri
			// watch tetap active dan sesi throttle berikutnya untuk
			// perangkat lain ikut memantau perangkat ini.
			if err := database.DeactivateWatch(dev.MAC); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: gagal hapus watch: %v\n", err)
			}
		}
		fmt.Printf("⚡ Unlimited: %s\n", target)
		return
	}

	if err := ctrl.ThrottleDevice(dev, speed); err != nil {
		fmt.Fprintf(os.Stderr, "Throttle failed: %v\n", err)
		os.Exit(1)
	}
	database.UpdateDeviceSpeed(dev.MAC, speed)

	if watchMode && dev.MAC != "00:00:00:00:00:00" {
		database.AddWatch(dev.MAC, dev.IP, "throttle", speed, false)
		fmt.Printf("🔍 Watch active for %s (MAC: %s)\n", target, dev.MAC)
		fmt.Println("   Auto-track IP changes (ARP check every 10s, full scan every 60s)")
	}

	fmt.Printf("🐢 Throttled: %s -> %d Kbps\n", target, speed)
	fmt.Println("⏳ Press Ctrl+C to stop")
	fmt.Println()

	// Watchdog: interface flapping can kill the spoof/RA helpers or wipe the tc
	// rules while this command keeps running. Re-apply from the rule's current
	// IP so it never fights --watch, which may have moved the target.
	var dogWG sync.WaitGroup
	stopDog := make(chan struct{})
	dogWG.Add(1)
	go func() {
		defer dogWG.Done()
		currentIP := func() string {
			if ip := ctrl.ActiveThrottleIP(dev.MAC); ip != "" {
				return ip
			}
			return dev.IP
		}
		runThrottleWatchdog(5*time.Second, stopDog,
			func() bool { return ctrl.ThrottleAlive(currentIP()) },
			func() error {
				return ctrl.ThrottleDevice(&db.Device{MAC: dev.MAC, IP: currentIP()}, speed)
			},
			func(msg string) { fmt.Fprintln(os.Stderr, msg) },
		)
	}()

	var watchWG sync.WaitGroup
	stopWatch := make(chan struct{})
	if watchMode && dev.MAC != "00:00:00:00:00:00" {
		sc := initScanner(ifaceName)
		watchWG.Add(1)
		go func() {
			defer watchWG.Done()
			// A full scan takes several seconds; cancel it as soon as the
			// operator asks to stop so cleanup is not stuck waiting for it.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				select {
				case <-stopWatch:
					cancel()
				case <-ctx.Done():
				}
			}()
			stopping := func() bool {
				select {
				case <-stopWatch:
					return true
				default:
					return false
				}
			}
			reapply := func(mac, oldIP, newIP string, speed int) bool {
				if stopping() {
					return false
				}
				fmt.Printf("\n🔍 %s changed IP: %s -> %s\n", mac, oldIP, newIP)
				if err := ctrl.ThrottleDevice(&db.Device{MAC: mac, IP: newIP}, speed); err != nil {
					fmt.Fprintf(os.Stderr, "   ⚠️  Gagal re-apply throttle ke %s: %v\n", newIP, err)
					return false
				}
				database.UpdateWatchIP(mac, newIP)
				fmt.Printf("   Re-applied throttle to %s\n", newIP)
				return true
			}
			// pendingMove holds a wanted IP until it has been seen for two
			// consecutive ticks; one dropped ping must not move the throttle.
			pendingMove := map[string]*moveCandidate{}
			moved := false
			applyMove := func(mac, oldIP, newIP string, speed int) {
				if !confirmMove(pendingMove, mac, newIP) {
					return
				}
				clearMove(pendingMove, mac)
				if reapply(mac, oldIP, newIP, speed) {
					moved = true
				}
			}
			// Only the device this command throttled is watched. A stale
			// active entry for another MAC (crashed session, `t IP 0` before
			// the watch fix) must never be re-applied from here.
			ownWatch := func() []*db.WatchEntry {
				entries, _ := database.GetWatchlist()
				return filterWatchByMAC(entries, dev.MAC)
			}
			for tick := 0; ; tick++ {
				if stopping() {
					return
				}
				entries := ownWatch()
				// /proc/net/arp is free to read and already shows the new IP
				// right after a device reconnects, so check it every tick.
				// A full network scan runs only every 6th tick (60s) or when
				// a watched MAC is missing from the ARP table.
				arpEntries := readARPEntries()
				needScan := tick%6 == 0
				moved = false
				for _, e := range entries {
					if !e.Active || e.MAC == "" {
						continue
					}
					if newIP, ok := watchedAddress(e.MAC, e.IP, arpEntries); ok {
						applyMove(e.MAC, e.IP, newIP, e.SpeedKbps)
						continue
					}
					// Address unchanged (or still settling): drop any pending
					// move so a stale candidate can never be applied later.
					clearMove(pendingMove, e.MAC)
					if !arpHasMAC(arpEntries, e.MAC) {
						needScan = true
					}
				}
				if moved {
					entries = ownWatch()
				}
				if needScan && !stopping() {
					result, err := sc.Scan(ctx)
					if err == nil {
						for _, e := range entries {
							if !e.Active || e.MAC == "" {
								continue
							}
							// Same rule as the ARP path: probe the addresses
							// instead of trusting the scan alone, so a device
							// that still answers on its current address is not
							// moved just because the scan omitted it.
							if scannedIP, ok := watchedAddress(e.MAC, e.IP, arpFromDevices(result.Devices)); ok {
								applyMove(e.MAC, e.IP, scannedIP, e.SpeedKbps)
								break
							}
						}
					}
				}
				select {
				case <-stopWatch:
					return
				case <-time.After(10 * time.Second):
				}
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	notifyShutdownSignals(sig)
	<-sig

	fmt.Println("\n🔄 Restoring network...")
	close(stopDog)
	// Watchdog must finish before cleanup, otherwise it can re-add the throttle
	// after we removed it.
	dogWG.Wait()
	if watchMode && dev.MAC != "00:00:00:00:00:00" {
		close(stopWatch)
	}
	// Stop the watcher before restoring, otherwise it can re-apply a throttle
	// after the cleanup and leave the device limited.
	watchWG.Wait()
	restored := true
	if err := ctrl.ThrottleDevice(dev, 0); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to restore throttle: %v\n", err)
		restored = false
	} else {
		database.UpdateDeviceSpeed(dev.MAC, 0)
	}
	if dev.MAC != "00:00:00:00:00:00" {
		database.DeactivateWatch(dev.MAC)
	}
	if restored {
		fmt.Println("✅ Network restored")
	} else {
		fmt.Println("⚠️  Restore tidak selesai; jalankan 'sudo njanet reset'")
	}
}

// --- Hog ---

func cmdHog(ifaceName string) {
	speed := 64
	if len(os.Args) >= 3 {
		s, err := strconv.Atoi(os.Args[2])
		if err == nil && s > 0 {
			speed = s
		}
	}

	database := initDB()
	defer database.Close()
	unlock, err := acquireControllerLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer unlock()

	ctrl := initController(ifaceName)
	if !ctrl.IsReady() {
		fmt.Fprintf(os.Stderr, "❌ Root required: run with sudo for hog\n")
		os.Exit(1)
	}

	fmt.Println("🔍 Scanning network for devices...")
	sc := initScanner(ifaceName)
	ctx := context.Background()
	result, err := sc.Scan(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		os.Exit(1)
	}

	myIP := getMyIP(ifaceName)
	gatewayIP := getGatewayIP()
	fmt.Printf("   Your IP: %s\n", myIP)
	fmt.Printf("   Devices found: %d\n", len(result.Devices))
	fmt.Println()

	protectedMACs, _ := database.GetProtectedMACs()
	protected := make(map[string]bool)
	for _, mac := range protectedMACs {
		protected[mac] = true
	}
	if len(protectedMACs) > 0 {
		fmt.Printf("   Protected: %v\n", protectedMACs)
	}

	count := 0
	for _, dev := range result.Devices {
		if dev.IP == myIP {
			fmt.Printf("   ⏭️  Skip: %s (your device)\n", dev.IP)
			continue
		}
		if dev.IP == gatewayIP {
			fmt.Printf("   ⏭️  Skip: %s (gateway)\n", dev.IP)
			continue
		}
		if protected[dev.MAC] {
			fmt.Printf("   Skip: %s (protected)\n", dev.IP)
			continue
		}
		if dev.MAC == "00:00:00:00:00:00" {
			continue
		}
		if err := ctrl.ThrottleDevice(dev, speed); err != nil {
			fmt.Printf("   ⚠️  Failed: %s (%v)\n", dev.IP, err)
			continue
		}
		fmt.Printf("   Throttling %s -> %d Kbps\n", dev.IP, speed)
		database.UpdateDeviceSpeed(dev.MAC, speed)
		count++
	}

	fmt.Printf("\n✅ %d devices throttled to %d Kbps\n", count, speed)
	fmt.Println("⏳ Press Ctrl+C to stop hogging and restore all")
	fmt.Println()

	sig := make(chan os.Signal, 1)
	notifyShutdownSignals(sig)
	<-sig

	fmt.Println("\n🔄 Restoring all devices...")
	failed := 0
	for _, dev := range result.Devices {
		if dev.IP == myIP || dev.IP == gatewayIP || dev.MAC == "00:00:00:00:00:00" {
			continue
		}
		if protected[dev.MAC] {
			continue
		}
		if err := ctrl.ThrottleDevice(dev, 0); err != nil {
			fmt.Fprintf(os.Stderr, "   ⚠️  Gagal memulihkan %s: %v\n", dev.IP, err)
			failed++
			continue
		}
		database.UpdateDeviceSpeed(dev.MAC, 0)
	}
	if failed > 0 {
		fmt.Printf("⚠️  %d perangkat gagal dipulihkan; jalankan 'sudo njanet reset'\n", failed)
	} else {
		fmt.Println("✅ All devices restored")
	}
}

// --- Monitor ---

func cmdMonitor(ifaceName string) {
	sc := initScanner(ifaceName)
	database := initDB()
	defer database.Close()

	sigCh := make(chan os.Signal, 1)
	notifyShutdownSignals(sigCh)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		<-sigCh
		cancel()
	}()

	fmt.Println("📡 Network Monitor (Ctrl+C to stop)")
	fmt.Println()

	for {
		if ctx.Err() != nil {
			return
		}

		scanStart := time.Now()
		result, err := sc.Scan(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}

		for _, dev := range result.Devices {
			database.UpsertScannedDevice(dev)
		}
		database.MarkOfflineBefore(scanStart)

		fmt.Printf("\n📡 %s — %d devices (%d online)\n",
			time.Now().Format("15:04:05"), result.Total, result.Online)

		rows := make([][]string, 0, len(result.Devices))
		for _, dev := range result.Devices {
			hostname := dev.Nickname
			if hostname == "" {
				hostname = dev.Hostname
			}
			if hostname == "" {
				hostname = "-"
			}
			status := "up"
			if !dev.Online {
				status = "off"
			}
			rows = append(rows, []string{dev.IP, hostname, dev.Vendor, status})
		}
		fmt.Print(formatTable([]string{"IP", "Hostname", "Vendor", "Status"}, rows))

		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// --- Stats ---

func cmdStats(ifaceName string) {
	database := initDB()
	defer database.Close()

	devices, _ := database.GetAllDevices()
	online, blocked, throttled := 0, 0, 0
	vendors := make(map[string]int)
	types := make(map[string]int)
	for _, d := range devices {
		if d.Online {
			online++
		}
		if d.Blocked {
			blocked++
		}
		if d.SpeedLimit > 0 {
			throttled++
		}
		v := d.Vendor
		if v == "" {
			v = "(unknown)"
		}
		vendors[v]++
		dt := d.DeviceType
		if dt == "" {
			dt = "unknown"
		}
		types[dt]++
	}

	protected, _ := database.GetProtectedMACs()
	schedules, _ := database.GetSchedules()
	watch, _ := database.GetWatchlist()

	fmt.Printf("📊 NjaNet Statistics\n")
	fmt.Println(strings.Repeat("-", 40))
	fmt.Printf("Perangkat:      %d total, %d online\n", len(devices), online)
	fmt.Printf("Dibatasi:       %d throttled, %d blocked\n", throttled, blocked)
	fmt.Printf("Protected:      %d\n", len(protected))
	fmt.Printf("Jadwal:         %d (watch: %d)\n", len(schedules), len(watch))
	if total, on, at, ok := database.GetLatestScan(); ok && !at.IsZero() {
		fmt.Printf("Scan terakhir:  %s (%d perangkat, %d online)\n",
			at.Format("02 Jan 2006 15:04"), total, on)
	} else {
		fmt.Println("Scan terakhir:  belum pernah (jalankan: sudo njanet s)")
	}

	printTopCount("Vendor teratas", vendors, 5)
	printTopCount("Tipe perangkat", types, 5)
}

func printTopCount(title string, counts map[string]int, n int) {
	if len(counts) == 0 {
		return
	}
	type entry struct {
		name  string
		count int
	}
	list := make([]entry, 0, len(counts))
	for k, v := range counts {
		list = append(list, entry{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].count != list[j].count {
			return list[i].count > list[j].count
		}
		return list[i].name < list[j].name
	})
	fmt.Printf("\n%s:\n", title)
	for i, e := range list {
		if i >= n {
			break
		}
		fmt.Printf("  %-15s %d\n", e.name, e.count)
	}
}

// --- Defend ---

func cmdDefend(ifaceName string) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "❌ Root required: jalankan dengan sudo untuk defend (arp butuh root)")
		os.Exit(1)
	}
	if _, err := exec.LookPath("arp"); err != nil {
		fmt.Fprintln(os.Stderr, "❌ Perintah 'arp' tidak ditemukan; install net-tools: sudo apt install net-tools")
		os.Exit(1)
	}
	gatewayIP := getGatewayIP()
	gatewayMAC := resolveGatewayMAC()

	if gatewayMAC == "" {
		fmt.Println("❌ Cannot determine gateway MAC. Run 'njanet scan' first.")
		return
	}

	fmt.Printf("🛡️  NjaNet ARP Defense\n")
	fmt.Printf("   Gateway:  %s → %s (trusted)\n", gatewayIP, gatewayMAC)
	fmt.Println()

	defender := scanner.NewARPDefender(ifaceName, gatewayIP, gatewayMAC, getMyIP(ifaceName), getLocalMAC(ifaceName))
	defender.SetAlertFunc(func(alert scanner.ARPSpoofAlert) {
		fmt.Println()
		fmt.Println("══════════════════════════════════════════")
		fmt.Println("⚠️  ARP SPOOFING ATTACK DETECTED!")
		fmt.Println("══════════════════════════════════════════")
		if alert.SpooferIP != "" && alert.SpooferIP != "multiple" {
			fmt.Printf("👤 Attacker:    %s (MAC: %s)\n", alert.SpooferIP, alert.FakeMAC)
			fmt.Printf("   💡 Run: sudo njanet block %s\n", alert.SpooferIP)
			fmt.Printf("   💡 Or:   sudo njanet throttle %s 64\n", alert.SpooferIP)
		}
		fmt.Println("══════════════════════════════════════════")
	})

	defender.Start(true)

	sig := make(chan os.Signal, 1)
	notifyShutdownSignals(sig)
	<-sig

	defender.Stop()
}

// --- Reset ---

func cmdReset(ifaceName string) {
	database := initDB()
	defer database.Close()
	unlock, err := acquireControllerLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer unlock()
	ctrl := initController(ifaceName)

	devices, err := database.GetAllDevices()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Remove legacy FORWARD rules created by older versions (new rules live
	// in the dedicated NJANET chain and are flushed by Reset).
	var errs []error
	for _, dev := range devices {
		if dev.Blocked && dev.IP != "" {
			if err := ctrl.RemoveForwardDropRules(dev.IP); err != nil {
				errs = append(errs, fmt.Errorf("legacy rules for %s: %w", dev.IP, err))
			}
		}
	}
	if err := ctrl.Reset(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		if err := os.Remove(schedStatePath()); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("hapus state jadwal: %w", err))
		}
	}
	if len(errs) > 0 {
		fmt.Fprintf(os.Stderr, "Reset tidak selesai: %v\n", errors.Join(errs...))
		os.Exit(1)
	}

	for _, dev := range devices {
		if dev.Blocked {
			if err := database.UpdateDeviceBlock(dev.MAC, false); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: gagal update DB untuk %s: %v\n", dev.MAC, err)
			}
		}
		if dev.SpeedLimit > 0 {
			if err := database.UpdateDeviceSpeed(dev.MAC, 0); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: gagal update DB untuk %s: %v\n", dev.MAC, err)
			}
		}
	}
	if err := database.DeactivateAllWatches(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: gagal hapus watchlist: %v\n", err)
	}
	fmt.Println("✅ All NjaNet rules reset")
}

// --- Router Web Scan ---

func cmdRouter(ifaceName string) {
	gateway := getGatewayIP()
	ports := []int{80, 443, 8080, 8443, 3000, 5000, 7001, 9000, 9090, 10000}

	fmt.Printf("🔍 Scanning router web interface: %s\n\n", gateway)

	// Timeout prevents hanging on ports that accept TCP but never respond to HTTP.
	// Router web UIs almost always use self-signed certificates, so verification
	// is skipped: this scan only reads the page title and sends no credentials.
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}

	for _, port := range ports {
		addr := net.JoinHostPort(gateway, strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			continue
		}
		conn.Close()

		protocol := "http"
		if port == 443 || port == 8443 {
			protocol = "https"
		}
		title := ""
		url := fmt.Sprintf("%s://%s", protocol, addr)
		resp, err := client.Get(url)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			title = extractHTMLTitle(string(body))
		}

		fmt.Printf("  🟢  Port %d", port)
		if title != "" {
			fmt.Printf("  →  %s", title)
		}
		fmt.Println()
	}
	fmt.Println()
	fmt.Println("✅ Scan complete")
}

// extractHTMLTitle returns the first <title> element's text, matched
// case-insensitively, whitespace-collapsed, and truncated to 60 runes.
func extractHTMLTitle(content string) string {
	lower := strings.ToLower(content)
	start := strings.Index(lower, "<title>")
	if start == -1 {
		return ""
	}
	start += len("<title>")
	end := strings.Index(lower[start:], "</title>")
	if end == -1 {
		return ""
	}
	title := strings.Join(strings.Fields(content[start:start+end]), " ")
	return truncate(title, 60)
}
