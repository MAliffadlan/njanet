package scanner

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Sweep mDNS/DNS-SD sekali jalan untuk seluruh jaringan.
//
// Ini jalur nama yang benar: HP Android/iOS menaruh nama perangkatnya di
// service mDNS (TXT `name=`, `model=`), bukan di A record hostname. Query
// per-IP ala `avahi-resolve -a` karena itu balik kosong, sedangkan satu
// sapuan `avahi-browse -a -r` dapat semuanya sekaligus.
//
// Tanpa sudo: multicast UDP 5353, port di atas 1024.
//
// Dua sumber, dan urutannya penting:
//
//  1. Cache (-c): dump isi cache daemon, selesai dalam ~30ms dan keluar sendiri
//     tanpa perlu dibunuh. Ini yang dipakai utama.
//  2. Cache penuh + resolve (-t -c): sama, tapi ikut me-resolve; ~5s.
//
// Sapuan live (tanpa -t/-c) sengaja tidak dipakai sendirian: di jaringan ini
// device menjawab fase discover tapi berhenti menjawab fase resolve, sehingga
// mode live menggantung 28s+ dan tetap nol.
// Cache dijawab seketika (~30ms), query hidup menjawab ~1s saat device ada.
// Batas di bawah ini longgar terhadap itu tapi tetap menjaga durasi scan.
const (
	mdnsSweepCacheTimeout = 2 * time.Second
	mdnsSweepLiveTimeout  = 4 * time.Second
)

type mdnsEntry struct {
	Name     string // nama human-readable dari TXT (name=/model=)
	Service  string // tipe service, mis. "_mi-connect._udp"
	IP       string
	Resolved bool // ada baris "=": perangkat benar-benar menjawab sapuan
}

// Service type -> jenis perangkat. Lebih jujur daripada menebak dari
// substring hostname seperti sebelumnya.
var serviceDeviceType = map[string]string{
	"_mi-connect._udp":      "hp",
	"_nearbypresence._tcp":  "hp",
	"_companion-link._tcp":  "hp",
	"_airplay._tcp":         "tv",
	"_raop._tcp":            "speaker",
	"_googlecast._tcp":      "cast",
	"_spotify-connect._tcp": "speaker",
	"_ipp._tcp":             "printer",
	"_printer._tcp":         "printer",
	"_pdl-datastream._tcp":  "printer",
	"_smb._tcp":             "komputer",
	"_afpovertcp._tcp":      "komputer",
	"_workstation._tcp":     "komputer",
	"_ssh._tcp":             "komputer",
	"_rfb._tcp":             "komputer",
	"_http._tcp":            "iot",
	"_hap._tcp":             "iot",
	"_esphomelib._tcp":      "iot",
	"_shelly._tcp":          "iot",
}

var avahiTXT = regexp.MustCompile(`"(?:name|model)=([^"\\]{1,64})"`)

func serviceDeviceTypeOf(service string) string {
	for svc, kind := range serviceDeviceType {
		if svc == service {
			return kind
		}
	}
	return ""
}

// mdnsSweep mengembalikan peta IP -> entri mDNS.
//
// Dua pass: dump cache (instan) lalu query hidup dengan budget pendek. Query
// per tipe service sengaja tidak dipakai: tiap service yang tidak ada tetap
// memakan ~5 detik, jadi tiga service saja sudah 15 detik untuk hasil nol.
// Best-effort: kalau avahi-browse tidak ada, hasilnya kosong.
func (s *Scanner) mdnsSweep(ctx context.Context) map[string]mdnsEntry {
	found := s.mdnsPass(ctx, mdnsSweepCacheTimeout, "-a", "-t", "-c", "-r", "-p")
	if ctx.Err() != nil {
		return found
	}
	for ip, e := range s.mdnsPass(ctx, mdnsSweepLiveTimeout, "-a", "-c", "-r", "-p") {
		prev, seen := found[ip]
		if !seen || (prev.Name == "" && e.Name != "") {
			found[ip] = e
		}
	}
	return found
}

// mdnsPass menjalankan satu avahi-browse dan mengembalikan hasil parse-nya.
func (s *Scanner) mdnsPass(ctx context.Context, timeout time.Duration, args ...string) map[string]mdnsEntry {
	passCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var buf bytes.Buffer
	cmd := exec.CommandContext(passCtx, "avahi-browse", args...)
	cmd.Stdout = &buf
	// CommandContext default memakai SIGKILL, dan buffer stdout avahi-browse
	// ikut mati bersamanya: sebagian output selamat, baris hasil resolve hilang.
	// SIGTERM membuatnya flush dulu.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	// Timeout di sini normal, bukan kegagalan. cmd.Output() membuang seluruh
	// output begitu err != nil, jadi buffer dipakai langsung.
	_ = cmd.Run()
	return parseAvahi(buf.Bytes())
}

func parseAvahi(out []byte) map[string]mdnsEntry {
	found := make(map[string]mdnsEntry)
	for _, line := range strings.Split(string(out), "\n") {
		// hanya baris hasil resolve ("="), format -p: =;iface;proto;nama;tipe;domain;host;ip;port;txt
		if !strings.HasPrefix(line, "=") {
			continue
		}
		f := strings.Split(line, ";")
		if len(f) < 9 {
			continue
		}
		ip := strings.TrimSpace(f[7])
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.IsLoopback() {
			continue
		}
		ip = parsed.String()

		service := strings.TrimSpace(f[4])
		name := decodeAvahiLabel(f[3])
		// TXT lebih dipercaya: berisi nama asli yang diisi pengguna.
		if m := avahiTXT.FindStringSubmatch(line); m != nil {
			name = decodeAvahiLabel(m[1])
		}
		if name != "" && !plausibleName(name) {
			name = ""
		}

		prev, seen := found[ip]
		switch {
		case !seen:
			found[ip] = mdnsEntry{Name: name, Service: service, IP: ip, Resolved: true}
		case prev.Name == "" && name != "":
			prev.Name = name
			prev.Service = service
			found[ip] = prev
		case prev.Service == "" && service != "":
			prev.Service = service
			found[ip] = prev
		}
	}
	return found
}

// avahi meng-escape nama sebagai desimal 3 digit: \032 spasi, \034 kutip.
func decodeAvahiLabel(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.Atoi(s[i+1 : i+4]); err == nil && n > 31 && n < 127 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.TrimSpace(b.String())
}

// plausibleName menyaring label yang secara teknis valid tapi bukan nama:
// UUID, "Android.local", nama service, dan sejenisnya.
func plausibleName(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".local"):
		return false
	case strings.HasPrefix(lower, "_"):
		return false
	case len(name) < 2:
		return false
	case len(name) > 63:
		return false
	// "_gateway" dan sejenisnya adalah nama infrastruktur, bukan device.
	case lower == "_gateway" || lower == "_gateway6" || lower == "localhost":
		return false
	// nearby-presence adalah layanan broadcast, namanya bukan nama perangkat.
	case strings.HasPrefix(lower, "nearby-presence"):
		return false
	}
	// Nama device boleh berspasi ("Redmi Note 9"), tapi tanda kurung dan titik
	// dua bukan bagian nama host — itu catatan tool, mis.
	// "(Unknown: locally administered)".
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ' ' || r == '_' || r == '-' || r == '.' || r == '\'':
		default:
			return false
		}
	}
	// Hash/UUID murni hex tanpa spasi, mis. "abcdef0123456789abcdef".
	// "Android_NGL0SCUU" harus lolos, jadi cek isi karakter, bukan panjang saja.
	compact := strings.NewReplacer("-", "", "_", "", " ", "").Replace(lower)
	if len(compact) >= 16 && isHex(compact) {
		return false
	}
	return true
}

func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// unnamedLabel memastikan tidak pernah ada perangkat tanpa label sama sekali.
// "Unknown" dari LookupVendor bukan informasi, jadi tidak ikut jadi label.
func unnamedLabel(vendor, deviceType string) string {
	parts := make([]string, 0, 2)
	if plausibleVendor(vendor) {
		parts = append(parts, vendor)
	}
	if deviceType != "" && deviceType != "unknown" {
		parts = append(parts, deviceType)
	}
	if len(parts) == 0 {
		return "tanpa-nama"
	}
	return "tanpa-nama (" + strings.Join(parts, ", ") + ")"
}

// plausibleVendor menolak nilai kosong dan catatan teknis semacam
// "Unknown" / "Unknown: locally administered" — itu bukan nama pabrikan.
func plausibleVendor(vendor string) bool {
	v := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case v == "":
		return false
	case strings.HasPrefix(v, "unknown"):
		return false
	case strings.HasPrefix(v, "private"):
		return false
	}
	return true
}

// vendorEchoesName menandai "nama" yang sebenarnya cuma pabrikan: nmap
// mengisinya ketika reverse DNS gagal, mis. "Intel Corporate" untuk MAC Intel.
func vendorEchoesName(name, vendor string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	v := strings.ToLower(strings.TrimSpace(vendor))
	if n == "" || v == "" || v == "unknown" {
		return false
	}
	return strings.Contains(n, v) || strings.Contains(v, n)
}
