package db

import (
	"path/filepath"
	"testing"
	"time"
)

// Regresi: device_type dulu tidak pernah ikut di-update, jadi tebakan awal
// "unknown" beku selamanya walau label belakangan jauh lebih akurat.
func TestUpsertRefinesDeviceType(t *testing.T) {
	d, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	id, err := d.UpsertDevice(&Device{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.7", DeviceType: "unknown"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.UpsertDevice(&Device{ID: id, MAC: "00:30:18:C8:D7:76", IP: "192.168.1.7", DeviceType: "komputer"}); err != nil {
		t.Fatal(err)
	}
	devs, err := d.GetAllDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].DeviceType != "komputer" {
		t.Fatalf("tipe harus naik jadi komputer, dapat %+v", devs)
	}

	// "unknown" berikutnya tidak boleh menurunkan tipe yang sudah benar.
	if _, err := d.UpsertDevice(&Device{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.7", DeviceType: "unknown"}); err != nil {
		t.Fatal(err)
	}
	devs, _ = d.GetAllDevices()
	if devs[0].DeviceType != "komputer" {
		t.Fatalf("unknown tidak boleh menimpa komputer, dapat %q", devs[0].DeviceType)
	}
}

// Regresi: HP bersembunyi di balik MAC acak yang berganti tiap konek, dan
// karena MAC adalah kunci unik, satu perangkat menumpuk jadi banyak baris.
func TestUpsertMergesRandomizedMACCopies(t *testing.T) {
	d, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// 8E:... dan 36:... dua-duanya MAC acak (bit 0x02 set) untuk IP yang sama.
	if _, err := d.UpsertScannedDevice(&Device{MAC: "8E:7D:77:DE:D0:59", IP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertScannedDevice(&Device{MAC: "36:7D:9C:B7:C5:B3", IP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	devs, _ := d.GetAllDevices()
	if len(devs) != 1 {
		t.Fatalf("dua MAC acak untuk satu IP harus jadi 1 baris, dapat %d", len(devs))
	}
	if devs[0].MAC != "36:7D:9C:B7:C5:B3" {
		t.Fatalf("baris yang bertahan harus yang terakhir terlihat, dapat %q", devs[0].MAC)
	}

	// MAC asli tidak boleh ikut terhapus hanya karena satu IP dipakai
	// bergantian dengan perangkat ber-MAC acak.
	if _, err := d.UpsertScannedDevice(&Device{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertScannedDevice(&Device{MAC: "AE:11:22:33:44:55", IP: "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	devs, _ = d.GetAllDevices()
	if len(devs) != 1 || devs[0].MAC != "00:30:18:C8:D7:76" {
		t.Fatalf("MAC asli harus bertahan, dapat %+v", devs)
	}
}

// Jalur blokir target harus memakai MAC live apa adanya — aturan firewall
// menunjuk MAC yang benar-benar terlihat di ARP, bukan MAC lama di DB.
func TestUpsertDeviceKeepsLiveMAC(t *testing.T) {
	d, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	if _, err := d.UpsertDevice(&Device{MAC: "00:00:00:00:00:01", IP: "192.168.1.60"}); err != nil {
		t.Fatal(err)
	}
	// AE:... adalah MAC acak, tapi di sini dia sumber kebenaran.
	if _, err := d.UpsertDevice(&Device{MAC: "AE:11:22:33:44:55", IP: "192.168.1.60"}); err != nil {
		t.Fatal(err)
	}
	devs, _ := d.GetAllDevices()
	found := false
	for _, got := range devs {
		if got.MAC == "AE:11:22:33:44:55" {
			found = true
		}
	}
	if !found {
		t.Fatalf("MAC live harus tercatat apa adanya, dapat %+v", devs)
	}
}

// Regresi: device yang sudah pergi tetap online=1 selamanya, jadi daftar
// menampilkan perangkat yang tidak ada lagi di jaringan.
func TestMarkOfflineBefore(t *testing.T) {
	d, err := New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	if _, err := d.UpsertDevice(&Device{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.7", Online: true}); err != nil {
		t.Fatal(err)
	}
	// "sekarang" diambil setelah upsert, jadi baris di atas dianggap lama.
	scanStart := time.Now().Add(time.Second)
	if _, err := d.MarkOfflineBefore(scanStart); err != nil {
		t.Fatal(err)
	}
	devs, _ := d.GetAllDevices()
	if len(devs) != 1 || devs[0].Online {
		t.Fatalf("device lama harus offline, dapat %+v", devs)
	}

	// Device yang terlihat pada scan tetap online.
	if _, err := d.UpsertDevice(&Device{MAC: "00:30:18:C8:D7:76", IP: "192.168.1.7", Online: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MarkOfflineBefore(time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	devs, _ = d.GetAllDevices()
	if !devs[0].Online {
		t.Fatal("device yang baru terlihat tidak boleh ditandai offline")
	}
}
