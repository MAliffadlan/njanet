package db

import (
	"path/filepath"
	"testing"
)

func TestNameSurvivesSilentRescan(t *testing.T) {
	d, _ := New(filepath.Join(t.TempDir(), "t.db"))
	defer d.Close()

	// Regresi: nama yang sudah diketahui dulu tertimpa label "tanpa-nama"
	// tiap kali perangkatnya diam dan mDNS tidak menjawab.
	if _, err := d.UpsertScannedDevice(&Device{MAC: "22:64:25:31:9C:B9", IP: "192.168.1.13", Hostname: "Redmi Note 9", DeviceType: "hp"}); err != nil {
		t.Fatal(err)
	}
	// scan berikutnya: HP diam, mDNS tidak menjawab, label jadi "tanpa-nama".
	if _, err := d.UpsertScannedDevice(&Device{MAC: "22:64:25:31:9C:B9", IP: "192.168.1.13", Hostname: "tanpa-nama (hp)", DeviceType: "hp"}); err != nil {
		t.Fatal(err)
	}

	devs, _ := d.GetAllDevices()
	t.Logf("hostname sekarang: %q", devs[0].Hostname)
	if devs[0].Hostname != "Redmi Note 9" {
		t.Fatalf("nama yang sudah diketahui tertimpa label kosong")
	}
}

// Regresi: nama sampah dari tool luar sempat beku selamanya karena guard
// "jangan timpa nama asli" juga melindungi sampah.
func TestJunkNameIsReplacedByCleanLabel(t *testing.T) {
	d, _ := New(filepath.Join(t.TempDir(), "t.db"))
	defer d.Close()

	if _, err := d.UpsertScannedDevice(&Device{MAC: "D0:9C:7A:11:24:68", IP: "192.168.1.10", Hostname: "(Unknown)", Vendor: "(Unknown: locally administered)", DeviceType: "hp"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertScannedDevice(&Device{MAC: "D0:9C:7A:11:24:68", IP: "192.168.1.10", Hostname: "tanpa-nama (hp)", Vendor: "Xiaomi", DeviceType: "hp"}); err != nil {
		t.Fatal(err)
	}

	devs, _ := d.GetAllDevices()
	t.Logf("hostname=%q vendor=%q", devs[0].Hostname, devs[0].Vendor)
	if devs[0].Hostname != "tanpa-nama (hp)" {
		t.Fatalf("nama sampah masih beku: %q", devs[0].Hostname)
	}
	if devs[0].Vendor != "Xiaomi" {
		t.Fatalf("pabrikan sampah masih beku: %q", devs[0].Vendor)
	}
}
