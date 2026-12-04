package db

import (
	"path/filepath"
	"testing"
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
