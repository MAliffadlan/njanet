package scanner

import (
	"testing"

	db "github.com/MAliffadlan/njanet/internal/db"
)

// Dua bug nyata: label berisi "Unknown" mentah, dan hostname hasil tool luar
// (arp-scan mencetak VENDOR di kolom ketiga) masuk apa adanya ke DB.
func TestLabelIgnoresJunk(t *testing.T) {
	s := &Scanner{}
	cases := []struct {
		in       db.Device
		wantName string
		wantType string
	}{
		// MAC acak: vendor tak dikenal, hostname sampah dari arp-scan.
		{db.Device{IP: "192.168.1.10", MAC: "8E:7D:77:DE:D0:59",
			Hostname: "(Unknown: locally administered)", Vendor: "Unknown", DeviceType: "unknown"},
			"tanpa-nama", "unknown"},
		// type sudah diketahui, jadi label harus menyebut tipe, bukan "Unknown".
		{db.Device{IP: "192.168.1.13", MAC: "22:64:25:31:9C:B9",
			Vendor: "Unknown", DeviceType: "hp"},
			"tanpa-nama (hp)", "hp"},
		{db.Device{IP: "192.168.1.30", MAC: "AA:BB:CC:DD:EE:FF",
			Vendor: "Jetway", DeviceType: "komputer"},
			"tanpa-nama (Jetway, komputer)", "komputer"},
	}

	for _, c := range cases {
		d := c.in
		s.labelDevicesOne(&d)
		if d.Hostname != c.wantName {
			t.Errorf("%s: hostname=%q, mau %q", c.in.IP, d.Hostname, c.wantName)
		}
		if d.DeviceType != c.wantType {
			t.Errorf("%s: type=%q, mau %q", c.in.IP, d.DeviceType, c.wantType)
		}
	}
}

func TestPlausibleVendor(t *testing.T) {
	for v, want := range map[string]bool{
		"":                              false,
		"Unknown":                       false,
		"Unknown: locally administered": false,
		"Private":                       false,
		"Jetway":                        true,
		"Fiberhome Telecommunication":   true,
	} {
		if got := plausibleVendor(v); got != want {
			t.Errorf("plausibleVendor(%q)=%v, mau %v", v, got, want)
		}
	}
}

// Nama service mDNS dan hostname tool luar bukan nama device.
func TestPlausibleNameRejectsToolArtifacts(t *testing.T) {
	for _, bad := range []string{
		"(Unknown: locally administered)",
		"nearby-presence-nsd-b4ba89c3",
		"_gateway",
		"abcdef0123456789abcdef",
	} {
		if plausibleName(bad) {
			t.Errorf("plausibleName(%q) harus false", bad)
		}
	}
	for _, good := range []string{"Redmi Note 9", "njanet-host", "UNU7100", "Android_NGL0SCUU"} {
		if !plausibleName(good) {
			t.Errorf("plausibleName(%q) harus true", good)
		}
	}
}

func TestVendorEchoesName(t *testing.T) {
	cases := []struct {
		name, vendor string
		want         bool
	}{
		{"Intel Corporate", "Intel", true},
		{"Redmi Note 9", "Xiaomi Communications Co Ltd", false},
		{"njanet-host", "", false},
		{"", "Intel", false},
	}
	for _, c := range cases {
		if got := vendorEchoesName(c.name, c.vendor); got != c.want {
			t.Errorf("vendorEchoesName(%q,%q)=%v, mau %v", c.name, c.vendor, got, c.want)
		}
	}
}
