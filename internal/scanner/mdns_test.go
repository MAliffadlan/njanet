package scanner

import (
	"testing"

	dbdevice "github.com/MAliffadlan/njanet/internal/db"
)

type dbDevice = dbdevice.Device

// Output nyata dari `avahi-browse -a -t -r -p` di jaringan rumah.
const realAvahi = `+;enp2s0;IPv4;nearby-presence-nsd-b4ba89c3;_nearbypresence._tcp;local
+;enp2s0;IPv4;\123\034nm\034\058\034Redmi\0328\034\044\034as\034\058\034\0918193\034\125;_mi-connect._udp;local
=;enp2s0;IPv6;nearby-presence-nsd-b4ba89c3;_nearbypresence._tcp;local;Android_NGL0SCUU.local;192.168.1.3;45931;"bp=xxx"
=;enp2s0;IPv4;\123\034nm\034\058\034Redmi\0328;_mi-connect._udp;local;Android.local;192.168.1.10;56666;"name=Redmi 8" "sec=2"
=;enp2s0;IPv4;Living-Room-TV;_airplay._tcp;local;tv.local;192.168.1.20;7000;"model=AppleTV6,2"
=;enp2s0;IPv4;Office;_ipp._tcp;local;printer.local;192.168.1.30;631;"ty=Canon"
=;enp2s0;IPv4;abcdef0123456789abcdef;_http._tcp;local;uuid.local;192.168.1.40;80;""
=;enp2s0;IPv4;loopy;_http._tcp;local;loopy.local;127.0.0.1;80;""
`

func TestParseAvahiPicksNameAndType(t *testing.T) {
	got := parseAvahi([]byte(realAvahi))

	if e := got["192.168.1.10"]; !e.Resolved {
		t.Error("baris hasil (=) harus menandai perangkat hidup")
	}
	if e := got["192.168.1.10"]; e.Name != "Redmi 8" {
		t.Errorf("TXT name harus dipakai apa adanya, dapat %q", e.Name)
	}
	if kind := serviceDeviceTypeOf(got["192.168.1.10"].Service); kind != "hp" {
		t.Errorf("_mi-connect harus jadi hp, dapat %q", kind)
	}
	if kind := serviceDeviceTypeOf(got["192.168.1.20"].Service); kind != "tv" {
		t.Errorf("_airplay harus jadi tv, dapat %q", kind)
	}
	if kind := serviceDeviceTypeOf(got["192.168.1.30"].Service); kind != "printer" {
		t.Errorf("_ipp harus jadi printer, dapat %q", kind)
	}
	if kind := serviceDeviceTypeOf(got["192.168.1.40"].Service); kind != "iot" {
		t.Errorf("_http harus jadi iot, dapat %q", kind)
	}
	if _, ok := got["127.0.0.1"]; ok {
		t.Error("loopback harus dibuang")
	}
	// hostname ".local" bukan nama perangkat
	if e := got["192.168.1.3"]; e.Name == "Android_NGL0SCUU" {
		t.Error("label .local tidak boleh dipakai sebagai nama")
	}
	// hash polos tanpa spasi juga bukan nama
	if e := got["192.168.1.40"]; e.Name != "" {
		t.Errorf("hash 24 char harus ditolak, dapat %q", e.Name)
	}
}

func TestPlausibleName(t *testing.T) {
	tolak := []string{"_mi-connect._udp", "Android.local", "x", "abcdef0123456789abcdef1234", "aa-bb-cc-dd-ee-ff-00-11"}
	for _, n := range tolak {
		if plausibleName(n) {
			t.Errorf("%q seharusnya ditolak", n)
		}
	}
	terima := []string{"Redmi 8", "Android_NGL0SCUU", "Living-Room-TV", "iPhone Alif", "printer-lantai2"}
	for _, n := range terima {
		if !plausibleName(n) {
			t.Errorf("%q seharusnya diterima", n)
		}
	}
}

func TestLabelDevicesNeverEmpty(t *testing.T) {
	s := &Scanner{}
	devs := []*dbDevice{
		{MAC: "FC:03:9F:9A:13:EA", Vendor: "Samsung Electronics Co.,Ltd"},
		{MAC: "00:30:18:C8:D7:76", Vendor: "Jetway Information Co., Ltd."},
	}
	for _, d := range devs {
		s.labelDevicesOne(d)
	}
	if devs[0].Hostname != "tanpa-nama (Samsung Electronics Co.,Ltd, hp)" {
		t.Errorf("label samsung salah: %q", devs[0].Hostname)
	}
	if devs[1].DeviceType != "komputer" {
		t.Errorf("Jetway harus komputer, dapat %q", devs[1].DeviceType)
	}
	if devs[1].Hostname == "" {
		t.Error("hostname tidak boleh kosong")
	}
}

// Regresi: "unknown" sudah terpasang sebelum nama mDNS datang, harus bisa
// ditimpa. Kalau tidak, nama "Redmi Note 9" tetap berlabel Unknown.
func TestUnknownTypeGetsRefined(t *testing.T) {
	s := &Scanner{}
	d := &dbdevice.Device{IP: "192.168.1.13", DeviceType: "unknown", Hostname: "Redmi Note 9"}
	s.labelDevicesOne(d)
	if d.DeviceType != "hp" {
		t.Errorf("tipe harus naik jadi hp, dapat %q", d.DeviceType)
	}
}

// mDNS harus menang atas tebakan: tipe dan nama dari service dipakai apa adanya.
func TestApplyMDNSOverrides(t *testing.T) {
	s := &Scanner{}
	d := &dbdevice.Device{IP: "192.168.1.13", Vendor: "Unknown", DeviceType: "unknown"}
	m := map[string]mdnsEntry{"192.168.1.13": {Name: "Redmi Note 9", Service: "_mi-connect._udp", Resolved: true}}
	s.applyMDNS(d, m)
	s.labelDevicesOne(d)
	if d.DeviceType != "hp" || d.Hostname != "Redmi Note 9" {
		t.Errorf("dapat tipe=%q nama=%q", d.DeviceType, d.Hostname)
	}
}
