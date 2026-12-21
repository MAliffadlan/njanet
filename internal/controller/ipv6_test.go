package controller

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestParseGatewayLinkLocal(t *testing.T) {
	out := `default via fe80::1000 dev enp2s0 proto ra metric 100 pref medium
default via 192.168.1.1 dev enp2s0 proto dhcp metric 100
`
	if got := parseGatewayLinkLocal(out); got != "fe80::1000" {
		t.Fatalf("got %q, want fe80::1000", got)
	}
	if got := parseGatewayLinkLocal("default via 192.168.1.1 dev enp2s0\n"); got != "" {
		t.Fatalf("IPv4 gateway accepted: %q", got)
	}
}

func TestBuildRAFrame(t *testing.T) {
	dstMAC, _ := net.ParseMAC("00:30:18:c8:d7:76")
	srcMAC, _ := net.ParseMAC("0c:9d:92:3f:07:d6")
	src := net.ParseIP("fe80::1000")
	dst := net.ParseIP("ff02::1")

	frame, err := buildRAFrame(dstMAC, srcMAC, src, dst, 0, srcMAC)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != 14+40+24 {
		t.Fatalf("frame length = %d, want 78", len(frame))
	}
	if !bytes.Equal(frame[0:6], dstMAC) || !bytes.Equal(frame[6:12], srcMAC) {
		t.Fatal("ethernet MACs wrong")
	}
	if got := binary.BigEndian.Uint16(frame[12:14]); got != ethPIPv6 {
		t.Fatalf("ethertype = %#x", got)
	}
	ip6 := frame[14:54]
	if ip6[0]>>4 != 6 || ip6[6] != 58 || ip6[7] != 255 {
		t.Fatalf("IPv6 header wrong: version=%d next=%d hop=%d", ip6[0]>>4, ip6[6], ip6[7])
	}
	if got := binary.BigEndian.Uint16(ip6[4:6]); got != 24 {
		t.Fatalf("payload length = %d, want 24", got)
	}
	if !bytes.Equal(ip6[8:24], src.To16()) || !bytes.Equal(ip6[24:40], dst.To16()) {
		t.Fatal("IPv6 addresses wrong")
	}
	icmp := frame[54:]
	if icmp[0] != 134 || icmp[1] != 0 {
		t.Fatalf("ICMPv6 type/code = %d/%d", icmp[0], icmp[1])
	}
	if binary.BigEndian.Uint16(icmp[6:8]) != 0 {
		t.Fatal("router lifetime must be 0")
	}
	if icmp[16] != 1 || icmp[17] != 1 || !bytes.Equal(icmp[18:24], srcMAC) {
		t.Fatal("source link-layer address option wrong")
	}
	if got := binary.BigEndian.Uint16(icmp[2:4]); got == 0 {
		t.Fatal("checksum not set")
	}
	// With the checksum field included, the one's-complement sum is zero.
	if got := icmpv6Checksum(src, dst, icmp); got != 0 {
		t.Fatalf("checksum verify = %#x, want 0", got)
	}
}

func TestBuildNAFrame(t *testing.T) {
	dstMAC, _ := net.ParseMAC("00:30:18:c8:d7:76")
	srcMAC, _ := net.ParseMAC("0c:9d:92:3f:07:d6")
	src := net.ParseIP("fe80::1000")
	dst := net.ParseIP("ff02::1")

	frame, err := buildNAFrame(dstMAC, srcMAC, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != 14+40+32 {
		t.Fatalf("frame length = %d, want 86", len(frame))
	}
	icmp := frame[54:]
	if icmp[0] != 136 || icmp[1] != 0 {
		t.Fatalf("ICMPv6 type/code = %d/%d", icmp[0], icmp[1])
	}
	if got := binary.BigEndian.Uint32(icmp[4:8]); got != 0xA0000000 {
		t.Fatalf("NA flags = %#x, want 0xa0000000", got)
	}
	if !bytes.Equal(icmp[8:24], src.To16()) {
		t.Fatal("NA target address wrong")
	}
	if icmp[24] != 2 || icmp[25] != 1 || !bytes.Equal(icmp[26:32], srcMAC) {
		t.Fatal("NA target link-layer option wrong")
	}
	if got := icmpv6Checksum(src, dst, icmp); got != 0 {
		t.Fatalf("checksum verify = %#x, want 0", got)
	}
}

func TestBuildRAFrameRestore(t *testing.T) {
	dstMAC, _ := net.ParseMAC("00:30:18:c8:d7:76")
	gwMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	src := net.ParseIP("fe80::1000")
	dst := net.ParseIP("ff02::1")

	frame, err := buildRAFrame(dstMAC, gwMAC, src, dst, 1800, gwMAC)
	if err != nil {
		t.Fatal(err)
	}
	icmp := frame[54:]
	if got := binary.BigEndian.Uint16(icmp[6:8]); got != 1800 {
		t.Fatalf("router lifetime = %d, want 1800", got)
	}
	if !bytes.Equal(icmp[18:24], gwMAC) {
		t.Fatal("SLLAO must advertise the gateway MAC")
	}
	if got := icmpv6Checksum(src, dst, icmp); got != 0 {
		t.Fatalf("checksum verify = %#x, want 0", got)
	}

	frame, err = buildRAFrame(dstMAC, gwMAC, src, dst, 1800, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != 14+40+16 {
		t.Fatalf("frame without option length = %d, want 70", len(frame))
	}
}

func TestParseNeighborMAC(t *testing.T) {
	out := "fe80::1000 dev enp2s0 lladdr 00:30:18:c8:d7:76 REACHABLE\n"
	if got := parseNeighborMAC(out); got != "00:30:18:C8:D7:76" {
		t.Fatalf("got %q", got)
	}
	if got := parseNeighborMAC("fe80::1000 dev enp2s0  INCOMPLETE\n"); got != "" {
		t.Fatalf("incomplete entry returned %q", got)
	}
}

func TestParseMAC6(t *testing.T) {
	if _, err := parseMAC6("aa:bb:cc:dd:ee:ff:00:11"); err == nil {
		t.Fatal("EUI-64 address accepted")
	}
	if _, err := parseMAC6("00:30:18:c8:d7:76"); err != nil {
		t.Fatal(err)
	}
}
