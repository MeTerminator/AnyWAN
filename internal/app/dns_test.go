package app

import (
	"encoding/binary"
	"testing"
)

func buildDNSQuery(id uint16, qname string, qtype, qclass uint16, withEDNS bool) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	msg[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(msg[4:6], 1)
	if withEDNS {
		binary.BigEndian.PutUint16(msg[10:12], 1)
	}
	start := 0
	for i := 0; i <= len(qname); i++ {
		if i == len(qname) || qname[i] == '.' {
			if i > start {
				msg = append(msg, byte(i-start))
				msg = append(msg, qname[start:i]...)
			}
			start = i + 1
		}
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	msg = append(msg, tail[:]...)
	if withEDNS {
		msg = append(msg, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	}
	return msg
}

func TestAAAAFilter(t *testing.T) {
	aQuery := buildDNSQuery(0x1234, "example.com", 1, 1, false)
	if _, ok := isAAAAQuery(aQuery); ok {
		t.Fatal("A query must not be filtered")
	}
	aaaaQuery := buildDNSQuery(0xabcd, "example.com", 28, 1, true)
	qend, ok := isAAAAQuery(aaaaQuery)
	if !ok {
		t.Fatal("AAAA query with EDNS must be detected")
	}
	resp := makeNODATAResponse(aaaaQuery, qend)
	if len(resp) != qend {
		t.Fatalf("unexpected response len %d vs %d", len(resp), qend)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xabcd {
		t.Fatal("transaction ID mismatch")
	}
	if resp[2] != 0x81 || resp[3] != 0x80 {
		t.Fatalf("unexpected flags: %02x %02x", resp[2], resp[3])
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 || binary.BigEndian.Uint16(resp[6:8]) != 0 ||
		binary.BigEndian.Uint16(resp[8:10]) != 0 || binary.BigEndian.Uint16(resp[10:12]) != 0 {
		t.Fatal("unexpected section counts")
	}
	// Malformed short packet
	if _, ok := isAAAAQuery([]byte{1, 2, 3}); ok {
		t.Fatal("short packet accepted")
	}
	// Already a response (QR=1)
	if _, ok := isAAAAQuery(resp); ok {
		t.Fatal("DNS response misdetected as query")
	}
}
