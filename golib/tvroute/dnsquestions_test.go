package tvroute

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
)

// twoQuestions asks for a harmless name first and a listed one second.
func twoQuestions() []byte {
	m := dnsQuery("video.example.net", filter.TypeA)
	m = append(m, dnsQuery("x.ads.example.com", filter.TypeA)[12:]...)
	m[5] = 2
	return m
}

func TestSeveralDNSQuestionsAreRefused(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, twoQuestions()))
	got := h.take()
	if len(drain(tn)) != 0 || len(got) != 1 {
		t.Fatalf("%d answers over UDP", len(got))
	}
	if m := got[0][28:]; len(m) != 12 || m[2]&0x80 == 0 || m[3]&0xf != 1 {
		t.Errorf("answer %x", m)
	}
	r.fromApps(tcpTo(t, "8.8.8.8", 41001, 53, tcpSYN, nil))
	m := twoQuestions()
	r.fromApps(tcpTo(t, "8.8.8.8", 41001, 53, tcpACK, slices.Concat(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m)))
	if n := len(drain(tn)); n != 1 {
		t.Errorf("%d packets sent over TCP, want the first one alone", n)
	}
	lastRST(t, h.take())
}

// Without questions there is nothing to filter, and without blocking neither.
func TestOtherDNSQuestionsPass(t *testing.T) {
	cookie := make([]byte, 12)
	cookie[0] = 1
	for conf, m := range map[string][]byte{fullConf: cookie, "off": twoQuestions()} {
		r, tn, h := labRouter(t, conf)
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, m))
		if len(drain(tn)) != 1 || len(h.take()) != 0 {
			t.Errorf("%s: not passed on", conf)
		}
	}
}
