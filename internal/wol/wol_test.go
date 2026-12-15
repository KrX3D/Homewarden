package wol

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestPacket(t *testing.T) {
	p, err := Packet("00:11:32:aa:bb:cc")
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 102 || !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) || !bytes.Equal(p[96:], []byte{0x00, 0x11, 0x32, 0xaa, 0xbb, 0xcc}) {
		t.Fatalf("packet % x", p)
	}
	if _, err := Packet("nope"); err == nil {
		t.Fatal("invalid MAC accepted")
	}
}

func TestTargets(t *testing.T) {
	if got := Targets("192.168.90.40", ""); !reflect.DeepEqual(got, []string{"255.255.255.255:9", "192.168.90.255:9"}) {
		t.Fatalf("default: %v", got)
	}
	if got := Targets("nas.lan", " 192.168.90.255 , 10.0.0.255:7"); !reflect.DeepEqual(got, []string{"192.168.90.255:9", "10.0.0.255:7"}) {
		t.Fatalf("override: %v", got)
	}
}

func TestSend(t *testing.T) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := Send(context.Background(), "00-11-32-AA-BB-CC", []string{l.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 200)
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := l.ReadFrom(buf)
	if err != nil || n != 102 {
		t.Fatalf("read %d %v", n, err)
	}
}

func TestOf(t *testing.T) {
	w := Of(json.RawMessage(`{"wake":{"schedule":"55 11 * * *","send":true,"graceMinutes":15}}`))
	if w.Schedule != "55 11 * * *" || !w.Send || w.GraceMinutes != 15 {
		t.Fatalf("%+v", w)
	}
}
