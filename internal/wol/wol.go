// Package wol sends Wake-on-LAN magic packets and holds the per-device wake settings
// (device config "wake": a planned wake-up time, optionally with a magic packet, and a
// check that the device is online some minutes later).
package wol

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"
)

// Settings is the device config key "wake".
type Settings struct {
	// Schedule is a cron expression for the planned wake-up ("0 12 * * *").
	Schedule string `json:"schedule"`
	// Send: send a magic packet at the scheduled time (else the device wakes itself,
	// e.g. by its own power schedule, and Homewarden only checks).
	Send bool `json:"send"`
	// GraceMinutes: notify when the device is still offline this long after the
	// planned wake-up (0 = no check).
	GraceMinutes int `json:"graceMinutes"`
	// Broadcast overrides where the packet goes (comma-separated addresses).
	Broadcast string `json:"broadcast"`
}

// Of returns a device's wake settings from its config JSON.
func Of(config json.RawMessage) Settings {
	var c struct {
		Wake Settings `json:"wake"`
	}
	_ = json.Unmarshal(config, &c)
	return c.Wake
}

// Packet builds the magic packet: 6 x 0xFF, then the MAC 16 times.
func Packet(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return nil, errors.New("invalid MAC address " + mac)
	}
	p := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		p = append(p, 0xff)
	}
	for i := 0; i < 16; i++ {
		p = append(p, hw...)
	}
	return p, nil
}

// Targets lists where a packet for a device goes: the override if set, else the
// limited broadcast plus the /24 directed broadcast of the device's IPv4 address
// (reaches the LAN from a container on a bridge network when the host forwards it).
func Targets(host, override string) []string {
	var out []string
	add := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" {
			return
		}
		if _, _, err := net.SplitHostPort(a); err != nil {
			a = net.JoinHostPort(a, "9")
		}
		for _, x := range out {
			if x == a {
				return
			}
		}
		out = append(out, a)
	}
	if strings.TrimSpace(override) != "" {
		for _, a := range strings.Split(override, ",") {
			add(a)
		}
		return out
	}
	add("255.255.255.255")
	if ip := net.ParseIP(strings.TrimSpace(host)).To4(); ip != nil {
		add(net.IPv4(ip[0], ip[1], ip[2], 255).String())
	}
	return out
}

// Send sends the magic packet for mac to every target (host:port, UDP).
func Send(ctx context.Context, mac string, targets []string) error {
	p, err := Packet(mac)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no broadcast address")
	}
	var errs []error
	sent := 0
	for _, t := range targets {
		d := net.Dialer{Timeout: 3 * time.Second}
		c, err := d.DialContext(ctx, "udp4", t)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if uc, ok := c.(*net.UDPConn); ok {
			_ = setBroadcast(uc)
		}
		if _, err := c.Write(p); err != nil {
			errs = append(errs, err)
		} else {
			sent++
		}
		c.Close()
	}
	if sent == 0 {
		return errors.Join(errs...)
	}
	return nil
}
