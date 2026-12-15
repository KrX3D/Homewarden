//go:build !unix

package wol

import "net"

func setBroadcast(c *net.UDPConn) error { return nil }
