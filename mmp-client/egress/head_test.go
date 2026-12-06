// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package egress

import (
	"context"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"
)

// A request head larger than maxHead is refused at once (the proxy reads it before it knows the task).
func TestHeadCapped(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Proxy{Log: log.New(io.Discard, "", 0), Now: time.Now}
	go p.Serve(ctx, ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go io.WriteString(c, "GET http://repo.example.test/ HTTP/1.1\r\nX-Big: "+strings.Repeat("a", 2*maxHead))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	io.Copy(io.Discard, c)
	if time.Since(start) > 4*time.Second {
		t.Fatal("an oversized request head held the connection")
	}
}
