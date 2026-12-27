package socks

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func waitSession(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS session still blocked")
	}
}

func TestServeConn_Cancel(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  byte
	}{
		{"handshake", 0},
		{"bind", socks5CmdBind},
		{"relay", socks5CmdConnect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd
			s := testServer(t, FilterConfig{AllowAll: true, AllowLocalEgress: true})
			s.allowBind = true
			s.bindTimeout = 5 * time.Second
			target, peer := net.Pipe()
			defer peer.Close()
			defer target.Close()
			s.dial = func(context.Context, string, string) (net.Conn, error) { return target, nil }
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); s.ServeConn(ctx, server) }()
			if err := Negotiate(ctx, client); err != nil {
				t.Fatal(err)
			}
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			if cmd != 0 {
				if _, err := client.Write([]byte{5, cmd, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
					t.Fatal(err)
				}
				if code, _ := readSocks5Reply(t, client); code != 0 {
					t.Fatalf("reply %d", code)
				}
				if cmd == socks5CmdConnect {
					// Leave the outbound write blocked with a peer that never reads.
					if _, err := client.Write([]byte("request")); err != nil {
						t.Fatal(err)
					}
				}
			}
			cancel()
			waitSession(t, done)
		})
	}
}

type halfClosePipe struct{ net.Conn }

func (halfClosePipe) CloseWrite() error { return nil }

func TestRelay_CopyErrorStopsBothDirections(t *testing.T) {
	client, in := net.Pipe()
	defer client.Close()
	out, peer := net.Pipe()
	defer peer.Close()
	done := make(chan struct{})
	go func() { defer close(done); new(Server).relay(t.Context(), halfClosePipe{in}, in, halfClosePipe{out}) }()
	// A read timeout is a failed copy, even when CloseWrite succeeds.
	if err := in.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	waitSession(t, done)
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("target read: %v", err)
	}
}

func TestRelay_CleanHalfClosePreservesReply(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pair := func() (*net.TCPConn, *net.TCPConn) {
		t.Helper()
		a, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		b, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		deadline := time.Now().Add(5 * time.Second)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
		return a, b
	}
	client, in := pair()
	out, peer := pair()
	done := make(chan struct{})
	go func() {
		defer close(done)
		new(Server).relay(t.Context(), in, in, out)
	}()
	send := func(src, dst *net.TCPConn, msg string) {
		t.Helper()
		if _, err := io.WriteString(src, msg); err != nil {
			t.Fatal(err)
		}
		if err := src.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(dst); err != nil || string(got) != msg {
			t.Fatalf("received %q, %v, want %q", got, err, msg)
		}
	}
	send(client, peer, "request")
	send(peer, client, "reply after EOF")
	waitSession(t, done)
}
