package socks

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Fail the selected success reply without breaking reads. A handler that
// ignores the error will block in Accept, selection or relay.
type replyConn struct {
	net.Conn
	fail   int
	failed chan []byte
}

func (c *replyConn) Write(p []byte) (int, error) {
	if len(p) >= 8 && (p[0] == 0 && p[1] == socks4Granted || p[0] == 5 && p[1] == 0) {
		c.fail--
		if c.fail == 0 {
			c.failed <- append([]byte(nil), p...)
			return 0, io.ErrClosedPipe
		}
	}
	return c.Conn.Write(p)
}

func lifetimeSession(t *testing.T, s *Server, fail int) (net.Conn, context.CancelFunc, <-chan struct{}, <-chan []byte) {
	t.Helper()
	client, in := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	c := &replyConn{in, fail, make(chan []byte, 1)}
	t.Cleanup(func() { cancel(); client.Close(); waitSession(t, done) })
	go func() { defer close(done); s.ServeConn(ctx, c) }()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	return client, cancel, done, c.failed
}
func sendRequest(t *testing.T, c net.Conn, v, cmd byte) {
	t.Helper()
	req := []byte{4, cmd, 0, 80, 127, 0, 0, 1, 0}
	if cmd == 0 {
		req = req[:4]
	} else if v == 5 {
		if err := Negotiate(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		req = []byte{5, cmd, 0, 1, 127, 0, 0, 1, 0, 80}
	}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
}
func successPort(t *testing.T, c net.Conn, v byte, failed <-chan []byte) uint16 {
	t.Helper()
	var b [8]byte
	if failed != nil {
		select {
		case p := <-failed:
			if v == 5 {
				return binary.BigEndian.Uint16(p[len(p)-2:])
			}
			copy(b[:], p)
		case <-time.After(2 * time.Second):
			t.Fatal("missing failed reply")
		}
	} else if v == 5 {
		code, port := readSocks5Reply(t, c)
		if code != 0 {
			t.Fatalf("reply %d", code)
		}
		return port
	} else if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	if b[1] != socks4Granted {
		t.Fatalf("reply %v", b)
	}
	return binary.BigEndian.Uint16(b[2:])
}
func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected peer EOF, got %v", err)
	}
}
func TestLifetimeBind(t *testing.T) {
	for _, v := range []byte{4, 5} {
		for _, tc := range []struct {
			name   string
			accept bool
			fail   int
		}{
			{"cancelAccept", false, 0}, {"cancelRelay", true, 0}, {"firstReplyError", false, 1}, {"secondReplyError", true, 2},
		} {
			t.Run(fmt.Sprintf("v%d/%s", v, tc.name), func(t *testing.T) {
				s := testServer(t, FilterConfig{AllowAll: true, AllowLocalEgress: true})
				s.allowBind = true
				c, cancel, done, failed := lifetimeSession(t, s, tc.fail)
				sendRequest(t, c, v, 2)
				var first <-chan []byte
				if tc.fail == 1 {
					first = failed
				}
				port := successPort(t, c, v, first)
				if port == 0 {
					t.Fatal("no listener port")
				}
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				var peer net.Conn
				if tc.accept {
					var err error
					peer, err = net.DialTimeout("tcp4", addr, 2*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer peer.Close()
					if tc.fail == 0 {
						successPort(t, c, v, nil)
					}
				}
				if tc.fail == 0 {
					cancel()
				}
				waitSession(t, done)
				if conn, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
					conn.Close()
					t.Fatal("listener survived BIND")
				}
				if peer != nil {
					expectEOF(t, peer)
				}
			})
		}
	}
}
func TestLifetimeConnect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		v, cmd byte
		fail   int
	}{
		{"partial4", 4, 0, 0}, {"cancel4", 4, 1, 0}, {"replyError4", 4, 1, 1}, {"replyError5", 5, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t, FilterConfig{AllowAll: true, AllowLocalEgress: true})
			out, peer := net.Pipe()
			defer out.Close()
			defer peer.Close()
			s.dial = func(context.Context, string, string) (net.Conn, error) { return out, nil }
			c, cancel, done, _ := lifetimeSession(t, s, tc.fail)
			sendRequest(t, c, tc.v, tc.cmd)
			if tc.fail == 0 {
				if tc.cmd != 0 {
					successPort(t, c, tc.v, nil)
				}
				cancel()
			}
			waitSession(t, done)
			if tc.cmd != 0 {
				expectEOF(t, peer)
			}
		})
	}
}

type observedWrite struct {
	net.Conn
	entered chan struct{}
}

func (c observedWrite) Write(p []byte) (int, error) { close(c.entered); return c.Conn.Write(p) }

func TestLifetimeOffer(t *testing.T) {
	for _, phase := range []string{"selection", "dial", "relay", "offerError", "selectionError"} {
		t.Run(phase, func(t *testing.T) {
			s := testServer(t, FilterConfig{AllowAll: true, AllowLocalEgress: true})
			s.allowDestinationBinding = func(context.Context) bool { return true }
			out, peer := net.Pipe()
			defer out.Close()
			defer peer.Close()
			dialing, writing := make(chan struct{}), make(chan struct{})
			s.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				close(dialing)
				if phase == "dial" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return observedWrite{out, writing}, nil
			}
			fail := map[string]int{"offerError": 1, "selectionError": 2}[phase]
			c, cancel, done, _ := lifetimeSession(t, s, fail)
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			_, err := OfferDestination(ctx, c, Destination{Host: "localhost", Port: 80})
			if phase == "offerError" {
				waitSession(t, done)
				if err == nil {
					t.Fatal("expected offer failure")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch phase {
			case "dial", "selectionError":
				if _, err := c.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
				waitSession(t, dialing)
			case "relay":
				if err := SelectDestination(ctx, c, 0); err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write([]byte("blocked")); err != nil {
					t.Fatal(err)
				}
				waitSession(t, writing)
			}
			if fail == 0 {
				cancel()
			}
			waitSession(t, done)
			if phase == "relay" || phase == "selectionError" {
				expectEOF(t, peer)
			}
		})
	}
}

func TestLifetimeUDP(t *testing.T) {
	for _, phase := range []string{"controlCancel", "relayDuringReply", "replyError"} {
		t.Run(phase, func(t *testing.T) {
			s := testServer(t, FilterConfig{AllowAll: true})
			relay, end := context.WithCancel(t.Context())
			defer end()
			closed := make(chan struct{})
			s.udpAssociate = func(context.Context, string, netip.Addr, uint16) (*UDPAssociation, bool) {
				return &UDPAssociation{Addr: netip.IPv4Unspecified(), Port: 1234, Lifetime: relay, Close: func() { close(closed) }}, true
			}
			fail := 0
			if phase == "replyError" {
				fail = 1
			}
			c, cancel, done, _ := lifetimeSession(t, s, fail)
			sendRequest(t, c, 5, socks5CmdUDP)
			switch phase {
			case "controlCancel":
				successPort(t, c, 5, nil)
				cancel()
			case "relayDuringReply":
				// Consume only one byte so the net.Pipe reply cannot complete.
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				end()
			}
			waitSession(t, done)
			waitSession(t, closed)
		})
	}
}

type failedHalfClose struct{ net.Conn }

func (failedHalfClose) CloseWrite() error { return io.ErrClosedPipe }
func TestLifetimeRelay(t *testing.T) {
	for _, phase := range []string{"writeError", "unsupported", "failed"} {
		t.Run(phase, func(t *testing.T) {
			client, in := net.Pipe()
			defer client.Close()
			defer in.Close()
			out, peer := net.Pipe()
			defer peer.Close()
			defer out.Close()
			var dst net.Conn = out
			if phase == "failed" {
				dst = failedHalfClose{out}
			}
			if phase == "writeError" {
				dst = halfClosePipe{out}
				_ = out.SetWriteDeadline(time.Now())
			}
			done := make(chan struct{})
			go func() { defer close(done); new(Server).relay(t.Context(), in, in, dst) }()
			if phase == "writeError" {
				_ = client.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := client.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			} else {
				client.Close()
			}
			waitSession(t, done)
			expectEOF(t, peer)
		})
	}
}
