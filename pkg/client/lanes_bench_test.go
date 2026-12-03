package client

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/pkg/server"
)

// BenchmarkAdaptiveWSSLaneFanout runs eight persistent TCP streams and
// reports validated echo bytes per direction after all peers qualify.
func BenchmarkAdaptiveWSSLaneFanout(b *testing.B) {
	for _, lanes := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("%d-lane", lanes), func(b *testing.B) {
			benchmarkAdaptiveWSS(b, lanes, 8, 64<<10)
		})
	}
}

// BenchmarkAdaptiveWSSConcurrency holds the workload and listener count
// constant while measuring fan-out and resource cost at higher flow counts.
func BenchmarkAdaptiveWSSConcurrency(b *testing.B) {
	for _, flows := range []int{100, 500, 1000} {
		for _, lanes := range []int{1, 2, 4, 8} {
			b.Run(fmt.Sprintf("%d-flows/%d-lane", flows, lanes), func(b *testing.B) {
				benchmarkAdaptiveWSS(b, lanes, flows, 1024)
			})
		}
	}
}

func BenchmarkManagedWireGuardWSS(b *testing.B) {
	for _, mode := range []string{"disabled", "required"} {
		b.Run(mode, func(b *testing.B) {
			benchmarkAdaptiveWSS(b, 1, 8, 64<<10, mode)
		})
	}
}

func benchmarkAdaptiveWSS(b *testing.B, lanes, flows, payloadBytes int, securityMode ...string) {
	b.Helper()
	f := newReconnectFixture(b)
	cfg := f.serverConfig("100.77.4.0/24", 18250, true, server.TransportConfig{Adaptive: true, AdaptiveMaxLanes: lanes})
	var configure []func(*Options)
	if len(securityMode) != 0 {
		mode := securityMode[0]
		cfg.TLS.Ephemeral = true
		cfg.Security.PostQuantum.Mode = mode
		configure = append(configure, benchmarkOrigin(b, &cfg, mode))
	}
	c, _ := connectMultiLaneFixture(b, f, cfg, configure...)
	if len(securityMode) != 0 && c.State().Security.ManagedPSKInstalled != (securityMode[0] == "required") {
		b.Fatal("benchmark did not establish the specified protection")
	}
	for range lanes - 1 {
		if _, err := c.openAdaptiveLane(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	var workers sync.WaitGroup
	var start []chan struct{}
	results := make(chan error, flows)
	b.Cleanup(func() {
		for _, trigger := range start {
			close(trigger)
		}
		workers.Wait()
	})
	for id := range flows {
		conn := dialLaneTest(b, "tcp", c.LocalAddresses[0])
		echoLaneTest(b, conn, "warm flow")
		trigger := make(chan struct{})
		start = append(start, trigger)
		workers.Go(func() {
			payload := bytes.Repeat([]byte{byte(id + 1)}, payloadBytes)
			reply := make([]byte, len(payload))
			for range trigger {
				_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
				n, err := conn.Write(payload)
				switch {
				case err != nil:
				case n != len(payload):
					err = io.ErrShortWrite
				default:
					_, err = io.ReadFull(conn, reply)
					if err == nil && !bytes.Equal(payload, reply) {
						err = fmt.Errorf("flow %d received the wrong echo", id)
					}
				}
				results <- err
			}
		})
	}
	if lanes > 1 {
		status := c.TransportDetails().Lanes
		if len(status) != lanes {
			b.Fatalf("expected %d lanes, got %+v", lanes, status)
		}
		for _, lane := range status {
			if lane.ActiveFlows < flows/lanes || lane.ActiveFlows > (flows+lanes-1)/lanes || lane.State != "ready" {
				b.Fatalf("unexpected placement: %+v", status)
			}
		}
	}
	b.SetBytes(int64(flows) * int64(payloadBytes))
	b.ReportAllocs()
	for b.Loop() {
		for _, trigger := range start {
			trigger <- struct{}{}
		}
		for range flows {
			if err := <-results; err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkManagedReauthentication records time to replace authorization and
// time until the first application byte returns on the replacement tunnel.
func BenchmarkManagedReauthentication(b *testing.B) {
	for _, mode := range []string{"disabled", "auto", "required"} {
		b.Run(mode, func(b *testing.B) {
			f := newReconnectFixture(b)
			cfg := f.serverConfig("100.77.4.0/24", 18250, true, server.TransportConfig{Adaptive: true})
			cfg.TLS.Ephemeral = true
			cfg.Security.PostQuantum.Mode = mode
			configure := benchmarkOrigin(b, &cfg, mode)
			c, _ := connectMultiLaneFixture(b, f, cfg, configure)
			var reconnect, firstByte time.Duration
			for b.Loop() {
				start := time.Now()
				if err := c.reconnect(); err != nil {
					b.Fatal(err)
				}
				reconnect += time.Since(start)
				conn, err := net.DialTimeout("tcp", c.LocalAddresses[0], 5*time.Second)
				if err != nil {
					b.Fatal(err)
				}
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, err = conn.Write([]byte{1})
				var response [1]byte
				if err == nil {
					_, err = io.ReadFull(conn, response[:])
				}
				firstByte += time.Since(start)
				conn.Close()
				if err != nil || response[0] != 1 {
					b.Fatal("replacement tunnel did not echo the probe", err)
				}
			}
			b.ReportMetric(float64(reconnect.Microseconds())/float64(b.N), "us/reconnect")
			b.ReportMetric(float64(firstByte.Microseconds())/float64(b.N), "us/first-byte")
		})
	}
}

func benchmarkOrigin(b *testing.B, cfg *server.Config, mode string) func(*Options) {
	b.Helper()
	pin := ""
	if mode == "required" {
		cfg.TLS.OriginKeyFile = filepath.Join(b.TempDir(), "origin.key")
		var err error
		pin, err = server.GenerateOriginIdentity(cfg.TLS.OriginKeyFile)
		if err != nil {
			b.Fatal(err)
		}
		cfg.TLS.OriginCertFile = cfg.TLS.OriginKeyFile + ".crt"
	}
	return func(o *Options) { o.PostQuantumMode, o.OriginPin = mode, pin }
}
