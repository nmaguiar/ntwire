package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/nmaguiar/ntwire/pkg/wgnet"
	qrcode "github.com/skip2/go-qrcode"
)

// ErrKeyedPeerProvisioning reports that a profile for a peer with a preshared key
// was requested without its matching private key or the actual server public key.
var ErrKeyedPeerProvisioning = errors.New("provisioning a keyed peer requires its matching private key and the actual server public key")

// WireGuardClientOptions holds optional parameters for generating an official WireGuard client configuration.
type WireGuardClientOptions struct {
	PeerName         string
	ClientPrivateKey string
	ServerPublicKey  string
	Endpoint         string
}

// WireGuardClientConfig represents the computed fields for an official WireGuard client configuration.
type WireGuardClientConfig struct {
	presharedKey          *wgnet.PresharedKey
	PeerName              string
	ClientPrivateKey      string
	ClientPublicKey       string
	ClientAddress         string
	ServerPublicKey       string
	ServerPublicKeySample bool
	// ServerKeyError explains why a configured server private key file could not
	// be used, when ServerPublicKeySample is set. It is nil if none is configured.
	ServerKeyError error
	// EndpointSample reports that Endpoint is a placeholder because the
	// configuration does not say which address clients reach.
	EndpointSample bool
	// PeerEnrolled reports that PeerName is an enabled native WireGuard peer.
	PeerEnrolled bool
	// ClientKeyMismatch reports that ClientPublicKey is not the public key
	// enrolled for PeerName, so the server will not accept this profile.
	ClientKeyMismatch   bool
	Endpoint            string
	AllowedIPs          string
	PersistentKeepalive int
	DNS                 string
}

// Conf returns the WireGuard INI configuration format (.conf).
func (c *WireGuardClientConfig) Conf() string {
	dnsLine := ""
	if c.DNS != "" {
		dnsLine = fmt.Sprintf("DNS = %s\n", c.DNS)
	}
	pskLine := ""
	if c.presharedKey != nil {
		pskLine = "PresharedKey = " + c.presharedKey.ProvisioningText() + "\n"
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
%s
[Peer]
PublicKey = %s
%sEndpoint = %s
AllowedIPs = %s
PersistentKeepalive = %d
`, c.ClientPrivateKey, c.ClientAddress, dnsLine, c.ServerPublicKey, pskLine, c.Endpoint, c.AllowedIPs, c.PersistentKeepalive)
}

// QRCodeText returns an ASCII/Unicode text representation of the QR code
// encoding the client .conf configuration, suitable for display in terminals.
func (c *WireGuardClientConfig) QRCodeText() (string, error) {
	qr, err := qrcode.New(c.Conf(), qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("generate QR code: %w", err)
	}
	return qr.ToSmallString(false), nil
}

// GenerateWireGuardClientConfig builds a WireGuard client configuration from a server Config.
func GenerateWireGuardClientConfig(c Config, opts WireGuardClientOptions) (*WireGuardClientConfig, error) {
	clientPriv, clientPub, err := deriveClientKey(opts.ClientPrivateKey)
	if err != nil {
		return nil, err
	}
	clientAddr, peerName, err := deriveClientAddress(c, opts.PeerName)
	if err != nil {
		return nil, err
	}
	serverPub, isSample, serverKeyErr, err := deriveServerPublicKey(c, opts.ServerPublicKey)
	if err != nil {
		return nil, err
	}
	var psk *wgnet.PresharedKey
	clientKeyMismatch := false
	for _, peer := range c.NativeWireGuard.Peers {
		if peer.Name != peerName {
			continue
		}
		clientKeyMismatch = clientPub != peer.PublicKey
		psk, err = peer.psk()
		if err != nil {
			return nil, err
		}
		if psk != nil && (isSample || clientKeyMismatch || !psk.Valid()) {
			return nil, ErrKeyedPeerProvisioning
		}
		break
	}
	endpoint, endpointSample := deriveEndpoint(c, opts.Endpoint)
	allowedIPs := c.Network.TunnelCIDR
	if allowedIPs == "" {
		allowedIPs = "100.64.0.0/16"
	}
	dns := ""
	if c.Network.DNS.IsEnabled() {
		if prefix, err := netip.ParsePrefix(allowedIPs); err == nil {
			dns = prefix.Addr().Next().String()
		}
	}
	return &WireGuardClientConfig{
		PeerName: peerName, presharedKey: psk,
		ClientPrivateKey:      clientPriv,
		ClientPublicKey:       clientPub,
		ClientAddress:         clientAddr,
		ServerPublicKey:       serverPub,
		ServerPublicKeySample: isSample,
		ServerKeyError:        serverKeyErr,
		EndpointSample:        endpointSample,
		PeerEnrolled:          c.NativeWireGuard.Enabled && len(c.NativeWireGuard.Peers) > 0,
		ClientKeyMismatch:     clientKeyMismatch,
		Endpoint:              endpoint,
		AllowedIPs:            allowedIPs,
		PersistentKeepalive:   25,
		DNS:                   dns,
	}, nil
}

// deriveEndpoint returns the endpoint and whether its host is a placeholder.
func deriveEndpoint(c Config, override string) (endpoint string, isSample bool) {
	if override != "" {
		return override, false
	}
	if c.Network.AdvertisedEndpoint != "" {
		return c.Network.AdvertisedEndpoint, false
	}
	if c.Relay.Enabled {
		port := "51821"
		relayHost := "relay.example.com"
		isSample = true
		if c.Relay.URL != "" {
			if u, err := url.Parse(c.Relay.URL); err == nil && u.Hostname() != "" {
				relayHost, isSample = u.Hostname(), false
			}
		} else if len(c.Relay.Endpoints) > 0 && c.Relay.Endpoints[0].URL != "" {
			if u, err := url.Parse(c.Relay.Endpoints[0].URL); err == nil && u.Hostname() != "" {
				relayHost, isSample = u.Hostname(), false
			}
		}
		if c.Relay.Name != "" {
			return fmt.Sprintf("%s.%s:%s", c.Relay.Name, relayHost, port), isSample
		}
		return fmt.Sprintf("%s:%s", relayHost, port), isSample
	}
	port := "51820"
	host := "vpn.example.com"
	if c.Listen.WireGuard != "" {
		h, p, err := net.SplitHostPort(c.Listen.WireGuard)
		if err == nil {
			if p != "" {
				port = p
			}
			if h != "" && h != "0.0.0.0" && h != "::" {
				host = h
			}
		}
	}
	if host == "vpn.example.com" && c.Listen.HTTPS != "" {
		h, _, err := net.SplitHostPort(c.Listen.HTTPS)
		if err == nil && h != "" && h != "0.0.0.0" && h != "::" {
			host = h
		}
	}
	return net.JoinHostPort(host, port), host == "vpn.example.com"
}

// deriveServerPublicKey returns the override or the public half of the configured
// private key file; if both are available they must match. Otherwise it returns a
// sample key, with keyErr set if a configured file could not be used.
func deriveServerPublicKey(c Config, override string) (pubKey string, isSample bool, keyErr, err error) {
	if override != "" {
		override, err = wgnet.CanonicalPublicKey(override)
		if err != nil {
			return "", false, nil, fmt.Errorf("invalid server public key: %w", err)
		}
	}
	if c.Network.WireGuardPrivateKeyFile != "" {
		b, readErr := os.ReadFile(c.Network.WireGuardPrivateKeyFile)
		if readErr != nil {
			keyErr = readErr
		} else if pk, deriveErr := wgnet.PublicKeyFromPrivate(strings.TrimSpace(string(b))); deriveErr != nil {
			keyErr = fmt.Errorf("%s: %w", c.Network.WireGuardPrivateKeyFile, deriveErr)
		} else if override != "" && override != pk {
			return "", false, nil, fmt.Errorf("server public key %s does not match network.wireguard_private_key_file (public key %s)", override, pk)
		} else {
			return pk, false, nil, nil
		}
	}
	if override != "" {
		return override, false, nil, nil
	}
	sampleKey, err := wgnet.GenerateKey()
	if err != nil {
		return "", false, nil, err
	}
	return sampleKey.Public, true, keyErr, nil
}

func deriveClientAddress(c Config, peerName string) (address string, name string, err error) {
	cidr := c.Network.TunnelCIDR
	if cidr == "" {
		cidr = "100.64.0.0/16"
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", "", fmt.Errorf("invalid network.tunnel_cidr %q: %w", cidr, err)
	}
	is6 := prefix.Addr().Is6()
	mask := "/32"
	if is6 {
		mask = "/128"
	}

	if c.NativeWireGuard.Enabled && len(c.NativeWireGuard.Peers) > 0 {
		if peerName != "" {
			for _, p := range c.NativeWireGuard.Peers {
				if p.Name == peerName {
					return p.TunnelIP + mask, p.Name, nil
				}
			}
			return "", "", fmt.Errorf("native WireGuard peer %q not found", peerName)
		}
		return c.NativeWireGuard.Peers[0].TunnelIP + mask, c.NativeWireGuard.Peers[0].Name, nil
	}

	serverIP := prefix.Addr().Next()
	clientIP := serverIP.Next()
	return clientIP.String() + mask, peerName, nil
}

func deriveClientKey(override string) (privKey string, pubKey string, err error) {
	if override != "" {
		pub, err := wgnet.PublicKeyFromPrivate(override)
		if err != nil {
			return "", "", fmt.Errorf("invalid client private key: %w", err)
		}
		return override, pub, nil
	}
	key, err := wgnet.GenerateKey()
	if err != nil {
		return "", "", err
	}
	return key.Private, key.Public, nil
}
