// Package tlspolicy specifies the key exchanges offered on ntwire TLS hops.
package tlspolicy

import "crypto/tls"

// HybridGroups returns a fresh allowlist. Go chooses the negotiated group and
// applies any additional restrictions imposed by the active crypto module.
func HybridGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

func Groups() []tls.CurveID {
	return append(HybridGroups(), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)
}

// ForMode selects groups for a TLS 1.3 control link. Disabled restores the
// Go toolchain's default group policy.
func ForMode(mode string) []tls.CurveID {
	switch mode {
	case "required":
		return HybridGroups()
	case "disabled":
		return nil
	default:
		return Groups()
	}
}
