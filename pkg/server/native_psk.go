package server

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

func (p *NativeWireGuardPeer) loadPresharedKey(baseDir string) error {
	if p.PresharedKeyFile == "" {
		if p.PresharedKey != nil && !p.PresharedKey.Valid() {
			return errors.New("invalid preshared_key")
		}
		return nil
	}
	if p.PresharedKey != nil {
		return errors.New("choose one of preshared_key and preshared_key_file")
	}
	path := p.PresharedKeyFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 47))
	defer clear(raw)
	if err != nil {
		return err
	}
	var k wgnet.PresharedKey
	if err := k.UnmarshalText(bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))); err != nil {
		return err
	}
	p.fileKey = &k
	return nil
}

func (p NativeWireGuardPeer) psk() (*wgnet.PresharedKey, error) {
	if p.PresharedKeyFile != "" {
		if p.PresharedKey != nil || !p.fileKey.Valid() {
			return nil, errors.New("native WireGuard preshared key file was not validated")
		}
		return p.fileKey, nil
	}
	if p.PresharedKey != nil && !p.PresharedKey.Valid() {
		return nil, errors.New("invalid native WireGuard preshared key")
	}
	return p.PresharedKey, nil
}
