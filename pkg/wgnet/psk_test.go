package wgnet

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPresharedKeyEncoding(t *testing.T) {
	p := GeneratePresharedKey()
	encoded := p.ProvisioningText()
	var q PresharedKey
	if err := q.UnmarshalText([]byte(encoded)); err != nil || q != *p {
		t.Fatal("PSK round trip failed")
	}
	for _, input := range []string{"", base64.StdEncoding.EncodeToString(make([]byte, 32)), encoded + "\n", encoded[1:], strings.Repeat("?", 44)} {
		if err := q.UnmarshalText([]byte(input)); err == nil {
			t.Fatal("accepted invalid PSK")
		}
	}
	b, err := json.Marshal(p)
	if err != nil || strings.Contains(string(b), encoded) || fmt.Sprintf("%#v", p) != "[redacted]" {
		t.Fatal("secret redaction failed")
	}
}
