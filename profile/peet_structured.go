package profile

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

func importStructuredECH(raw []byte) (extension, error) {
	var p struct {
		Name, Type, KDF, AEAD, Enc string
		ConfigID                   *uint8 `json:"config_id"`
		PayloadLength              uint16 `json:"payload_length"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return extension{}, err
	}
	if p.Type != "outer (0)" || p.ConfigID == nil {
		return extension{}, fmt.Errorf("expected outer ECH with config_id")
	}
	if key, err := hex.DecodeString(p.Enc); err != nil || len(key) != 32 {
		return extension{}, fmt.Errorf("invalid ECH encapsulated key")
	}
	kdf, err := parseNumericName(p.KDF)
	if err != nil {
		return extension{}, err
	}
	aead, err := parseNumericName(p.AEAD)
	if err != nil {
		return extension{}, err
	}
	return echShape(kdf, aead, p.PayloadLength)
}

func echShape(kdf, aead, length uint16) (extension, error) {
	if length <= 16 || length > 65000+16 {
		return extension{}, fmt.Errorf("invalid ECH payload length")
	}
	// A capture samples one handshake. BoringSSL's setup_ech_grease picks
	// a fresh size per handshake, and uTLS adds the 16-byte tag itself.
	e := extension{Type: "grease_ech", PayloadLengths: []uint16{128, 160, 192, 224}}
	if kdf != 1 || aead != 1 {
		e.ECHCipherSuites = []echCipherSuite{{KDFID: kdf, AEADID: aead}}
	}
	return e, nil
}

func importTrustAnchors(raw []byte, allowOpaque bool) (extension, error) {
	if !allowOpaque {
		return extension{}, fmt.Errorf("trust_anchors (51764) requires allowOpaque=true")
	}
	var p struct {
		Name    string
		Anchors []string `json:"trust_anchors"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return extension{}, err
	}
	if p.Anchors == nil {
		return extension{}, fmt.Errorf("expected trust_anchors array")
	}
	// Each relative OID has a one-byte length. The list has a two-byte length.
	data := []byte{0, 0}
	for _, oid := range p.Anchors {
		start := len(data)
		data = append(data, 0)
		for part := range strings.SplitSeq(oid, ".") {
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return extension{}, fmt.Errorf("invalid trust anchor component")
			}
			var buf [10]byte
			i := len(buf) - 1
			buf[i] = byte(n & 127)
			for n >>= 7; n != 0; n >>= 7 {
				i--
				buf[i] = byte(n) | 128
			}
			data = append(data, buf[i:]...)
			if len(data)-start-1 > 255 || len(data) > 65535 {
				return extension{}, fmt.Errorf("trust anchor or list too long")
			}
		}
		data[start] = byte(len(data) - start - 1)
	}
	binary.BigEndian.PutUint16(data, uint16(len(data)-2))
	id, payload := uint16(51764), hex.EncodeToString(data)
	return extension{Type: "raw", ID: &id, DataHex: &payload, AllowOpaque: true}, nil
}
