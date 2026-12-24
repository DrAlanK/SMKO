// ==============================================================================
// SMKO Hybrid DNS Transport
// RFC 1035-compliant Multi-RR (A/AAAA/CNAME/SRV) Record Codecs
// ==============================================================================

package dnsparser

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"smko-go/internal/smko"
)

var b32Encoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// EncodeRDataA packs payload bytes into sequence-tagged 4-byte IPv4 RDATA chunks.
// Sequence tagging prevents DNS round-robin reordering from corrupting payloads.
func EncodeRDataA(p []byte) ([][]byte, error) { return smko.EncodeMultiRR(p, 4) }

// DecodeRDataA reassembles sequence-tagged IPv4 RDATA chunks in order.
func DecodeRDataA(chunks [][]byte) ([]byte, error) { return smko.DecodeMultiRR(chunks) }

// EncodeRDataAAAA packs payload bytes into sequence-tagged 16-byte IPv6 RDATA chunks.
func EncodeRDataAAAA(p []byte) ([][]byte, error) { return smko.EncodeMultiRR(p, 16) }

// DecodeRDataAAAA reassembles sequence-tagged IPv6 RDATA chunks in order.
func DecodeRDataAAAA(chunks [][]byte) ([]byte, error) { return smko.DecodeMultiRR(chunks) }

func encodePayloadAsName(p []byte, baseDomain string) (string, error) {
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	if base == "" {
		return "", fmt.Errorf("smko: empty base domain")
	}
	encoded := b32Encoding.EncodeToString(p)
	var labels []string
	for len(encoded) > smko.MaxDNSLabelLen {
		labels = append(labels, encoded[:smko.MaxDNSLabelLen])
		encoded = encoded[smko.MaxDNSLabelLen:]
	}
	if len(encoded) > 0 {
		labels = append(labels, encoded)
	}
	labels = append(labels, base)
	fullDomain := strings.Join(labels, ".")
	if len(fullDomain) > smko.MaxDNSNameLen {
		return "", fmt.Errorf("smko: encoded dns name exceeds RFC 1035 limit (%d > %d)", len(fullDomain), smko.MaxDNSNameLen)
	}
	return fullDomain, nil
}

// EncodeRDataCNAME encodes payload bytes as an RFC 1035-compliant domain name string.
func EncodeRDataCNAME(p []byte, baseDomain string) (string, error) {
	return encodePayloadAsName(p, baseDomain)
}

// EncodeRDataSRV encodes payload bytes as valid RFC 1035 SRV wire RDATA:
// [priority:u16][weight:u16][port:u16][length-prefixed DNS target wire name].
func EncodeRDataSRV(p []byte, baseDomain string) ([]byte, error) {
	nameStr, err := encodePayloadAsName(p, baseDomain)
	if err != nil {
		return nil, err
	}
	wireName, err := encodeDNSNameStrict(nameStr)
	if err != nil {
		return nil, err
	}
	rdata := make([]byte, 6+len(wireName))
	binary.BigEndian.PutUint16(rdata[0:2], 0)   // priority
	binary.BigEndian.PutUint16(rdata[2:4], 1)   // weight
	binary.BigEndian.PutUint16(rdata[4:6], 443) // port
	copy(rdata[6:], wireName)
	return rdata, nil
}

func decodePayloadFromName(fullDomain string, baseDomain string) ([]byte, error) {
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	full := strings.Trim(strings.ToLower(fullDomain), ".")
	suffix := "." + base
	if base == "" || !strings.HasSuffix(full, suffix) {
		return nil, fmt.Errorf("domain mismatch")
	}
	encodedStr := strings.TrimSuffix(full, suffix)
	encodedStr = strings.ReplaceAll(encodedStr, ".", "")
	return b32Encoding.DecodeString(encodedStr)
}

// DecodeRDataCNAME extracts payload bytes from an uncompressed CNAME RDATA buffer.
func DecodeRDataCNAME(rdata []byte, baseDomain string) ([]byte, error) {
	name, _, err := parseNameUncompressed(rdata, 0)
	if err != nil {
		return nil, err
	}
	return decodePayloadFromName(name, baseDomain)
}

// DecodeRDataSRV extracts payload bytes from an uncompressed SRV RDATA buffer.
func DecodeRDataSRV(rdata []byte, baseDomain string) ([]byte, error) {
	if len(rdata) < 6 {
		return nil, io.ErrUnexpectedEOF
	}
	name, _, err := parseNameUncompressed(rdata, 6)
	if err != nil {
		return nil, err
	}
	return decodePayloadFromName(name, baseDomain)
}

func parseNameUncompressed(data []byte, offset int) (string, int, error) {
	var labels []string
	totalLen := 1
	for {
		if offset >= len(data) {
			return "", offset, ErrInvalidName
		}
		l := int(data[offset])
		if l == 0 {
			return strings.Join(labels, "."), offset + 1, nil
		}
		if l >= 192 || l > smko.MaxDNSLabelLen {
			return "", offset, ErrInvalidName
		}
		totalLen += l + 1
		if totalLen > smko.MaxDNSNameLen+2 {
			return "", offset, ErrInvalidName
		}
		offset++
		if offset+l > len(data) {
			return "", offset, ErrInvalidName
		}
		labels = append(labels, string(bytes.ToLower(data[offset:offset+l])))
		offset += l
	}
}