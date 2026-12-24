package smko

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestQueryNameRFC1035AndCaseRandomization(t *testing.T) {
	domain := "t.smko.example.com"
	maxBytes := MaxQueryPayloadBytes(domain)
	if maxBytes < 80 {
		t.Fatalf("expected reasonable max payload bytes, got %d", maxBytes)
	}

	payload := make([]byte, maxBytes)
	// Include bytes that would encode words like "api", "cdn", "v1" in base32
	copy(payload, []byte("api.cdn.v1.v2.www.dns.google.cloudflare-smko-test"))
	if _, err := rand.Read(payload[48:]); err != nil {
		t.Fatal(err)
	}

	qname, err := EncodeQueryName(payload, domain)
	if err != nil {
		t.Fatalf("EncodeQueryName failed: %v", err)
	}
	if len(qname) > MaxDNSNameLen {
		t.Fatalf("encoded name exceeds RFC 1035 limit: %d > %d", len(qname), MaxDNSNameLen)
	}
	for _, lbl := range strings.Split(qname, ".") {
		if len(lbl) == 0 || len(lbl) > MaxDNSLabelLen {
			t.Fatalf("invalid label len %d in %q", len(lbl), qname)
		}
	}

	// Non-destructive 0x20 case randomization MUST decode back identically.
	randomized := RandomizeDNSCase(qname)
	decoded, err := DecodeQueryName(randomized, domain)
	if err != nil {
		t.Fatalf("DecodeQueryName failed: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded payload mismatch after case randomization")
	}
}

func TestMultiRRShuffleResilience(t *testing.T) {
	for _, rrSize := range []int{4, 16} {
		payload := make([]byte, 197)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		chunks, err := EncodeMultiRR(payload, rrSize)
		if err != nil {
			t.Fatalf("EncodeMultiRR(rrSize=%d): %v", rrSize, err)
		}
		// Reverse + shuffle to simulate aggressive DNS round-robin reordering.
		for i := len(chunks) - 1; i > 0; i-- {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			j := int(n.Int64())
			chunks[i], chunks[j] = chunks[j], chunks[i]
		}
		got, err := DecodeMultiRR(chunks)
		if err != nil {
			t.Fatalf("DecodeMultiRR(rrSize=%d): %v", rrSize, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("shuffled multi-RR mismatch for rrSize=%d", rrSize)
		}
	}
}

func TestBatchPackUnpack(t *testing.T) {
	items := [][]byte{
		[]byte("alpha"),
		[]byte("beta-packet-payload"),
		{},
		[]byte("gamma"),
	}
	packed := PackBatch(items)
	got, err := UnpackBatch(packed)
	if err != nil {
		t.Fatalf("UnpackBatch: %v", err)
	}
	if len(got) != len(items) {
		t.Fatalf("len mismatch: got %d want %d", len(got), len(items))
	}
	for i := range items {
		if !bytes.Equal(got[i], items[i]) {
			t.Fatalf("item %d mismatch", i)
		}
	}
}

func TestCryptoTamperAndReplayRejection(t *testing.T) {
	cKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cSecret, _ := ComputeSharedSecret(cKP.Private, sKP.Public)
	sSecret, _ := ComputeSharedSecret(sKP.Private, cKP.Public)
	salt := []byte("0123456789abcdef0123456789abcdef")
	psk := []byte("smko-test-psk")

	clientCipher, err := DeriveSessionCipher(cSecret, psk, salt, false)
	if err != nil {
		t.Fatal(err)
	}
	serverCipher, err := DeriveSessionCipher(sSecret, psk, salt, true)
	if err != nil {
		t.Fatal(err)
	}

	aad := []byte{0x01, 0x02, 0x03, 0x04}
	msg := []byte("secret SMKO payload")
	sealed, err := clientCipher.Seal(msg, aad)
	if err != nil {
		t.Fatal(err)
	}

	// Valid decrypt
	plain, err := serverCipher.Open(sealed, aad)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatalf("Open failed: %v", err)
	}

	// Replay MUST be rejected
	if _, err := serverCipher.Open(sealed, aad); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Tampered ciphertext MUST be rejected with ErrAuthFailed
	sealed2, _ := clientCipher.Seal([]byte("tamper-check"), aad)
	tampered := append([]byte(nil), sealed2...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := serverCipher.Open(tampered, aad); err != ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on tamper, got %v", err)
	}
	// Original untampered sealed2 must STILL be accepted (tamper must not poison window!)
	if _, err := serverCipher.Open(sealed2, aad); err != nil {
		t.Fatalf("valid packet rejected after tampered attempt: %v", err)
	}
}

func TestARQSelectiveAckAndFastRetransmit(t *testing.T) {
	rtt := NewRTTEstimator(20*time.Millisecond, 500*time.Millisecond, 80*time.Millisecond)
	sender := NewARQWindow(rtt)
	receiver := NewARQWindow(nil)

	now := time.Now()
	s1 := sender.QueueSend([]byte("p1"), now)
	s2 := sender.QueueSend([]byte("p2"), now)
	s3 := sender.QueueSend([]byte("p3"), now)

	// Deliver p1, drop p2, deliver p3 -> receiver advertises cumAck=1, sack bit 1 set (seq 3).
	d1, ack1, sack1 := receiver.Receive(s1, []byte("p1"))
	if len(d1) != 1 || ack1 != 1 || sack1 != 0 {
		t.Fatalf("unexpected after p1: d=%d ack=%d sack=%x", len(d1), ack1, sack1)
	}
	d3, ack3, sack3 := receiver.Receive(s3, []byte("p3"))
	if len(d3) != 0 || ack3 != 1 || sack3 != 1<<1 {
		t.Fatalf("unexpected after p3: d=%d ack=%d sack=%x", len(d3), ack3, sack3)
	}

	// ProcessAck clears s1 and s3, leaving only s2 in flight.
	sender.ProcessAck(ack3, sack3, now.Add(25*time.Millisecond))
	if sender.InFlightCount() != 1 {
		t.Fatalf("expected 1 in-flight (seq 2), got %d", sender.InFlightCount())
	}

	// Three dup ACKs trigger fast retransmit of s2.
	sender.ProcessAck(1, sack3, now.Add(30*time.Millisecond))
	sender.ProcessAck(1, sack3, now.Add(35*time.Millisecond))
	retx := sender.ProcessAck(1, sack3, now.Add(40*time.Millisecond))
	if len(retx) != 1 || retx[0] != s2 {
		t.Fatalf("expected fast retransmit of seq %d, got %v", s2, retx)
	}

	// Delivering s2 flushes both p2 and buffered p3 in order.
	d2, ack2, _ := receiver.Receive(s2, []byte("p2"))
	if len(d2) != 2 || string(d2[0]) != "p2" || string(d2[1]) != "p3" || ack2 != 3 {
		t.Fatalf("unexpected flush after p2: len=%d ack=%d", len(d2), ack2)
	}
}

func TestLoopbackHandshakeLargePayloadAndReplayReject(t *testing.T) {
	psk := []byte("smko-loopback-integration-key")
	srv, err := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Domain:     "t.smko.local",
		PSK:        psk,
		OnData: func(_ uint32, payload []byte) []byte {
			// Echo back reversed check header + length
			out := make([]byte, len(payload))
			copy(out, payload)
			return out
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	cli, err := Dial(srv.Addr().String(), psk, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cli.Close()

	// Transfer 64 KiB across 64 chunks of 1024 bytes over live local UDP.
	const chunkSize = 1024
	const totalChunks = 64
	for i := 0; i < totalChunks; i++ {
		msg := make([]byte, chunkSize)
		binary.BigEndian.PutUint32(msg[0:4], uint32(i))
		if _, err := rand.Read(msg[4:]); err != nil {
			t.Fatal(err)
		}
		reply, err := cli.SendData(msg, 2*time.Second)
		if err != nil {
			t.Fatalf("chunk %d failed: %v", i, err)
		}
		if !bytes.Equal(reply, msg) {
			t.Fatalf("chunk %d echo mismatch", i)
		}
	}

	// Verify server rejects a direct replay of an already-seen sealed frame.
	f := Frame{Version: ProtocolVersion, Type: FramePing, SessionID: cli.ID, Seq: 99, Payload: []byte("ping")}
	wire := wrapSealed(cli.ID, cli.cipher, f.Marshal())
	if resp := srv.HandlePacket(wire); len(resp) == 0 {
		t.Fatalf("expected initial ping to succeed")
	}
	if resp := srv.HandlePacket(wire); len(resp) != 0 {
		t.Fatalf("expected replayed ping to be dropped silently, got %d bytes", len(resp))
	}
}
