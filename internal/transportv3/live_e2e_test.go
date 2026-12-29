// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func newTestAEAD(key []byte) (AEADCipher, error) {
	return chacha20poly1305.New(key)
}

func randomHexSecret64(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func startLiveUDPServer(t *testing.T, srv *LiveWireServer, domain string) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			resp, handled, hErr := srv.HandleDNSQuery(buf[:n], domain)
			if hErr != nil {
				continue
			}
			if handled && resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	stop := func() {
		_ = pc.Close()
		<-done
	}
	return pc.LocalAddr().String(), stop
}

func TestLiveUDPE2E_64KB_TXT_NULL_AAAA(t *testing.T) {
	const domain = "t.smko-test.local"
	const payloadSize = 64*1024 + 321 // > 64 KB, non-aligned tail

	masterKey, err := DeriveMasterKeyFromSecret(randomHexSecret64(t))
	if err != nil {
		t.Fatalf("DeriveMasterKeyFromSecret: %v", err)
	}

	payload := make([]byte, payloadSize)
	for i := range payload {
		// Mix compressible runs with varied bytes to exercise entropy guard + LZ codec.
		if (i/128)%2 == 0 {
			payload[i] = byte((i / 4) % 16)
		} else {
			payload[i] = byte((i*37 + 13) & 0xFF)
		}
	}

	for _, rt := range []RecordType{RecordTypeNULL, RecordTypeTXT, RecordTypeAAAA} {
		t.Run("record_"+string(rt), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Mode = ModeV3
			cfg.Domain = domain
			cfg.Tuning.RecordType = rt
			cfg.Tuning.EDNSBufferSize = 1232
			cfg.Tuning.FECMode = FECAuto

			srv, err := NewLiveWireServer(cfg, masterKey, newTestAEAD)
			if err != nil {
				t.Fatalf("NewLiveWireServer: %v", err)
			}

			var rxMu sync.Mutex
			var serverGot []byte
			srv.SetDataHandler(func(token uint32, streamID uint64, data []byte) {
				rxMu.Lock()
				serverGot = append(serverGot, data...)
				rxMu.Unlock()
			})
			srv.EchoMode = true

			addr, stop := startLiveUDPServer(t, srv, domain)
			defer stop()

			cliCfg := cfg
			cliCfg.Resolvers = []string{addr}
			cli, err := NewLiveWireClient(cliCfg, masterKey, newTestAEAD)
			if err != nil {
				t.Fatalf("NewLiveWireClient: %v", err)
			}

			if err := cli.Handshake(2 * time.Second); err != nil {
				t.Fatalf("Handshake failed for %s: %v", rt, err)
			}
			if cli.Token == 0 {
				t.Fatalf("expected non-zero session token")
			}

			deliveries, err := cli.SendStream(7, payload, 2*time.Second)
			if err != nil {
				t.Fatalf("SendStream(%s): %v", rt, err)
			}

			rxMu.Lock()
			gotUp := make([]byte, len(serverGot))
			copy(gotUp, serverGot)
			rxMu.Unlock()

			if !bytes.Equal(gotUp, payload) {
				t.Fatalf("[%s] uplink mismatch: got %d bytes, want %d bytes", rt, len(gotUp), len(payload))
			}

			// Collect echoed downstream bytes (drain any remaining frames).
			var gotDown []byte
			for _, d := range deliveries {
				gotDown = append(gotDown, d.Data...)
			}
			for i := 0; len(gotDown) < len(payload) && i < 2048; i++ {
				ack, sack := cli.Session.Receiver.AckState()
				poll := &Frame{Flags: FlagAckOnly, Ack: ack, SACK: sack, HasAck: true}
				d, dm, _, pErr := cli.ExchangeOnce(addr, []*Frame{poll}, 2*time.Second)
				if pErr != nil {
					t.Fatalf("[%s] downstream poll err: %v", rt, pErr)
				}
				for _, item := range d {
					gotDown = append(gotDown, item.Data...)
				}
				if !dm && len(d) == 0 && len(gotDown) >= len(payload) {
					break
				}
			}

			if !bytes.Equal(gotDown, payload) {
				t.Fatalf("[%s] downlink mismatch: got %d bytes, want %d bytes", rt, len(gotDown), len(payload))
			}
			if srv.PacketsIn.Load() == 0 || srv.PacketsOut.Load() == 0 {
				t.Fatalf("[%s] expected live wire packet counters > 0", rt)
			}
			t.Logf("[%s] PASS: %d bytes round-tripped (in=%d out=%d decryptFail=%d)",
				rt, len(payload), srv.PacketsIn.Load(), srv.PacketsOut.Load(), srv.DecryptFailures.Load())
		})
	}
}

func TestLiveUDPE2E_AllSevenRecordTypes(t *testing.T) {
	const domain = "t.smko-all.local"
	sample := []byte("SMKO-v3.1-live-wire-AEAD-multi-record-check-1234567890")

	q, err := BuildLiveDNSQuery(0x1234, "q0001.abcd."+domain, RecordTypeToDNSType(RecordTypeTXT), 1232)
	if err != nil {
		t.Fatalf("BuildLiveDNSQuery: %v", err)
	}

	for _, rt := range DefaultRecordTypeFallbackOrder {
		rrs, err := EncodePayloadAsRecords(rt, sample, domain)
		if err != nil {
			t.Fatalf("EncodePayloadAsRecords(%s): %v", rt, err)
		}
		resp, err := BuildLiveDNSResponse(q, rrs)
		if err != nil {
			t.Fatalf("BuildLiveDNSResponse(%s): %v", rt, err)
		}
		txID, decodedRRs, _, err := ParseLiveDNSResponse(resp)
		if err != nil {
			t.Fatalf("ParseLiveDNSResponse(%s): %v", rt, err)
		}
		if txID != 0x1234 {
			t.Fatalf("[%s] txID mismatch: %x", rt, txID)
		}
		// Reverse RRs for indexed types to verify order-independent reassembly.
		if len(decodedRRs) > 1 && (rt == RecordTypeMX || rt == RecordTypeSRV || rt == RecordTypeAAAA || rt == RecordTypeA) {
			for i, j := 0, len(decodedRRs)-1; i < j; i, j = i+1, j-1 {
				decodedRRs[i], decodedRRs[j] = decodedRRs[j], decodedRRs[i]
			}
		}
		got, err := DecodePayloadFromRecords(rt, decodedRRs, domain)
		if err != nil {
			t.Fatalf("DecodePayloadFromRecords(%s): %v", rt, err)
		}
		if !bytes.Equal(got, sample) {
			t.Fatalf("[%s] mismatch: got %q want %q", rt, got, sample)
		}
	}
}

func TestLiveUDPE2E_FEC_And_ARQ_UnderDrops(t *testing.T) {
	const domain = "t.smko-fec.local"
	masterKey, err := DeriveMasterKeyFromSecret(randomHexSecret64(t))
	if err != nil {
		t.Fatalf("DeriveMasterKeyFromSecret: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Mode = ModeV3
	cfg.Domain = domain
	cfg.Tuning.RecordType = RecordTypeNULL
	cfg.Tuning.FECMode = FECAlways
	cfg.Tuning.FECRatio = 4

	srv, err := NewLiveWireServer(cfg, masterKey, newTestAEAD)
	if err != nil {
		t.Fatalf("NewLiveWireServer: %v", err)
	}
	var rxMu sync.Mutex
	var serverGot []byte
	srv.SetDataHandler(func(token uint32, streamID uint64, data []byte) {
		rxMu.Lock()
		serverGot = append(serverGot, data...)
		rxMu.Unlock()
	})
	realAddr, stopReal := startLiveUDPServer(t, srv, domain)
	defer stopReal()

	// Test direct FEC parity frame recovery across live wire server.
	cliCfg := cfg
	cliCfg.Resolvers = []string{realAddr}
	cli, err := NewLiveWireClient(cliCfg, masterKey, newTestAEAD)
	if err != nil {
		t.Fatalf("NewLiveWireClient: %v", err)
	}
	if err := cli.Handshake(2 * time.Second); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	// Build 4 equal-length DATA frames + 1 XOR parity frame, drop frame #2, send #0, #1, #3, parity.
	chunks := [][]byte{
		bytes.Repeat([]byte("AAAA"), 16),
		bytes.Repeat([]byte("BBBB"), 16),
		bytes.Repeat([]byte("CCCC"), 16), // intentionally dropped!
		bytes.Repeat([]byte("DDDD"), 16),
	}
	var dataFrames []*Frame
	var parity *Frame
	for _, ch := range chunks {
		f, p := cli.Session.PrepareDataFrame(1, ch, false)
		dataFrames = append(dataFrames, f)
		if p != nil {
			parity = p
		}
	}
	if parity == nil {
		t.Fatalf("expected FEC parity frame after 4 DATA frames")
	}
	// Send #0, #1, #3 (skip #2).
	for _, idx := range []int{0, 1, 3} {
		if _, _, _, err := cli.ExchangeOnce(realAddr, []*Frame{dataFrames[idx]}, 2*time.Second); err != nil {
			t.Fatalf("send data frame %d: %v", idx, err)
		}
	}
	// Send XOR parity frame -> server must reconstruct dropped frame #2 immediately!
	if _, _, _, err := cli.ExchangeOnce(realAddr, []*Frame{parity}, 2*time.Second); err != nil {
		t.Fatalf("send parity frame: %v", err)
	}

	if srv.FECRecovered.Load() != 1 {
		t.Fatalf("expected 1 FEC-recovered frame, got %d", srv.FECRecovered.Load())
	}
	want := bytes.Join(chunks, nil)
	rxMu.Lock()
	got := append([]byte(nil), serverGot...)
	rxMu.Unlock()
	if !bytes.Equal(got, want) {
		t.Fatalf("FEC recovered payload mismatch: got %dB want %dB", len(got), len(want))
	}
}

func TestLiveUDPE2E_StripeParallelMultiResolver(t *testing.T) {
	const domain = "t.smko-stripe.local"
	masterKey, err := DeriveMasterKeyFromSecret(randomHexSecret64(t))
	if err != nil {
		t.Fatalf("DeriveMasterKeyFromSecret: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Mode = ModeV3
	cfg.Domain = domain
	cfg.Tuning.RecordType = RecordTypeTXT
	cfg.Tuning.ResolverStrategy = StrategyStripeParallel
	cfg.Tuning.EDNSBufferSize = 1232

	srv, err := NewLiveWireServer(cfg, masterKey, newTestAEAD)
	if err != nil {
		t.Fatalf("NewLiveWireServer: %v", err)
	}
	var rxMu sync.Mutex
	var serverGot []byte
	srv.SetDataHandler(func(token uint32, streamID uint64, data []byte) {
		rxMu.Lock()
		serverGot = append(serverGot, data...)
		rxMu.Unlock()
	})
	realAddr, stopReal := startLiveUDPServer(t, srv, domain)
	defer stopReal()

	// Spin up 3 distinct local UDP resolver forwarder sockets to verify real striping.
	const numResolvers = 3
	resolverAddrs := make([]string, numResolvers)
	hits := make([]atomic.Uint64, numResolvers)
	stops := make([]func(), numResolvers)
	for i := 0; i < numResolvers; i++ {
		idx := i
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket resolver %d: %v", i, err)
		}
		realUDP, err := net.ResolveUDPAddr("udp", realAddr)
		if err != nil {
			t.Fatalf("ResolveUDPAddr: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 4096)
			for {
				n, src, rErr := pc.ReadFrom(buf)
				if rErr != nil {
					return
				}
				hits[idx].Add(1)
				up, dErr := net.DialUDP("udp", nil, realUDP)
				if dErr != nil {
					continue
				}
				_ = up.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = up.Write(buf[:n])
				rn, _ := up.Read(buf)
				_ = up.Close()
				if rn > 0 {
					_, _ = pc.WriteTo(buf[:rn], src)
				}
			}
		}()
		resolverAddrs[i] = pc.LocalAddr().String()
		stops[i] = func() {
			_ = pc.Close()
			<-done
		}
	}
	defer func() {
		for _, s := range stops {
			s()
		}
	}()

	cliCfg := cfg
	cliCfg.Resolvers = resolverAddrs
	cli, err := NewLiveWireClient(cliCfg, masterKey, newTestAEAD)
	if err != nil {
		t.Fatalf("NewLiveWireClient: %v", err)
	}
	if err := cli.Handshake(2 * time.Second); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	payload := make([]byte, 64*1024)
	for i := range payload {
		payload[i] = byte((i*19 + 7) & 0xFF)
	}
	if _, err := cli.SendStream(3, payload, 2*time.Second); err != nil {
		t.Fatalf("SendStream stripe_parallel: %v", err)
	}

	rxMu.Lock()
	got := append([]byte(nil), serverGot...)
	rxMu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatalf("stripe_parallel mismatch: got %dB want %dB", len(got), len(payload))
	}

	used := 0
	for i := 0; i < numResolvers; i++ {
		if hits[i].Load() > 0 {
			used++
		}
	}
	if used < 2 {
		t.Fatalf("expected traffic striped across >=2 resolvers, used=%d", used)
	}
	t.Logf("stripe_parallel hits: r0=%d r1=%d r2=%d", hits[0].Load(), hits[1].Load(), hits[2].Load())
}

func TestLiveUDPE2E_LegacyFallbackCoexistence(t *testing.T) {
	const domain = "t.smko-legacy.local"
	masterKey, err := DeriveMasterKeyFromSecret(randomHexSecret64(t))
	if err != nil {
		t.Fatalf("DeriveMasterKeyFromSecret: %v", err)
	}
	srv, err := NewLiveWireServer(DefaultConfig(), masterKey, newTestAEAD)
	if err != nil {
		t.Fatalf("NewLiveWireServer: %v", err)
	}
	// A non-v3 legacy DNS query must return handled=false without error.
	legacyQ, err := BuildLiveDNSQuery(0x4321, "legacybase32payload."+domain, RecordTypeToDNSType(RecordTypeTXT), 1232)
	if err != nil {
		t.Fatalf("BuildLiveDNSQuery: %v", err)
	}
	resp, handled, err := srv.HandleDNSQuery(legacyQ, domain)
	if err != nil || handled || resp != nil {
		t.Fatalf("expected legacy query fallthrough (nil, false, nil), got (%v, %v, %v)", resp != nil, handled, err)
	}
}
