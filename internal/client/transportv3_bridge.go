// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
// ==============================================================================

package client

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	Enums "smko-go/internal/enums"
	transportv3 "smko-go/internal/transportv3"
	VpnProto "smko-go/internal/vpnproto"
)

var (
	v31ClientOnce   sync.Once
	v31ClientCfg    transportv3.Config
	v31LiveClientMu sync.Mutex
	v31LiveClients  = make(map[string]*transportv3.LiveWireClient)
)

func getClientV31Config() transportv3.Config {
	v31ClientOnce.Do(func() {
		v31ClientCfg = transportv3.ConfigFromEnv()
	})
	return v31ClientCfg
}

func resolveQTypeFromV31(rt string) uint16 {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "null":
		return Enums.DNS_RECORD_TYPE_NULL
	case "cname":
		return Enums.DNS_RECORD_TYPE_CNAME
	case "mx":
		return Enums.DNS_RECORD_TYPE_MX
	case "srv":
		return Enums.DNS_RECORD_TYPE_SRV
	case "aaaa":
		return Enums.DNS_RECORD_TYPE_AAAA
	case "a":
		return Enums.DNS_RECORD_TYPE_A
	case "txt", "auto", "":
		return Enums.DNS_RECORD_TYPE_TXT
	default:
		return Enums.DNS_RECORD_TYPE_TXT
	}
}

// activeV31QueryParams returns the active DNS qtype and EDNS0 UDP buffer size
// driven by SMKO Transport v3.1 config, keeping TXT/default as safe fallback.
func activeV31QueryParams(defaultEDNS uint16) (uint16, uint16) {
	cfg := getClientV31Config()
	qType := resolveQTypeFromV31(string(cfg.Tuning.RecordType))
	edns := uint16(cfg.Tuning.EDNSBufferSize)
	if edns < 512 || edns > 1400 {
		edns = defaultEDNS
	}
	return qType, edns
}

func clientV31Summary() string {
	cfg := getClientV31Config()
	return fmt.Sprintf("mode=%s profile=%s record=%s edns=%d strategy=%s fec=%s",
		cfg.Mode, cfg.Tuning.Profile, cfg.Tuning.RecordType, cfg.Tuning.EDNSBufferSize,
		cfg.Tuning.ResolverStrategy, cfg.Tuning.FECMode)
}

func (c *Client) getLiveV3Client(domain string) *transportv3.LiveWireClient {
	if c == nil || c.codec == nil {
		return nil
	}
	cfg := getClientV31Config()
	if cfg.Mode == transportv3.ModeLegacy {
		return nil
	}
	normDomain := strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	v31LiveClientMu.Lock()
	defer v31LiveClientMu.Unlock()
	if lc, ok := v31LiveClients[normDomain]; ok && lc != nil {
		return lc
	}
	masterKey := c.codec.DeriveV3MasterKey()
	if len(masterKey) != transportv3.RequiredAEADKeySize {
		return nil
	}
	cfg.Domain = normDomain
	if len(cfg.Resolvers) == 0 && c.balancer != nil {
		c.balancer.mu.RLock()
		for _, conn := range c.balancer.connections {
			if conn.ResolverLabel != "" {
				cfg.Resolvers = append(cfg.Resolvers, conn.ResolverLabel)
			}
		}
		c.balancer.mu.RUnlock()
	}
	lc, err := transportv3.NewLiveWireClient(
		cfg,
		masterKey,
		func(key []byte) (transportv3.AEADCipher, error) {
			return chacha20poly1305.New(key)
		},
	)
	if err != nil {
		if c.log != nil {
			c.log.Warnf("SMKO Transport v3.1 live wire client init failed: %v", err)
		}
		return nil
	}
	v31LiveClients[normDomain] = lc
	return lc
}

// selectLiveV3Resolver chooses the next healthy resolver address weighted by
// 1/RTT using ParallelStriper when v3.1 is active.
func (c *Client) selectLiveV3Resolver(domain string, now time.Time) string {
	lc := c.getLiveV3Client(domain)
	if lc == nil {
		return ""
	}
	cfg := getClientV31Config()
	targets := lc.Session.Striper.SelectTargets(now, cfg.Tuning.HedgeMode, false)
	if len(targets) == 0 {
		return ""
	}
	return targets[0]
}

// tryEncodeLiveV3Query encodes an outbound VpnProto packet as a real SMKO v3.1
// live wire DNS query (LabelCodec Base32hex jitter, S3 header, ChaCha20-Poly1305
// AEAD, multiplexed Frame with piggybacked ACK/SACK, adaptive compression, FEC).
// Used when TRANSPORT_MODE=v3; returns handled=false in legacy mode or when a
// pre-session legacy packet must fall through unchanged.
func (c *Client) tryEncodeLiveV3Query(domain string, options VpnProto.BuildOptions) ([]byte, bool, error) {
	cfg := getClientV31Config()
	if cfg.Mode != transportv3.ModeV3 {
		return nil, false, nil
	}
	lc := c.getLiveV3Client(domain)
	if lc == nil {
		return nil, false, nil
	}

	var frame *transportv3.Frame
	var parity *transportv3.Frame
	switch options.PacketType {
	case Enums.PACKET_SESSION_INIT:
		frame = &transportv3.Frame{Flags: transportv3.FlagHandshake, HasAck: true}
	case Enums.PACKET_SESSION_CLOSE:
		frame = &transportv3.Frame{Flags: transportv3.FlagClose, HasAck: true}
	case Enums.PACKET_PING:
		ack, sack := lc.Session.Receiver.AckState()
		frame = &transportv3.Frame{Flags: transportv3.FlagPing | transportv3.FlagAckOnly, Ack: ack, SACK: sack, HasAck: true}
	case Enums.PACKET_STREAM_DATA, Enums.PACKET_STREAM_RESEND:
		if len(options.Payload) > 0 && len(options.Payload) <= 110 {
			frame, parity = lc.Session.PrepareDataFrame(uint64(options.StreamID), options.Payload, false)
		}
	}
	if frame == nil {
		return nil, false, nil
	}
	frames := []*transportv3.Frame{frame}
	if parity != nil {
		frames = append(frames, parity)
	}
	pkt, _, err := lc.EncodeFramesToDNSQuery(frames)
	if err != nil {
		return nil, false, err
	}
	return pkt, true, nil
}

// recordLiveV3Exchange updates AIMDScheduler, ResolverPool, and MTUProbeState
// after a live UDP DNS query completes or times out.
func (c *Client) recordLiveV3Exchange(resolverLabel string, rtt time.Duration, respBytes int, ok bool) {
	cfg := getClientV31Config()
	if cfg.Mode == transportv3.ModeLegacy {
		return
	}
	v31LiveClientMu.Lock()
	var target *transportv3.LiveWireClient
	for _, lc := range v31LiveClients {
		target = lc
		break
	}
	v31LiveClientMu.Unlock()
	if target == nil {
		return
	}
	now := time.Now()
	if ok {
		target.Session.Scheduler.OnSuccess()
		target.Session.Resolvers.RecordSuccess(resolverLabel, rtt, respBytes, now)
		target.Session.MTU.OnSuccess(respBytes)
	} else {
		target.Session.Scheduler.OnFailure()
		target.Session.Resolvers.RecordTimeout(resolverLabel, now)
		target.Session.MTU.OnFailure(false)
	}
}
