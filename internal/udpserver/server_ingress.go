// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// ==============================================================================

package udpserver

import (
	"errors"
	"fmt"
	"strings"
	"time"

	DnsParser "smko-go/internal/dnsparser"
	domainMatcher "smko-go/internal/domainmatcher"
	Enums "smko-go/internal/enums"
	VpnProto "smko-go/internal/vpnproto"
)

func (s *Server) handlePacket(packet []byte) []byte {
	return s.handlePacketFrom(packet, "")
}

func (s *Server) handlePacketFrom(packet []byte, srcAddr string) []byte {
	parsed, err := DnsParser.ParseDNSRequestLite(packet)
	if err != nil {
		if errors.Is(err, DnsParser.ErrNotDNSRequest) || errors.Is(err, DnsParser.ErrPacketTooShort) {
			return nil
		}

		return s.buildNoDataResponseLogged(packet, "request-parse-failed")
	}

	if !parsed.HasQuestion {
		return s.buildNoDataResponseLogged(packet, "request-has-no-question")
	}

	decision := s.domainMatcher.Match(parsed)
	switch decision.Action {
	case domainMatcher.ActionProcess:
		response := s.handleTunnelCandidateFrom(packet, parsed, decision, srcAddr)
		if response != nil {
			return response
		}

		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-process-failed")
	case domainMatcher.ActionFormatError:
		return s.buildFormatErrorResponseLiteLogged(packet, parsed, decision.Reason)
	case domainMatcher.ActionNoData:
		if decision.Reason == "unauthorized-domain" {
			return s.buildNameErrorResponseLiteLogged(packet, parsed, decision.Reason)
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, decision.Reason)
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-unknown-action")
	}
}

func (s *Server) handleTunnelCandidate(packet []byte, parsed DnsParser.LitePacket, decision domainMatcher.Decision) []byte {
	return s.handleTunnelCandidateFrom(packet, parsed, decision, "")
}

func (s *Server) handleTunnelCandidateFrom(packet []byte, parsed DnsParser.LitePacket, decision domainMatcher.Decision, srcAddr string) []byte {
	s.ensureV31ConfigLogged()
	// ۱. استخراج دامنه پایه برای جستجو در users.json
	var baseDomain string
	for _, d := range s.cfg.Domain {
		if decision.RequestName == d || strings.HasSuffix(decision.RequestName, "."+d) {
			baseDomain = d
			break
		}
	}

	// Route live SMKO v3.1 wire frames (Base32hex jittered labels + S3 header +
	// ChaCha20-Poly1305 AEAD + multi-record NULL/TXT/CNAME/MX/SRV/AAAA/A + DRAIN_MORE)
	// through the real LiveWireServer engine before falling back to legacy VpnProto.
	if resp, handled := s.tryHandleLiveV3Packet(packet, baseDomain, srcAddr); handled {
		return resp
	}

	// Use per-domain user codec when configured in users.json; otherwise use
	// the single-key universal AEAD decoder (methods 6, 5, 3, 4) or primary codec.
	userCodec := s.configManager.GetCodec(baseDomain)
	var (
		vpnPacket     VpnProto.Packet
		matchedMethod int
		triedMethods  []int
		err           error
	)
	if userCodec != nil {
		matchedMethod = userCodec.Method()
		triedMethods = []int{matchedMethod}
		vpnPacket, err = VpnProto.ParseInflatedFromLabels(decision.Labels, userCodec)
	} else {
		if s.configManager.HasRoutes() {
			if s.log != nil {
				s.log.Debugf("Drop: no route found in users config for base domain: %s", baseDomain)
			}
			return s.buildNoDataResponseLiteLogged(packet, parsed, "unauthorized-user-tunnel")
		}
		if s.universalCodec != nil && s.universalCodec.Enabled() {
			preferred := int(s.lastMatchedMethod.Load())
			var raw []byte
			raw, matchedMethod, triedMethods, err = s.universalCodec.DecodeStringAndDecryptAny(decision.Labels, preferred)
			if err == nil {
				vpnPacket, err = VpnProto.ParseInflated(raw)
			}
		} else {
			matchedMethod = s.codec.Method()
			triedMethods = []int{matchedMethod}
			vpnPacket, err = VpnProto.ParseInflatedFromLabels(decision.Labels, s.codec)
		}
	}

	if err != nil {
		if s.log != nil {
			src := srcAddr
			if src == "" {
				src = "unknown"
			}
			logKey := src + "|" + baseDomain
			if s.decryptFailLog.allow(logKey, time.Now(), 5*time.Second) {
				s.log.Warnf("🚨 DECRYPT_FAIL src=%s domain=%s tried=%v err=%v", src, baseDomain, triedMethods, err)
			}
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-parse-failed")
	}

	if matchedMethod >= 3 && matchedMethod <= 6 {
		s.lastMatchedMethod.Store(int32(matchedMethod))
		if vpnPacket.SessionID != 0 {
			s.sessions.SetCryptoMethod(vpnPacket.SessionID, matchedMethod)
		}
	}

	if s.log != nil {
		s.log.Debugf("✅ DECRYPTION SUCCESS! Domain: %s | Method: %d | PacketType: %d", baseDomain, matchedMethod, vpnPacket.PacketType)
	}

	if vpnPacket.PacketType == Enums.PACKET_SESSION_CLOSE {
		s.handleSessionCloseNotice(vpnPacket, time.Now())
		return s.buildNoDataResponseLiteLogged(packet, parsed, "session-close-notice")
	}

	if !isPreSessionRequestType(vpnPacket.PacketType) {
		validation := s.validatePostSessionPacket(packet, decision.RequestName, vpnPacket)
		if !validation.ok {
			return validation.response
		}

		if !s.handlePostSessionPacket(vpnPacket, validation.record) {
			return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("post-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
		}

		return s.serveQueuedOrPong(packet, decision.RequestName, validation.record, time.Now())
	}

	switch vpnPacket.PacketType {
	case Enums.PACKET_MTU_UP_REQ:
		return s.handleMTUUpRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_MTU_DOWN_REQ:
		return s.handleMTUDownRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_SESSION_INIT:
		response := s.handleSessionInitRequestWithMethod(packet, decision, vpnPacket, matchedMethod)
		// 👈 بررسی خطای احتمالی در مرحله ساخت سشن
		if response == nil && s.log != nil {
			s.log.Debugf("🚨 SESSION INIT FAILED for Domain: %s", baseDomain)
		}
		return response
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("pre-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
	}
}