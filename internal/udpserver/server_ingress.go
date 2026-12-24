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
		response := s.handleTunnelCandidate(packet, parsed, decision)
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
	// ۱. استخراج دامنه پایه برای جستجو در users.json
	var baseDomain string
	for _, d := range s.cfg.Domain {
		if decision.RequestName == d || strings.HasSuffix(decision.RequestName, "."+d) {
			baseDomain = d
			break
		}
	}

	// Use per-domain user codec when configured in users.json; otherwise fall back to server codec.
	userCodec := s.configManager.GetCodec(baseDomain)
	if userCodec == nil {
		if s.configManager.HasRoutes() {
			if s.log != nil {
				s.log.Debugf("Drop: no route found in users config for base domain: %s", baseDomain)
			}
			return s.buildNoDataResponseLiteLogged(packet, parsed, "unauthorized-user-tunnel")
		}
		userCodec = s.codec
	}

	// ۳. بازگشایی پکت با کلید اختصاصی
	vpnPacket, err := VpnProto.ParseInflatedFromLabels(decision.Labels, userCodec)
	
	// 👈 این بلوک جدید به ما دقیقاً میگه مشکل چیه!
	if err != nil {
		if s.log != nil {
			s.log.Debugf("🚨 DECRYPTION FAILED! Domain: %s | Error: %v", baseDomain, err)
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-parse-failed")
	}

	if s.log != nil {
		s.log.Debugf("✅ DECRYPTION SUCCESS! Domain: %s | PacketType: %d", baseDomain, vpnPacket.PacketType)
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
		response := s.handleSessionInitRequest(packet, decision, vpnPacket)
		// 👈 بررسی خطای احتمالی در مرحله ساخت سشن
		if response == nil && s.log != nil {
			s.log.Debugf("🚨 SESSION INIT FAILED for Domain: %s", baseDomain)
		}
		return response
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("pre-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
	}
}