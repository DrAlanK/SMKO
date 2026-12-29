// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
// ==============================================================================

package udpserver

import (
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	transportv3 "smko-go/internal/transportv3"
)

var (
	v31ServerOnce   sync.Once
	v31ServerCfg    transportv3.Config
	v31LiveServerMu sync.Mutex
	v31LiveServer   *transportv3.LiveWireServer
)

func (s *Server) ensureV31ConfigLogged() {
	v31ServerOnce.Do(func() {
		v31ServerCfg = transportv3.ConfigFromEnv()
		if s.log != nil {
			s.log.Infof("SMKO Transport v3.1 live wire ready: mode=%s profile=%s record=%s edns=%d strategy=%s fec=%s",
				v31ServerCfg.Mode, v31ServerCfg.Tuning.Profile, v31ServerCfg.Tuning.RecordType,
				v31ServerCfg.Tuning.EDNSBufferSize, v31ServerCfg.Tuning.ResolverStrategy, v31ServerCfg.Tuning.FECMode)
		}
	})
}

func (s *Server) getLiveV3Server() *transportv3.LiveWireServer {
	s.ensureV31ConfigLogged()
	if v31ServerCfg.Mode == transportv3.ModeLegacy {
		return nil
	}
	v31LiveServerMu.Lock()
	defer v31LiveServerMu.Unlock()
	if v31LiveServer != nil {
		return v31LiveServer
	}
	if s.codec == nil {
		return nil
	}
	masterKey := s.codec.DeriveV3MasterKey()
	if len(masterKey) != transportv3.RequiredAEADKeySize {
		return nil
	}
	srv, err := transportv3.NewLiveWireServer(
		v31ServerCfg,
		masterKey,
		func(key []byte) (transportv3.AEADCipher, error) {
			return chacha20poly1305.New(key)
		},
	)
	if err != nil {
		if s.log != nil {
			s.log.Warnf("SMKO Transport v3.1 live wire init failed: %v", err)
		}
		return nil
	}
	v31LiveServer = srv
	return v31LiveServer
}

// tryHandleLiveV3Packet dispatches incoming DNS UDP packets carrying SMKO v3.1
// live wire frames directly through LiveWireServer (Base32hex jittered labels,
// ChaCha20-Poly1305 AEAD, multiplexed frames, ARQ/SACK, XOR-FEC, multi-record
// packing across NULL/TXT/CNAME/MX/SRV/AAAA/A, and DRAIN_MORE signaling).
func (s *Server) tryHandleLiveV3Packet(packet []byte, baseDomain string, srcAddr string) ([]byte, bool) {
	srv := s.getLiveV3Server()
	if srv == nil {
		return nil, false
	}
	resp, handled, err := srv.HandleDNSQuery(packet, baseDomain)
	if err != nil && s.log != nil {
		s.log.Debugf("SMKO v3.1 live wire err src=%s domain=%s: %v", srcAddr, baseDomain, err)
	}
	if handled && resp != nil {
		return resp, true
	}
	return nil, false
}
