package udpserver

import (
	"sync"

	transportv3 "smko-go/internal/transportv3"
)

var (
	v31ServerOnce sync.Once
	v31ServerCfg  transportv3.Config
)

func (s *Server) ensureV31ConfigLogged() {
	v31ServerOnce.Do(func() {
		v31ServerCfg = transportv3.ConfigFromEnv()
		if s.log != nil {
			s.log.Infof("SMKO Transport v3.1 active: mode=%s profile=%s record=%s edns=%d strategy=%s fec=%s",
				v31ServerCfg.Mode, v31ServerCfg.Tuning.Profile, v31ServerCfg.Tuning.RecordType,
				v31ServerCfg.Tuning.EDNSBufferSize, v31ServerCfg.Tuning.ResolverStrategy, v31ServerCfg.Tuning.FECMode)
		}
	})
}
