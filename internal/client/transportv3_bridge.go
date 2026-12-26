package client

import (
	"fmt"
	"strings"
	"sync"

	Enums "smko-go/internal/enums"
	transportv3 "smko-go/internal/transportv3"
)

var (
	v31ClientOnce sync.Once
	v31ClientCfg  transportv3.Config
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
