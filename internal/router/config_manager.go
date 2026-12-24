package router

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"smko-go/internal/security"
)

type TunnelConfig struct {
	Password string `json:"password"`
	MethodID *int   `json:"method_id,omitempty"`
	MTU      int    `json:"mtu"`
	Tag      string `json:"tag"`
	codec    *security.Codec
}

type RouterConfig struct {
	Routes map[string]TunnelConfig `json:"routes"`
}

type ConfigManager struct {
	mu            sync.RWMutex
	routes        map[string]TunnelConfig
	configPath    string
	defaultMethod int
	lastModified  time.Time
	stopCh        chan struct{}
	closeOnce     sync.Once
}

func NewConfigManager(path string, defaultMethod ...int) *ConfigManager {
	dm := 2
	if len(defaultMethod) > 0 && defaultMethod[0] >= 0 {
		dm = defaultMethod[0]
	}
	cm := &ConfigManager{
		routes:        make(map[string]TunnelConfig),
		configPath:    path,
		defaultMethod: dm,
		stopCh:        make(chan struct{}),
	}

	if path != "" {
		cm.loadConfig()
		go cm.watchConfig()
	}

	return cm
}

func (cm *ConfigManager) Close() {
	if cm == nil {
		return
	}
	cm.closeOnce.Do(func() {
		close(cm.stopCh)
	})
}

func (cm *ConfigManager) HasRoutes() bool {
	if cm == nil {
		return false
	}
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return len(cm.routes) > 0
}

func (cm *ConfigManager) loadConfig() {
	fileInfo, err := os.Stat(cm.configPath)
	if err != nil {
		return
	}

	if !fileInfo.ModTime().After(cm.lastModified) {
		return
	}

	data, err := os.ReadFile(cm.configPath)
	if err != nil {
		log.Printf("[SMKO Router] Failed to read users config %s: %v", cm.configPath, err)
		return
	}

	var newConfig RouterConfig
	if err := json.Unmarshal(data, &newConfig); err != nil {
		log.Printf("[SMKO Router] Failed to parse users JSON %s: %v", cm.configPath, err)
		return
	}

	normalized := make(map[string]TunnelConfig, len(newConfig.Routes))
	for domain, route := range newConfig.Routes {
		key := strings.Trim(strings.ToLower(domain), ".")
		method := cm.defaultMethod
		if route.MethodID != nil {
			method = *route.MethodID
		}
		codec, err := security.NewCodec(method, route.Password)
		if err != nil {
			log.Printf("[SMKO Router] Failed to init codec for %s (method=%d): %v", key, method, err)
			continue
		}
		route.codec = codec
		normalized[key] = route
	}

	cm.mu.Lock()
	cm.routes = normalized
	cm.lastModified = fileInfo.ModTime()
	cm.mu.Unlock()

	log.Printf("[SMKO Router] Hot-reloaded %d route(s) from %s", len(normalized), cm.configPath)
}

func (cm *ConfigManager) watchConfig() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-cm.stopCh:
			return
		case <-ticker.C:
			cm.loadConfig()
		}
	}
}

func (cm *ConfigManager) GetRoute(domain string) (TunnelConfig, bool) {
	if cm == nil {
		return TunnelConfig{}, false
	}
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	route, exists := cm.routes[strings.Trim(strings.ToLower(domain), ".")]
	return route, exists
}

func (cm *ConfigManager) GetCodec(domain string) *security.Codec {
	if cm == nil {
		return nil
	}
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	route, exists := cm.routes[strings.Trim(strings.ToLower(domain), ".")]
	if !exists {
		return nil
	}
	return route.codec
}