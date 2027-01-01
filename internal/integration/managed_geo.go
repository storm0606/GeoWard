package integration

import (
	"errors"
	"net/netip"
	"sync"

	"geoward/internal/geosource"
)

// ManagedGeoLookup 跨 Web 访问及业务只读 API 调用复用稀疏索引。
// 新地域源原子发布后自动更新，不需要重启服务；损坏的已配置源不静默退回旧环境变量。
type ManagedGeoLookup struct {
	mu             sync.Mutex
	store          geosource.Store
	fallbackFormat string
	fallbackPaths  []string
	revision       string
	lookup         *GeoLookup
	closed         bool
}

func NewManagedGeoLookup(dir, fallbackFormat string, fallbackPaths ...string) *ManagedGeoLookup {
	return &ManagedGeoLookup{store: geosource.Store{Dir: dir}, fallbackFormat: fallbackFormat, fallbackPaths: append([]string(nil), fallbackPaths...)}
}

func (m *ManagedGeoLookup) Lookup(ip netip.Addr) (*Location, string) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, "source_unavailable"
	}
	s, e := m.store.Current()
	var rev, format string
	var paths []string
	if e == nil {
		rev = s.Revision
		format, paths = s.Paths(m.store.Dir)
	} else if errors.Is(e, geosource.ErrNotConfigured) {
		rev = "legacy"
		format = m.fallbackFormat
		paths = m.fallbackPaths
	} else {
		if m.lookup != nil {
			m.lookup.Close()
			m.lookup = nil
			m.revision = ""
		}
		m.mu.Unlock()
		return nil, "source_unavailable"
	}
	if m.lookup == nil || m.revision != rev {
		if m.lookup != nil {
			m.lookup.Close()
		}
		m.lookup = NewGeoLookup(format, paths...)
		m.revision = rev
	}
	l := m.lookup
	m.mu.Unlock()
	return l.Lookup(ip)
}

func (m *ManagedGeoLookup) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.lookup != nil {
		m.lookup.Close()
	}
}
