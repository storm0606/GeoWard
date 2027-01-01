// Package events 解析本机防火墙采样日志；只保留有界的聚合，计数与数据包计数分开。
package events

import (
	"bufio"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	At          time.Time `json:"at"`
	Source      string    `json:"source"`
	Destination string    `json:"destination,omitempty"`
	SourcePort  int       `json:"source_port,omitempty"`
	Interface   string    `json:"interface,omitempty"`
	Protocol    string    `json:"protocol"`
	Port        int       `json:"port"`
	Reason      string    `json:"reason"`
}
type Summary struct {
	Sampled   int64            `json:"sampled"`
	ByPort    map[string]int64 `json:"by_port"`
	ByReason  map[string]int64 `json:"by_reason"`
	IPDetails []Event          `json:"recent"`
	Invalid   int64            `json:"invalid"`
}

func Parse(message string, at time.Time) (Event, bool) {
	e := Event{At: at}
	i := strings.Index(message, "GeoWard ")
	if i < 0 {
		return e, false
	}
	fields := strings.Fields(message[i+len("GeoWard "):])
	if len(fields) == 0 {
		return e, false
	}
	e.Reason = fields[0]
	if e.Reason != "geo" && e.Reason != "block" && e.Reason != "observe_geo" && e.Reason != "observe_block" {
		return e, false
	}
	for _, f := range fields[1:] {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "SRC":
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return e, false
			}
			e.Source = ip.String()
		case "DST":
			if ip, err := netip.ParseAddr(v); err == nil {
				e.Destination = ip.String()
			}
		case "IN":
			if len(v) <= 15 {
				e.Interface = v
			}
		case "SPT":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
				e.SourcePort = p
			}
		case "PROTO":
			e.Protocol = strings.ToUpper(v)
		case "DPT":
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 || p > 65535 {
				return e, false
			}
			e.Port = p
		}
	}
	if e.Protocol != "TCP" && e.Protocol != "UDP" && e.Protocol != "ICMP" && e.Protocol != "ICMPV6" && e.Protocol != "" {
		e.Protocol = "OTHER"
	}
	if e.Protocol != "TCP" && e.Protocol != "UDP" {
		e.Port = 0
		e.SourcePort = 0
	}
	return e, e.Source != "" && ValidProtocolPort(e.Protocol, e.Port) && !at.IsZero()
}

// 非端口协议记录为端口0（不适用），不能伪造端口号。
func ValidProtocolPort(proto string, port int) bool {
	switch proto {
	case "TCP", "UDP":
		return port > 0 && port <= 65535
	case "ICMP", "ICMPV6", "OTHER":
		return port == 0
	}
	return false
}

// ScanJournal 读取 journalctl -o json 的流。详细记录限量，聚合统计不受详情条数限制。
func ScanJournal(r io.Reader, since time.Time, maxDetails int) (Summary, error) {
	if maxDetails < 0 {
		maxDetails = 0
	}
	if maxDetails > 1000 {
		maxDetails = 1000
	}
	out := Summary{ByPort: map[string]int64{}, ByReason: map[string]int64{}, IPDetails: []Event{}}
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		var j struct {
			Message string `json:"MESSAGE"`
			Micros  string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(scan.Bytes(), &j) != nil {
			out.Invalid++
			continue
		}
		us, err := strconv.ParseInt(j.Micros, 10, 64)
		if err != nil || us <= 0 {
			out.Invalid++
			continue
		}
		at := time.UnixMicro(us)
		if at.Before(since) {
			continue
		}
		e, ok := Parse(j.Message, at)
		if !ok {
			continue
		}
		out.Sampled++
		out.ByReason[e.Reason]++
		out.ByPort[e.Protocol+":"+strconv.Itoa(e.Port)]++
		if maxDetails > 0 {
			if len(out.IPDetails) == maxDetails {
				copy(out.IPDetails, out.IPDetails[1:])
				out.IPDetails[len(out.IPDetails)-1] = e
			} else {
				out.IPDetails = append(out.IPDetails, e)
			}
		}
	}
	return out, scan.Err()
}
