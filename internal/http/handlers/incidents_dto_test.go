package handlers

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
)

func TestToIncidentDTOIncludesContextSummaryAndFlow(t *testing.T) {
	flowID := uuid.New()
	srcMAC := "aa:bb:cc:dd:ee:ff"
	inc := domain.Incident{
		ID:                uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
		FlowID:            &flowID,
		CreatedAt:         time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		SrcIP:             netip.MustParseAddr("192.168.1.50"),
		SrcMAC:            &srcMAC,
		DstIP:             netip.MustParseAddr("10.0.0.5"),
		AttackClass:       domain.AttackPortScan,
		Severity:          domain.SeverityMedium,
		Status:            domain.StatusOpen,
		MLConfidence:      0.70,
		AgentVerdict:      "verdict",
		RecommendedAction: "action",
		ContextSummary: json.RawMessage(`{
			"top_class":"PortScan",
			"top_probability":0.7,
			"attack_class":"PortScan",
			"attack_probability":0.7,
			"whitelist_matched":false
		}`),
		Flow: &domain.IncidentFlow{
			SensorID:     "sensor-1",
			ObservedAt:   time.Date(2026, 12, 9, 11, 59, 0, 0, time.UTC),
			SrcPort:      44512,
			DstPort:      22,
			Protocol:     "TCP",
			DurationMs:   1500,
			TotalPackets: 120,
			TotalBytes:   8400,
			TCPFlags:     domain.TCPFlags{SYN: 40, ACK: 50, RST: 10},
		},
	}

	dto := toIncidentDTO(inc)
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["context_summary"]; !ok {
		t.Fatalf("context_summary missing: %s", raw)
	}
	cs := m["context_summary"].(map[string]any)
	if cs["attack_class"] != "PortScan" {
		t.Fatalf("attack_class in context: %v", cs["attack_class"])
	}
	flow, ok := m["flow"].(map[string]any)
	if !ok {
		t.Fatalf("flow missing: %s", raw)
	}
	if flow["protocol"] != "TCP" || flow["dst_port"].(float64) != 22 {
		t.Fatalf("flow fields: %#v", flow)
	}
	if flow["tcp_syn"].(float64) != 40 || flow["tcp_ack"].(float64) != 50 || flow["tcp_rst"].(float64) != 10 {
		t.Fatalf("tcp flags: %#v", flow)
	}
	if _, hasSecret := cs["api_key"]; hasSecret {
		t.Fatal("must not invent secrets in context")
	}
}

func TestToIncidentDTOOmitsTCPFlagsForUDP(t *testing.T) {
	inc := domain.Incident{
		ID:           uuid.New(),
		CreatedAt:    time.Now().UTC(),
		SrcIP:        netip.MustParseAddr("10.0.0.1"),
		DstIP:        netip.MustParseAddr("10.0.0.2"),
		AttackClass:  domain.AttackBruteForce,
		Severity:     domain.SeverityMedium,
		Status:       domain.StatusOpen,
		MLConfidence: 0.7,
		AgentVerdict: "v",
		RecommendedAction: "a",
		ContextSummary: json.RawMessage(`{}`),
		Flow: &domain.IncidentFlow{
			SensorID: "s1",
			Protocol: "UDP",
			SrcPort:  61182,
			DstPort:  55777,
			TCPFlags: domain.TCPFlags{SYN: 1, ACK: 2, RST: 3},
		},
	}
	dto := toIncidentDTO(inc)
	if dto.Flow == nil {
		t.Fatal("flow expected")
	}
	if dto.Flow.TCPSyn != nil || dto.Flow.TCPAck != nil || dto.Flow.TCPRst != nil {
		t.Fatalf("UDP must omit TCP flags: %+v", dto.Flow)
	}
	raw, _ := json.Marshal(dto.Flow)
	if strings.Contains(string(raw), "tcp_syn") {
		t.Fatalf("tcp_syn must be omitted: %s", raw)
	}
}

func TestToIncidentDTOHandlesMissingFlowAndBadContext(t *testing.T) {
	inc := domain.Incident{
		ID:                uuid.New(),
		CreatedAt:         time.Now().UTC(),
		SrcIP:             netip.MustParseAddr("10.0.0.1"),
		DstIP:             netip.MustParseAddr("10.0.0.2"),
		AttackClass:       domain.AttackDDoS,
		Severity:          domain.SeverityHigh,
		Status:            domain.StatusOpen,
		MLConfidence:      0.7,
		AgentVerdict:      "v",
		RecommendedAction: "a",
		ContextSummary:    json.RawMessage(`not-json`),
	}
	dto := toIncidentDTO(inc)
	if dto.Flow != nil {
		t.Fatalf("expected nil flow, got %+v", dto.Flow)
	}
	if string(dto.ContextSummary) != `{}` {
		t.Fatalf("bad context should sanitize to {}: %s", dto.ContextSummary)
	}

	inc.ContextSummary = json.RawMessage(`[1,2,3]`)
	dto = toIncidentDTO(inc)
	if string(dto.ContextSummary) != `{}` {
		t.Fatalf("array context should sanitize to {}: %s", dto.ContextSummary)
	}

	inc.ContextSummary = nil
	dto = toIncidentDTO(inc)
	if string(dto.ContextSummary) != `{}` {
		t.Fatalf("nil context should become {}: %s", dto.ContextSummary)
	}
}

func TestIncidentAPIResponseIncludesNewFields(t *testing.T) {
	inc := domain.Incident{
		ID:                uuid.New(),
		CreatedAt:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		SrcIP:             netip.MustParseAddr("1.1.1.1"),
		DstIP:             netip.MustParseAddr("2.2.2.2"),
		AttackClass:       domain.AttackPortScan,
		Severity:          domain.SeverityMedium,
		Status:            domain.StatusOpen,
		MLConfidence:      0.66,
		AgentVerdict:      "v",
		RecommendedAction: "a",
		ContextSummary:    json.RawMessage(`{"whitelist_matched":false}`),
	}
	raw, err := json.Marshal(toIncidentDTO(inc))
	if err != nil {
		t.Fatal(err)
	}
	// Backward-compatible existing keys must remain.
	for _, key := range []string{
		"incident_id", "created_at", "flow_id", "src_ip", "dst_ip",
		"attack_class", "severity", "status", "ml_confidence",
		"agent_verdict", "recommended_action", "context_summary",
	} {
		if !strings.Contains(string(raw), `"`+key+`"`) {
			t.Fatalf("missing key %s in %s", key, raw)
		}
	}
	// flow omitted when absent (omitempty)
	if strings.Contains(string(raw), `"flow":`) {
		t.Fatalf("flow should be omitted when nil: %s", raw)
	}
}
