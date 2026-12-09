package telegram

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
)

func TestFormatPersonalIncidentMessageWithFlow(t *testing.T) {
	inc := domain.Incident{
		ID:                uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		CreatedAt:         time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		SrcIP:             netip.MustParseAddr("192.168.1.50"),
		DstIP:             netip.MustParseAddr("10.0.0.5"),
		AttackClass:       domain.AttackPortScan,
		Severity:          domain.SeverityMedium,
		Status:            domain.StatusOpen,
		MLConfidence:      0.70,
		AgentVerdict:      "Модель классифицировала сетевой поток как PortScan.",
		RecommendedAction: "Проверить IP и характер обращений к портам.",
		Flow: &domain.IncidentFlow{
			SensorID:     "edge-1",
			Protocol:     "TCP",
			SrcPort:      44512,
			DstPort:      22,
			TotalPackets: 120,
			TotalBytes:   8400,
			DurationMs:   1500,
			TCPFlags:     domain.TCPFlags{SYN: 40, ACK: 50, RST: 10},
		},
	}
	text := FormatPersonalIncidentMessage(inc)
	if !strings.Contains(text, "Маршрут: 192.168.1.50 → 10.0.0.5:22") {
		t.Fatalf("route: %s", text)
	}
	if !strings.Contains(text, "Уверенность модели в классе PortScan: 70%") {
		t.Fatalf("confidence: %s", text)
	}
	if !strings.Contains(text, "протокол TCP") || !strings.Contains(text, "dst_port 22") {
		t.Fatalf("flow facts: %s", text)
	}
	if !strings.Contains(text, "TCP flags SYN=40") {
		t.Fatalf("tcp flags: %s", text)
	}
	if !strings.Contains(text, "Вердикт:") || !strings.Contains(text, "Рекомендация:") {
		t.Fatalf("sections: %s", text)
	}
	if utf8.RuneCountInString(text) > maxSendTextRunes {
		t.Fatalf("too long: %d", utf8.RuneCountInString(text))
	}
}

func TestFormatPersonalIncidentMessageUDPOmitsTCPFlags(t *testing.T) {
	inc := domain.Incident{
		ID:           uuid.New(),
		CreatedAt:    time.Now().UTC(),
		SrcIP:        netip.MustParseAddr("10.0.0.15"),
		DstIP:        netip.MustParseAddr("10.0.0.8"),
		AttackClass:  domain.AttackBruteForce,
		Severity:     domain.SeverityMedium,
		MLConfidence: 0.72,
		AgentVerdict: "verdict",
		RecommendedAction: "check auth logs",
		Flow: &domain.IncidentFlow{
			Protocol: "UDP",
			SrcPort:  61182,
			DstPort:  55777,
			TCPFlags: domain.TCPFlags{SYN: 9, ACK: 9, RST: 9},
		},
	}
	text := FormatPersonalIncidentMessage(inc)
	if strings.Contains(text, "TCP flags") {
		t.Fatalf("UDP must not include TCP flags: %s", text)
	}
	if !strings.Contains(text, "протокол UDP") {
		t.Fatalf("udp protocol: %s", text)
	}
}

func TestFormatPersonalIncidentMessagePortZeroNotInRoute(t *testing.T) {
	inc := domain.Incident{
		ID:           uuid.New(),
		SrcIP:        netip.MustParseAddr("1.1.1.1"),
		DstIP:        netip.MustParseAddr("2.2.2.2"),
		AttackClass:  domain.AttackDDoS,
		Severity:     domain.SeverityHigh,
		MLConfidence: 0.8,
		RecommendedAction: "check",
		Flow: &domain.IncidentFlow{
			Protocol: "TCP",
			DstPort:  0,
		},
	}
	text := FormatPersonalIncidentMessage(inc)
	if strings.Contains(text, ":0") {
		t.Fatalf("must not append :0: %s", text)
	}
}

func TestFormatPersonalIncidentMessageFalsePositive(t *testing.T) {
	inc := domain.Incident{
		ID:                uuid.New(),
		SrcIP:             netip.MustParseAddr("10.0.0.1"),
		DstIP:             netip.MustParseAddr("10.0.0.2"),
		AttackClass:       domain.AttackPortScan,
		Severity:          domain.SeverityLow,
		Status:            domain.StatusFalsePositive,
		MLConfidence:      0.7,
		RecommendedAction: "Ограничение доступа не требуется; проверить актуальность whitelist.",
	}
	text := FormatPersonalIncidentMessage(inc)
	if !strings.Contains(text, "FALSE_POSITIVE") {
		t.Fatalf("status: %s", text)
	}
	if strings.Contains(strings.ToLower(text), "перед ограничением") {
		t.Fatalf("FP must not suggest restriction: %s", text)
	}
}

func TestFormatPersonalIncidentMessageTruncatesLongText(t *testing.T) {
	long := strings.Repeat("Ж", 5000)
	inc := domain.Incident{
		ID:                uuid.New(),
		SrcIP:             netip.MustParseAddr("10.0.0.1"),
		DstIP:             netip.MustParseAddr("10.0.0.2"),
		AttackClass:       domain.AttackDDoS,
		Severity:          domain.SeverityCritical,
		MLConfidence:      0.9,
		AgentVerdict:      long,
		RecommendedAction: long,
	}
	text := FormatPersonalIncidentMessage(inc)
	if utf8.RuneCountInString(text) > maxSendTextRunes {
		t.Fatalf("length %d exceeds %d", utf8.RuneCountInString(text), maxSendTextRunes)
	}
}
