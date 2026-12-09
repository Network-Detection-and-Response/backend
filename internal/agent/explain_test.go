package agent_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Network-Detection-and-Response/backend/internal/agent"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/google/uuid"
)

func flowTCP() domain.Flow {
	srcMAC := "00:1A:2B:3C:4D:5E"
	return domain.Flow{
		ID: uuid.New(), ObservedAt: time.Date(2026, 10, 9, 14, 30, 0, 0, time.UTC),
		SrcIP: netip.MustParseAddr("192.168.1.50"), SrcMAC: &srcMAC,
		DstIP: netip.MustParseAddr("10.0.0.5"),
		Protocol: "TCP", SrcPort: 44512, DstPort: 22,
		DurationMs: 1500, TotalPackets: 120, TotalBytes: 8400,
		TCPFlags: domain.TCPFlags{SYN: 40, ACK: 50, RST: 10},
	}
}

func flowUDP() domain.Flow {
	return domain.Flow{
		ID: uuid.New(), ObservedAt: time.Date(2026, 10, 9, 14, 30, 0, 0, time.UTC),
		SrcIP: netip.MustParseAddr("192.168.31.224"),
		DstIP: netip.MustParseAddr("104.164.78.129"),
		Protocol: "UDP", SrcPort: 61182, DstPort: 55777,
		DurationMs: 300000, TotalPackets: 38238, TotalBytes: 8774926,
	}
}

func flowPortZero() domain.Flow {
	f := flowUDP()
	f.SrcPort = 0
	return f
}

func assertNoUnverifiedClaims(t *testing.T, texts ...string) {
	t.Helper()
	banned := []string{
		"атака успешно",
		"успешно выполнена",
		"узел скомпрометирован",
		"скомпрометирован.",
		"сервис выведен из строя",
		"выведен из строя",
		"зафиксирован подбор пароля",
		"заблокирован автоматически",
		"ip blocked",
		"blocked automatically",
	}
	joined := strings.ToLower(strings.Join(texts, "\n"))
	for _, bad := range banned {
		if strings.Contains(joined, bad) {
			t.Fatalf("unverified claim %q in text:\n%s", bad, joined)
		}
	}
}

func assertConfidenceSemantics(t *testing.T, text, class string) {
	t.Helper()
	needle := "Уверенность модели в классе " + class + ":"
	if !strings.Contains(text, needle) {
		t.Fatalf("missing confidence sentence for %s: %s", class, text)
	}
	if !strings.Contains(text, "не вероятность успешной атаки") {
		t.Fatalf("missing confidence semantics: %s", text)
	}
}

func TestExplainPortScan(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowTCP(), probs(0.20, 0.70, 0.05, 0.05), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if v.AttackClass != domain.AttackPortScan || v.Severity != domain.SeverityMedium || v.Confidence != 0.70 {
		t.Fatalf("classification/severity changed: %+v", v)
	}
	if !strings.Contains(v.AgentVerdict, "классифицировала сетевой поток как PortScan") {
		t.Fatalf("verdict: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.AgentVerdict, "протокол TCP") || !strings.Contains(v.AgentVerdict, "порт назначения 22") {
		t.Fatalf("missing flow facts: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.AgentVerdict, "TCP flags SYN=40") {
		t.Fatalf("expected TCP flags: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.RecommendedAction, "сканер") && !strings.Contains(v.RecommendedAction, "портам") {
		t.Fatalf("portscan recommendation weak: %s", v.RecommendedAction)
	}
	assertConfidenceSemantics(t, v.AgentVerdict, domain.AttackPortScan)
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestExplainDDoSHigh(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowTCP(), probs(0.10, 0.10, 0.70, 0.10), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if v.Severity != domain.SeverityHigh || v.Confidence != 0.70 {
		t.Fatalf("want HIGH/0.70 got %+v", v)
	}
	if !strings.Contains(v.AgentVerdict, "как DDoS") {
		t.Fatalf("verdict: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.RecommendedAction, "интенсивность") {
		t.Fatalf("ddos recommendation: %s", v.RecommendedAction)
	}
	if strings.Contains(strings.ToLower(v.RecommendedAction), "ограничением доступа") {
		t.Fatalf("generic old action leaked: %s", v.RecommendedAction)
	}
	assertConfidenceSemantics(t, v.AgentVerdict, domain.AttackDDoS)
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestExplainDDoSCritical(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowTCP(), probs(0.05, 0.05, 0.85, 0.05), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if v.Severity != domain.SeverityCritical || v.Confidence != 0.85 {
		t.Fatalf("want CRITICAL/0.85 got %+v", v)
	}
	if !strings.Contains(v.AgentVerdict, "деградации сервиса") {
		t.Fatalf("should clarify service impact unknown: %s", v.AgentVerdict)
	}
	assertConfidenceSemantics(t, v.AgentVerdict, domain.AttackDDoS)
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestExplainBruteForceTCP(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowTCP(), probs(0.10, 0.10, 0.10, 0.70), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if v.AttackClass != domain.AttackBruteForce || v.Severity != domain.SeverityMedium {
		t.Fatalf("got %+v", v)
	}
	if !strings.Contains(v.AgentVerdict, "протокол TCP") || !strings.Contains(v.AgentVerdict, "порт назначения 22") {
		t.Fatalf("missing TCP/port facts: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.AgentVerdict, "аутентификации на уровне приложения") {
		t.Fatalf("must not imply observed auth attempts without data: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.RecommendedAction, "журналами аутентификации") {
		t.Fatalf("bruteforce recommendation: %s", v.RecommendedAction)
	}
	assertConfidenceSemantics(t, v.AgentVerdict, domain.AttackBruteForce)
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestExplainBruteForceUDP(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowUDP(), probs(0.15, 0.10, 0.05, 0.70), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if !strings.Contains(v.AgentVerdict, "протокол UDP") {
		t.Fatalf("UDP protocol required: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.AgentVerdict, "порт назначения 55777") {
		t.Fatalf("dst port required: %s", v.AgentVerdict)
	}
	if strings.Contains(v.AgentVerdict, "TCP flags") {
		t.Fatalf("must not mention TCP flags for UDP: %s", v.AgentVerdict)
	}
	assertConfidenceSemantics(t, v.AgentVerdict, domain.AttackBruteForce)
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestExplainPortZeroNotService(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flowPortZero(), probs(0.15, 0.10, 0.05, 0.70), agent.Context{})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if !strings.Contains(v.AgentVerdict, "не интерпретируется как сервисный порт") {
		t.Fatalf("port 0 wording: %s", v.AgentVerdict)
	}
}

func TestExplainWhitelistFalsePositive(t *testing.T) {
	flow := flowTCP()
	src := flow.SrcIP
	start := time.Date(2000, 1, 1, 14, 0, 0, 0, time.UTC)
	end := time.Date(2000, 1, 1, 15, 0, 0, 0, time.UTC)
	sched := []domain.WhitelistSchedule{{
		ID: uuid.New(), Name: "backup-window", SrcIP: &src,
		StartTime: start, EndTime: end,
		DaysOfWeek: []int16{0, 1, 2, 3, 4, 5, 6}, Enabled: true,
	}}
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	v, err := a.EvaluateFlow(flow, probs(0.05, 0.05, 0.85, 0.05), agent.Context{
		ObservedAt: flow.ObservedAt, Schedules: sched,
	})
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if v.Status != domain.StatusFalsePositive || v.Severity != domain.SeverityHigh {
		t.Fatalf("whitelist rules changed: %+v", v)
	}
	if v.AttackClass != domain.AttackDDoS || v.Confidence != 0.85 {
		t.Fatalf("must keep class/confidence: %+v", v)
	}
	if !strings.Contains(v.AgentVerdict, "Автоматическая пометка FALSE_POSITIVE") {
		t.Fatalf("whitelist verdict: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.AgentVerdict, "backup-window") {
		t.Fatalf("whitelist name missing: %s", v.AgentVerdict)
	}
	if !strings.Contains(v.RecommendedAction, "Ограничение доступа не требуется") {
		t.Fatalf("FP action: %s", v.RecommendedAction)
	}
	if strings.Contains(strings.ToLower(v.RecommendedAction), "перед ограничением") {
		t.Fatalf("FP must not recommend access restriction phrasing: %s", v.RecommendedAction)
	}
	assertNoUnverifiedClaims(t, v.AgentVerdict, v.RecommendedAction)
}

func TestRecommendationsDifferByClass(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	ps, err := a.EvaluateFlow(flowTCP(), probs(0.20, 0.70, 0.05, 0.05), agent.Context{})
	if err != nil || ps == nil {
		t.Fatal(err)
	}
	dd, err := a.EvaluateFlow(flowTCP(), probs(0.10, 0.10, 0.70, 0.10), agent.Context{})
	if err != nil || dd == nil {
		t.Fatal(err)
	}
	bf, err := a.EvaluateFlow(flowTCP(), probs(0.10, 0.10, 0.10, 0.70), agent.Context{})
	if err != nil || bf == nil {
		t.Fatal(err)
	}
	if ps.RecommendedAction == dd.RecommendedAction ||
		ps.RecommendedAction == bf.RecommendedAction ||
		dd.RecommendedAction == bf.RecommendedAction {
		t.Fatalf("recommendations must differ:\nPS=%s\nDD=%s\nBF=%s",
			ps.RecommendedAction, dd.RecommendedAction, bf.RecommendedAction)
	}
}

func TestExplainTelegramCompatibleLength(t *testing.T) {
	a := agent.New(agent.Config{AttackThreshold: 0.60, DDoSCriticalThreshold: 0.85}, nil)
	cases := []struct {
		name  string
		flow  domain.Flow
		probs map[string]float64
	}{
		{"portscan", flowTCP(), probs(0.20, 0.70, 0.05, 0.05)},
		{"ddos", flowTCP(), probs(0.05, 0.05, 0.90, 0.00)},
		{"bruteforce_udp", flowUDP(), probs(0.15, 0.10, 0.05, 0.70)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := a.EvaluateFlow(tc.flow, tc.probs, agent.Context{})
			if err != nil || v == nil {
				t.Fatalf("v=%v err=%v", v, err)
			}
			inc := v.ToIncident(tc.flow)
			msg := telegram.FormatPersonalIncidentMessage(inc)
			if utf8.RuneCountInString(msg) > 4000 {
				t.Fatalf("telegram message too long: %d", utf8.RuneCountInString(msg))
			}
			if utf8.RuneCountInString(v.RecommendedAction) > 1200 {
				t.Fatalf("recommendation too long for alerts: %d", utf8.RuneCountInString(v.RecommendedAction))
			}
			if utf8.RuneCountInString(v.AgentVerdict) > 2000 {
				t.Fatalf("verdict too long: %d", utf8.RuneCountInString(v.AgentVerdict))
			}
		})
	}
}

func TestManualFalsePositiveActionTemplate(t *testing.T) {
	// Manual FP is a status patch after creation; explainer still exposes a dedicated
	// action when Status is already FALSE_POSITIVE without whitelist match.
	text, action, err := agent.TemplateExplainer{}.Explain(
		agent.Verdict{
			AttackClass: domain.AttackPortScan,
			Confidence:  0.70,
			Severity:    domain.SeverityMedium,
			Status:      domain.StatusFalsePositive,
		},
		flowTCP(),
	)
	if err != nil || text == "" {
		t.Fatalf("text=%q err=%v", text, err)
	}
	if !strings.Contains(action, "Ограничение доступа не требуется") {
		t.Fatalf("manual FP action: %s", action)
	}
	if strings.Contains(strings.ToLower(action), "перед ограничением") {
		t.Fatalf("manual FP must not push restriction: %s", action)
	}
	assertNoUnverifiedClaims(t, text, action)
}
