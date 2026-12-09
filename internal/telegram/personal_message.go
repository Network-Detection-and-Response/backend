package telegram

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
)

// FormatPersonalIncidentMessage builds a Russian personal alert from incident fields only.
// Missing optional fields are omitted; nothing is invented.
// Plain text (no HTML/Markdown parse mode) — no escaping required by Telegram API.
func FormatPersonalIncidentMessage(inc domain.Incident) string {
	var b strings.Builder
	b.WriteString("🚨 NDR — обнаружен инцидент\n")

	if class := strings.TrimSpace(inc.AttackClass); class != "" && class != domain.AttackNormal {
		b.WriteString("\nТип: ")
		b.WriteString(class)
	}
	if sev := strings.TrimSpace(inc.Severity); sev != "" {
		b.WriteString("\nСерьёзность: ")
		b.WriteString(sev)
	}
	if inc.Status == domain.StatusFalsePositive {
		b.WriteString("\nСтатус: FALSE_POSITIVE")
	}

	route := formatRoute(inc)
	if route != "" {
		b.WriteString("\nМаршрут: ")
		b.WriteString(route)
	} else {
		if inc.SrcIP.IsValid() {
			b.WriteString("\nИсточник: ")
			b.WriteString(inc.SrcIP.String())
		}
		if inc.DstIP.IsValid() {
			b.WriteString("\nНазначение: ")
			b.WriteString(inc.DstIP.String())
		}
	}

	if !inc.CreatedAt.IsZero() {
		b.WriteString("\nВремя: ")
		b.WriteString(inc.CreatedAt.UTC().Format(time.RFC3339))
		b.WriteString(" UTC")
	}
	if inc.MLConfidence > 0 {
		pct := int(inc.MLConfidence * 100)
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		class := strings.TrimSpace(inc.AttackClass)
		if class != "" && class != domain.AttackNormal {
			b.WriteString(fmt.Sprintf("\nУверенность модели в классе %s: %d%%", class, pct))
		} else {
			b.WriteString(fmt.Sprintf("\nУверенность модели в классе: %d%%", pct))
		}
	}
	if facts := formatFlowFacts(inc.Flow); facts != "" {
		b.WriteString("\nПоток: ")
		b.WriteString(facts)
	}
	if inc.ID.String() != "" && inc.ID.String() != "00000000-0000-0000-0000-000000000000" {
		b.WriteString("\nID инцидента: ")
		b.WriteString(inc.ID.String())
	}

	verdict := truncateRunes(strings.TrimSpace(inc.AgentVerdict), 500)
	if verdict != "" {
		b.WriteString("\n\nВердикт: ")
		b.WriteString(verdict)
	}

	rec := strings.TrimSpace(inc.RecommendedAction)
	if rec == "" && verdict == "" {
		rec = strings.TrimSpace(inc.AgentVerdict)
	}
	rec = truncateRunes(rec, 900)
	if rec != "" {
		b.WriteString("\n\nРекомендация: ")
		b.WriteString(rec)
	}

	text := strings.TrimSpace(b.String())
	if runes := []rune(text); len(runes) > maxSendTextRunes {
		text = string(runes[:maxSendTextRunes])
	}
	return text
}

func formatRoute(inc domain.Incident) string {
	if !inc.SrcIP.IsValid() || !inc.DstIP.IsValid() {
		return ""
	}
	dst := inc.DstIP.String()
	if inc.Flow != nil && inc.Flow.DstPort > 0 {
		dst = fmt.Sprintf("%s:%d", dst, inc.Flow.DstPort)
	}
	return fmt.Sprintf("%s → %s", inc.SrcIP.String(), dst)
}

func formatFlowFacts(f *domain.IncidentFlow) string {
	if f == nil {
		return ""
	}
	var parts []string
	if proto := strings.TrimSpace(f.Protocol); proto != "" {
		parts = append(parts, "протокол "+proto)
	}
	if f.SrcPort > 0 {
		parts = append(parts, fmt.Sprintf("src_port %d", f.SrcPort))
	}
	if f.DstPort > 0 {
		parts = append(parts, fmt.Sprintf("dst_port %d", f.DstPort))
	}
	if f.TotalPackets > 0 {
		parts = append(parts, fmt.Sprintf("пакеты %d", f.TotalPackets))
	}
	if f.TotalBytes > 0 {
		parts = append(parts, fmt.Sprintf("байты %d", f.TotalBytes))
	}
	if f.DurationMs > 0 {
		parts = append(parts, fmt.Sprintf("длительность %d мс", f.DurationMs))
	}
	if strings.EqualFold(strings.TrimSpace(f.Protocol), "TCP") {
		parts = append(parts, fmt.Sprintf(
			"TCP flags SYN=%d ACK=%d RST=%d",
			f.TCPFlags.SYN, f.TCPFlags.ACK, f.TCPFlags.RST,
		))
	}
	if sid := strings.TrimSpace(f.SensorID); sid != "" {
		parts = append(parts, "sensor "+sid)
	}
	return strings.Join(parts, "; ")
}

func truncateRunes(s string, max int) string {
	if max <= 0 || s == "" {
		return s
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max < 1 {
		return ""
	}
	return string(runes[:max-1]) + "…"
}
