package telegram

import (
	"fmt"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
)

// FormatPersonalIncidentMessage builds a Russian personal alert from incident fields only.
// Missing optional fields are omitted; nothing is invented.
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
	if inc.SrcIP.IsValid() {
		b.WriteString("\nИсточник: ")
		b.WriteString(inc.SrcIP.String())
	}
	if inc.DstIP.IsValid() {
		b.WriteString("\nНазначение: ")
		b.WriteString(inc.DstIP.String())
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
		b.WriteString("\nУверенность ML: ")
		b.WriteString(fmt.Sprintf("%d%%", pct))
	}
	if inc.ID.String() != "" && inc.ID.String() != "00000000-0000-0000-0000-000000000000" {
		b.WriteString("\nID инцидента: ")
		b.WriteString(inc.ID.String())
	}

	rec := strings.TrimSpace(inc.RecommendedAction)
	if rec == "" {
		rec = strings.TrimSpace(inc.AgentVerdict)
	}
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
