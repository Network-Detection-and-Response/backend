package agent

import (
	"fmt"
	"strings"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
)

// Explainer produces Russian-language text. It must not change structured fields.
type Explainer interface {
	Explain(v Verdict, flow domain.Flow) (verdictText, recommendedAction string, err error)
}

// TemplateExplainer builds deterministic Russian explanations (no network).
type TemplateExplainer struct{}

func (TemplateExplainer) Explain(v Verdict, flow domain.Flow) (string, string, error) {
	text, action := TemplateExplainer{}.mustExplain(v, flow)
	return text, action, nil
}

func (TemplateExplainer) mustExplain(v Verdict, flow domain.Flow) (string, string) {
	parts := []string{
		classificationLead(v.AttackClass),
		confidenceSentence(v.AttackClass, v.Confidence),
	}
	if facts := flowFactsSentence(flow); facts != "" {
		parts = append(parts, facts)
	}
	parts = append(parts, interpretationSentence(v.AttackClass))

	if v.WhitelistMatched {
		name := v.WhitelistName
		if name == "" {
			name = "whitelist"
		}
		parts = append(parts, fmt.Sprintf(
			"Автоматическая пометка FALSE_POSITIVE: совпадение с разрешённым расписанием «%s»; severity снижена. Класс и уверенность модели сохранены без изменения.",
			name,
		))
	}

	text := strings.Join(parts, " ")
	action := recommendedActionFor(v)
	return text, action
}

func classificationLead(class string) string {
	switch class {
	case domain.AttackPortScan:
		return "Модель классифицировала сетевой поток как PortScan."
	case domain.AttackDDoS:
		return "Модель классифицировала сетевой поток как DDoS."
	case domain.AttackBruteForce:
		return "Модель классифицировала сетевой поток как BruteForce."
	default:
		return fmt.Sprintf("Модель классифицировала сетевой поток как %s.", class)
	}
}

func confidenceSentence(class string, confidence float64) string {
	pct := confidence * 100
	return fmt.Sprintf(
		"Уверенность модели в классе %s: %.0f%%. Это оценка классификации модели, а не вероятность успешной атаки.",
		class, pct,
	)
}

func interpretationSentence(class string) string {
	switch class {
	case domain.AttackPortScan:
		return "Результат классификации указывает на возможную сканирующую или разведывательную активность; подтверждение требует анализа аналитиком. По одному направленному flow нельзя утверждать о переборе множества портов."
	case domain.AttackDDoS:
		return "Результат классификации указывает на возможную аномальную интенсивность или flood-подобный паттерн. Факт деградации сервиса или успешного вывода из строя системой не подтверждён."
	case domain.AttackBruteForce:
		return "Результат классификации указывает на возможную активность, похожую на перебор доступов. Система не наблюдала попыток аутентификации на уровне приложения и не подтверждала подбор учётных данных."
	default:
		return "Интерпретация класса требует проверки аналитиком; успех атаки и компрометация узла системой не подтверждены."
	}
}

func recommendedActionFor(v Verdict) string {
	if v.WhitelistMatched || v.Status == domain.StatusFalsePositive {
		name := v.WhitelistName
		if v.WhitelistMatched {
			if name == "" {
				name = "whitelist"
			}
			return fmt.Sprintf(
				"Инцидент автоматически помечен как FALSE_POSITIVE из-за совпадения с whitelist «%s». Ограничение доступа не требуется. Проверьте актуальность расписания whitelist; при выходе активности за окно пересмотрите правило.",
				name,
			)
		}
		return "Статус FALSE_POSITIVE. Ограничение доступа не требуется. Проверьте корректность ручной классификации и актуальность связанных whitelist-правил, если они использовались."
	}

	switch v.AttackClass {
	case domain.AttackPortScan:
		return "Проверьте IP источника и назначения. При наличии данных о портах оцените характер обращений к целевым портам. Сопоставьте активность с регламентными проверками и известными сканерами; при подтверждении ложного срабатывания отметьте FALSE_POSITIVE."
	case domain.AttackDDoS:
		return "Проверьте интенсивность и характер трафика по наблюдаемым метрикам потока. Сопоставьте с соседними потоками и обычной сетевой нагрузкой. Признаки деградации сервиса уточняйте по внешним данным эксплуатации, если они доступны; не применяйте ограничения до подтверждения аналитиком."
	case domain.AttackBruteForce:
		return "Проверьте целевой порт и работающий на нём сервис. Сопоставьте трафик с журналами аутентификации, если они доступны вне NDR. Оцените легитимность источника перед любыми ограничительными действиями."
	default:
		return "Проверьте источник и назначение потока по доступным метрикам NDR; подтвердите инцидент аналитиком перед ограничительными действиями."
	}
}

// flowFactsSentence lists measured flow attributes only. Missing/empty values are omitted.
// Port 0 is reported as a raw counter, not as a service port. TCP flags appear only for TCP.
func flowFactsSentence(flow domain.Flow) string {
	var bits []string

	src := flow.SrcIP.String()
	dst := flow.DstIP.String()
	if src != "" && dst != "" {
		bits = append(bits, fmt.Sprintf("%s → %s", src, dst))
	}

	proto := strings.ToUpper(strings.TrimSpace(flow.Protocol))
	if proto != "" {
		bits = append(bits, "протокол "+proto)
	}

	if portFact, ok := formatPortFact("порт источника", flow.SrcPort); ok {
		bits = append(bits, portFact)
	}
	if portFact, ok := formatPortFact("порт назначения", flow.DstPort); ok {
		bits = append(bits, portFact)
	}

	if flow.TotalPackets >= 0 {
		bits = append(bits, fmt.Sprintf("пакеты %d", flow.TotalPackets))
	}
	if flow.TotalBytes >= 0 {
		bits = append(bits, fmt.Sprintf("байты %d", flow.TotalBytes))
	}
	if flow.DurationMs >= 0 {
		bits = append(bits, fmt.Sprintf("длительность %d мс", flow.DurationMs))
	}

	if proto == "TCP" {
		f := flow.TCPFlags
		bits = append(bits, fmt.Sprintf("TCP flags SYN=%d ACK=%d RST=%d", f.SYN, f.ACK, f.RST))
	}

	if len(bits) == 0 {
		return ""
	}
	return "Наблюдаемые характеристики потока: " + strings.Join(bits, "; ") + "."
}

func formatPortFact(label string, port int) (string, bool) {
	if port < 0 || port > 65535 {
		return "", false
	}
	if port == 0 {
		return fmt.Sprintf("%s 0 (не интерпретируется как сервисный порт)", label), true
	}
	return fmt.Sprintf("%s %d", label, port), true
}

// OptionalLLMExplainer tries an LLM for wording only; structured fields stay unchanged.
// On any failure it falls back to TemplateExplainer.
type OptionalLLMExplainer struct {
	Inner   LLMClient
	Enabled bool
}

// LLMClient is the optional network surface for rewriting explanation text.
type LLMClient interface {
	RewriteExplanation(v Verdict, flow domain.Flow, templateVerdict, templateAction string) (verdictText, recommendedAction string, err error)
}

func (e OptionalLLMExplainer) Explain(v Verdict, flow domain.Flow) (string, string, error) {
	baseText, baseAction := TemplateExplainer{}.mustExplain(v, flow)
	if !e.Enabled || e.Inner == nil {
		return baseText, baseAction, nil
	}
	text, action, err := e.Inner.RewriteExplanation(v, flow, baseText, baseAction)
	if err != nil || text == "" || action == "" {
		return baseText, baseAction, nil
	}
	return text, action, nil
}
