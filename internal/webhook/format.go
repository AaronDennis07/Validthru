package webhook

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/AaronDennis07/Validthru/internal/alert"
)

// Supported payload formats.
const (
	FormatJSON       = "json"
	FormatSlack      = "slack"
	FormatDiscord    = "discord"
	FormatTeams      = "teams"
	FormatGoogleChat = "googlechat"
)

// Formats lists supported formats.
var Formats = []string{FormatJSON, FormatSlack, FormatDiscord, FormatTeams, FormatGoogleChat}

// ValidFormat reports whether f is supported.
func ValidFormat(f string) bool {
	for _, v := range Formats {
		if v == f {
			return true
		}
	}
	return false
}

// Render converts a stored generic event payload into the body expected by
// the target format.
func Render(format string, payload []byte) ([]byte, error) {
	if format == FormatJSON || format == "" {
		return payload, nil
	}
	var ev alert.Event
	if err := json.Unmarshal(payload, &ev); err != nil {
		return nil, fmt.Errorf("decode event: %w", err)
	}
	fields := eventFields(&ev)
	title := titleFor(&ev)
	link := linkFor(&ev)

	switch format {
	case FormatSlack:
		var fs []map[string]any
		for _, f := range fields {
			fs = append(fs, map[string]any{"title": f[0], "value": f[1], "short": len(f[1]) < 40})
		}
		att := map[string]any{
			"color":    colorHex(ev.Severity),
			"title":    title,
			"text":     ev.Summary,
			"fields":   fs,
			"footer":   "Validthru",
			"ts":       ev.OccurredAt.Unix(),
			"fallback": ev.Summary,
		}
		if link != "" {
			att["title_link"] = link
		}
		return json.Marshal(map[string]any{"text": ev.Summary, "attachments": []any{att}})

	case FormatDiscord:
		var fs []map[string]any
		for _, f := range fields {
			fs = append(fs, map[string]any{"name": f[0], "value": truncate(f[1], 1024), "inline": len(f[1]) < 40})
		}
		embed := map[string]any{
			"title":       truncate(title, 256),
			"description": truncate(ev.Summary, 4096),
			"color":       colorInt(ev.Severity),
			"fields":      fs,
			"timestamp":   ev.OccurredAt.Format(time.RFC3339),
			"footer":      map[string]any{"text": "Validthru"},
		}
		if link != "" {
			embed["url"] = link
		}
		return json.Marshal(map[string]any{"username": "Validthru", "embeds": []any{embed}})

	case FormatTeams:
		facts := []map[string]any{}
		for _, f := range fields {
			facts = append(facts, map[string]any{"title": f[0], "value": f[1]})
		}
		body := []any{
			map[string]any{"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": title, "wrap": true,
				"color": teamsColor(ev.Severity)},
			map[string]any{"type": "TextBlock", "text": ev.Summary, "wrap": true},
			map[string]any{"type": "FactSet", "facts": facts},
		}
		card := map[string]any{
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
			"type":    "AdaptiveCard",
			"version": "1.4",
			"body":    body,
		}
		if link != "" {
			card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Validthru", "url": link}}
		}
		return json.Marshal(map[string]any{
			"type": "message",
			"attachments": []any{map[string]any{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content":     card,
			}},
		})

	case FormatGoogleChat:
		var b strings.Builder
		fmt.Fprintf(&b, "*%s*\n%s\n", title, ev.Summary)
		for _, f := range fields {
			fmt.Fprintf(&b, "• %s: %s\n", f[0], f[1])
		}
		if link != "" {
			fmt.Fprintf(&b, "<%s|Open in Validthru>", link)
		}
		return json.Marshal(map[string]any{"text": b.String()})
	}
	return nil, fmt.Errorf("unsupported format %q", format)
}

func titleFor(ev *alert.Event) string {
	icon := map[string]string{
		alert.SeverityCritical: "🔴",
		alert.SeverityWarning:  "🟠",
		alert.SeverityResolved: "🟢",
		alert.SeverityInfo:     "🔵",
	}[ev.Severity]
	label := map[string]string{
		alert.EventCertExpiring:  "Certificate expiring",
		alert.EventCertExpired:   "Certificate expired",
		alert.EventCertInvalid:   "Certificate invalid",
		alert.EventCertError:     "Certificate check failed",
		alert.EventCertRenewed:   "Certificate renewed",
		alert.EventCertRecovered: "Certificate recovered",
		alert.EventAgentOffline:  "Agent offline",
		alert.EventAgentRecover:  "Agent back online",
		alert.EventTest:          "Test notification",
	}[ev.Type]
	if label == "" {
		label = ev.Type
	}
	return strings.TrimSpace(icon + " " + label)
}

func linkFor(ev *alert.Event) string {
	if ev.Certificate != nil {
		return ev.Certificate.URL
	}
	if ev.Agent != nil {
		return ev.Agent.URL
	}
	return ""
}

func eventFields(ev *alert.Event) [][2]string {
	var out [][2]string
	if c := ev.Certificate; c != nil {
		out = append(out, [2]string{"Certificate", c.Name})
		if c.NotAfter != nil {
			exp := c.NotAfter.UTC().Format("2006-01-02 15:04 MST")
			if c.DaysRemaining != nil {
				exp += fmt.Sprintf(" (%d days)", *c.DaysRemaining)
			}
			out = append(out, [2]string{"Expires", exp})
		}
		out = append(out, [2]string{"Location", c.Location})
		if c.SourceName != "" {
			out = append(out, [2]string{"Source", c.SourceKind + ": " + c.SourceName})
		}
		if c.Issuer != "" {
			out = append(out, [2]string{"Issuer", c.Issuer})
		}
	}
	if a := ev.Agent; a != nil {
		out = append(out, [2]string{"Agent", a.Name})
		if a.Hostname != "" {
			out = append(out, [2]string{"Hostname", a.Hostname})
		}
		if a.LastSeenAt != nil {
			out = append(out, [2]string{"Last seen", a.LastSeenAt.UTC().Format(time.RFC3339)})
		}
	}
	return out
}

func colorHex(sev string) string {
	switch sev {
	case alert.SeverityCritical:
		return "#d93f3c"
	case alert.SeverityWarning:
		return "#e5a00d"
	case alert.SeverityResolved:
		return "#2ea44f"
	default:
		return "#3b82f6"
	}
}

func colorInt(sev string) int {
	var v int
	fmt.Sscanf(strings.TrimPrefix(colorHex(sev), "#"), "%x", &v)
	return v
}

func teamsColor(sev string) string {
	switch sev {
	case alert.SeverityCritical:
		return "Attention"
	case alert.SeverityWarning:
		return "Warning"
	case alert.SeverityResolved:
		return "Good"
	default:
		return "Accent"
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
