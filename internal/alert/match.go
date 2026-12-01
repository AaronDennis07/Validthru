package alert

import (
	"strings"

	"github.com/AaronDennis07/Validthru/internal/store"
)

// MatchesCert reports whether a certificate satisfies a webhook's filters.
func MatchesCert(w *store.Webhook, c *store.Certificate) bool {
	if w.FilterSource != "" && w.FilterSource != c.SourceKind {
		return false
	}
	if !labelsMatch(w.FilterLabels, c.Labels) {
		return false
	}
	if strings.TrimSpace(w.FilterMatch) == "" {
		return true
	}
	candidates := append([]string{c.SubjectCN, c.Location, c.SourceName}, c.SANs...)
	return anyPatternMatches(w.FilterMatch, candidates)
}

func matchesAgent(w *store.Webhook, a *store.Agent) bool {
	if w.FilterSource == store.SourceMonitor {
		return false
	}
	if !labelsMatch(w.FilterLabels, a.Labels) {
		return false
	}
	if strings.TrimSpace(w.FilterMatch) == "" {
		return true
	}
	return anyPatternMatches(w.FilterMatch, []string{a.Name, a.Hostname})
}

func labelsMatch(want, have map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

// anyPatternMatches reports whether any comma-separated glob pattern matches
// any candidate. Patterns prefixed with "!" exclude matches.
func anyPatternMatches(patterns string, candidates []string) bool {
	var include, exclude []string
	for _, p := range strings.Split(patterns, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "!") {
			exclude = append(exclude, p[1:])
		} else {
			include = append(include, p)
		}
	}
	matchAny := func(pats []string) bool {
		for _, p := range pats {
			for _, c := range candidates {
				if c != "" && Glob(p, strings.ToLower(c)) {
					return true
				}
			}
		}
		return false
	}
	if len(exclude) > 0 && matchAny(exclude) {
		return false
	}
	if len(include) == 0 {
		return true
	}
	return matchAny(include)
}

// Glob matches s against pattern where '*' matches any run of characters
// (including dots and slashes) and '?' matches exactly one character.
func Glob(pattern, s string) bool {
	px, sx := 0, 0
	nextPx, nextSx := -1, -1
	for px < len(pattern) || sx < len(s) {
		if px < len(pattern) {
			switch pattern[px] {
			case '*':
				nextPx, nextSx = px, sx+1
				px++
				continue
			case '?':
				if sx < len(s) {
					px++
					sx++
					continue
				}
			default:
				if sx < len(s) && s[sx] == pattern[px] {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(s) {
			px, sx = nextPx, nextSx
			continue
		}
		return false
	}
	return true
}
