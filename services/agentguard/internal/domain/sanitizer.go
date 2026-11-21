package domain

import (
	"regexp"
	"strings"
)

const dniCheckLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

var (
	// Spanish DNI (8 digits + letter) and NIE (X/Y/Z + 7 digits + letter)
	dniNieRe = regexp.MustCompile(`\b(?:[0-9]{8}|[XYZ][0-9]{7})[A-HJ-NP-TV-Z]\b`)
	// European IBAN (2 country letters + 2 check digits + 11..30 alphanumeric chars, optional spaces/hyphens)
	euIbanRe = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b`)
	// Payment Card PAN candidates (13-19 digits with optional spaces or hyphens; verified via Luhn)
	panCandidateRe = regexp.MustCompile(`\b(?:\d[\s-]?){13,19}\b`)
	// Email address
	emailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	// API keys & bearer secrets (OpenAI, GitHub, Google API)
	secretRe = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_\-]{30,})\b`)
	// European international phone numbers (+34, +33, +49, +39, +31, +44)
	euPhoneRe = regexp.MustCompile(`(?:\+(?:34|33|49|39|31|44))[\s-]?\d{2,3}[\s-]?\d{3}[\s-]?\d{3,4}\b`)
)

// SanitizeResult holds the outcome of deterministic output inspection (OWASP LLM02 & LLM08).
type SanitizeResult struct {
	Allowed          bool
	SanitizedText    string
	RedactedPIICount int
	Verdict          *PolicyVerdict
}

// SanitizeText blocks hidden-context/canary leakage (LLM08) and deterministically redacts EU PII (LLM02).
func SanitizeText(cfg OutputFiltersConfig, text string) SanitizeResult {
	if cfg.BlockHiddenContext {
		lower := strings.ToLower(text)
		collapsed := strings.Join(strings.Fields(lower), "")
		for _, canary := range cfg.CanaryTokens {
			needle := strings.ToLower(strings.TrimSpace(canary))
			if needle == "" {
				continue
			}
			if strings.Contains(lower, needle) || strings.Contains(collapsed, strings.ReplaceAll(needle, " ", "")) {
				return SanitizeResult{
					Allowed: false,
					Verdict: &PolicyVerdict{
						Allowed:    false,
						HTTPStatus: 403,
						OwaspCode:  OwaspLLM08,
						Reason:     "Blocked hidden context / canary token leakage in output",
					},
				}
			}
		}
		for _, phrase := range cfg.ForbiddenPhrases {
			needle := strings.ToLower(strings.TrimSpace(phrase))
			if needle != "" && strings.Contains(lower, needle) {
				return SanitizeResult{
					Allowed: false,
					Verdict: &PolicyVerdict{
						Allowed:    false,
						HTTPStatus: 403,
						OwaspCode:  OwaspLLM08,
						Reason:     "Blocked forbidden internal instruction leakage in output",
					},
				}
			}
		}
	}

	if !cfg.RedactPII {
		return SanitizeResult{Allowed: true, SanitizedText: text}
	}

	redacted := text
	count := 0

	// 1. Secrets / API Keys
	redacted, n := replaceAllCount(secretRe, redacted, "[REDACTED_SECRET]", nil)
	count += n

	// 2. EU IBAN (validate length 15..34 after stripping separators)
	redacted, n = replaceAllCount(euIbanRe, redacted, "[REDACTED_IBAN]", isValidIBANShape)
	count += n

	// 3. Spanish DNI / NIE (modulo-23 check digit validation prevents false positives)
	redacted, n = replaceAllCount(dniNieRe, redacted, "[REDACTED_DNI]", isValidSpanishDNINIE)
	count += n

	// 4. Payment Card PAN (Luhn verified)
	redacted, n = replaceAllCount(panCandidateRe, redacted, "[REDACTED_PAN]", isValidLuhnPAN)
	count += n

	// 5. Email addresses
	redacted, n = replaceAllCount(emailRe, redacted, "[REDACTED_EMAIL]", nil)
	count += n

	// 6. EU Phone numbers
	redacted, n = replaceAllCount(euPhoneRe, redacted, "[REDACTED_PHONE]", nil)
	count += n

	return SanitizeResult{
		Allowed:          true,
		SanitizedText:    redacted,
		RedactedPIICount: count,
	}
}

// SanitizeJSONValue recursively sanitizes every string inside a decoded JSON structure.
func SanitizeJSONValue(cfg OutputFiltersConfig, value any) (any, int, *PolicyVerdict) {
	switch typed := value.(type) {
	case string:
		res := SanitizeText(cfg, typed)
		if !res.Allowed {
			return nil, 0, res.Verdict
		}
		return res.SanitizedText, res.RedactedPIICount, nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		total := 0
		for k, v := range typed {
			clean, n, verdict := SanitizeJSONValue(cfg, v)
			if verdict != nil {
				return nil, 0, verdict
			}
			out[k] = clean
			total += n
		}
		return out, total, nil
	case []any:
		out := make([]any, len(typed))
		total := 0
		for i, item := range typed {
			clean, n, verdict := SanitizeJSONValue(cfg, item)
			if verdict != nil {
				return nil, 0, verdict
			}
			out[i] = clean
			total += n
		}
		return out, total, nil
	default:
		return value, 0, nil
	}
}

func replaceAllCount(re *regexp.Regexp, input, placeholder string, predicate func(string) bool) (string, int) {
	count := 0
	out := re.ReplaceAllStringFunc(input, func(match string) string {
		if predicate != nil && !predicate(match) {
			return match
		}
		count++
		return placeholder
	})
	return out, count
}

func isValidSpanishDNINIE(candidate string) bool {
	if len(candidate) != 9 {
		return false
	}
	digits := candidate[:8]
	switch digits[0] {
	case 'X':
		digits = "0" + digits[1:]
	case 'Y':
		digits = "1" + digits[1:]
	case 'Z':
		digits = "2" + digits[1:]
	}
	num := 0
	for i := 0; i < 8; i++ {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return false
		}
		num = num*10 + int(ch-'0')
	}
	return dniCheckLetters[num%23] == candidate[8]
}

func isValidIBANShape(candidate string) bool {
	compact := strings.NewReplacer(" ", "", "-", "").Replace(candidate)
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	// Require at least 8 digits so ordinary uppercase words don't match
	digitCount := 0
	for i := 0; i < len(compact); i++ {
		if compact[i] >= '0' && compact[i] <= '9' {
			digitCount++
		}
	}
	return digitCount >= 8
}

func isValidLuhnPAN(candidate string) bool {
	var digits []int
	for i := 0; i < len(candidate); i++ {
		ch := candidate[i]
		if ch >= '0' && ch <= '9' {
			digits = append(digits, int(ch-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
