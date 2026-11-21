package domain

import (
	"regexp"
	"strings"
	"unicode"
)

const dniCheckLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

var (
	// Spanish DNI (8 digits + optional hyphen + letter) and NIE (X/Y/Z + 7 digits + optional hyphen + letter)
	dniNieRe = regexp.MustCompile(`(?i)\b(?:[0-9]{8}|[XYZ][0-9]{7})-?[A-HJ-NP-TV-Z]\b`)
	// European IBAN: either compact (15..34 chars) or 4-char spaced/hyphenated groups (never swallows trailing words)
	euIbanRe = regexp.MustCompile(`(?i)\b(?:[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}|[A-Z]{2}[0-9]{2}[\s-][A-Z0-9]{4}(?:[\s-][0-9]{4}){1,6}(?:[\s-][0-9]{1,4})?)\b`)
	// Payment Card PAN candidates (13-19 digits with internal spaces or hyphens; verified via Luhn)
	panCandidateRe = regexp.MustCompile(`\b\d(?:[\s-]?\d){12,18}\b`)
	// Email address
	emailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	// API keys, cloud access keys, and JWT tokens
	secretRe = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_\-]{30,}|AKIA[0-9A-Z]{16}|gsk_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b`)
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

// ContainsHiddenContext detects canary tokens or forbidden phrases even under case,
// multi-space, delimiter-swap, or zero-width Unicode obfuscation (OWASP LLM08).
func ContainsHiddenContext(cfg OutputFiltersConfig, text string) *PolicyVerdict {
	if !cfg.BlockHiddenContext || text == "" {
		return nil
	}
	stripped := stripInvisibleChars(text)
	lower := strings.ToLower(stripped)
	wsNormalized := strings.Join(strings.Fields(lower), " ")
	alnum := onlyASCIIAlnum(lower)

	for _, canary := range cfg.CanaryTokens {
		needle := strings.ToLower(strings.TrimSpace(stripInvisibleChars(canary)))
		if needle == "" {
			continue
		}
		needleAlnum := onlyASCIIAlnum(needle)
		if strings.Contains(lower, needle) ||
			(needleAlnum != "" && strings.Contains(alnum, needleAlnum)) {
			return &PolicyVerdict{
				Allowed:    false,
				HTTPStatus: 403,
				OwaspCode:  OwaspLLM08,
				Reason:     "Blocked hidden context / canary token leakage",
			}
		}
	}
	for _, phrase := range cfg.ForbiddenPhrases {
		needle := strings.Join(strings.Fields(strings.ToLower(stripInvisibleChars(phrase))), " ")
		if needle != "" && strings.Contains(wsNormalized, needle) {
			return &PolicyVerdict{
				Allowed:    false,
				HTTPStatus: 403,
				OwaspCode:  OwaspLLM08,
				Reason:     "Blocked forbidden internal instruction leakage",
			}
		}
	}
	return nil
}

// SanitizeText blocks hidden-context/canary leakage (LLM08) and deterministically redacts EU PII (LLM02).
func SanitizeText(cfg OutputFiltersConfig, text string) SanitizeResult {
	if verdict := ContainsHiddenContext(cfg, text); verdict != nil {
		return SanitizeResult{Allowed: false, Verdict: verdict}
	}
	if !cfg.RedactPII {
		return SanitizeResult{Allowed: true, SanitizedText: text}
	}

	redacted := text
	count := 0

	// 1. Secrets / API Keys / Cloud Keys / JWTs
	redacted, n := replaceAllCount(secretRe, redacted, "[REDACTED_SECRET]", nil)
	count += n

	// 2. EU IBAN (ISO 7064 Mod-97 checksum verified)
	redacted, n = replaceAllCount(euIbanRe, redacted, "[REDACTED_IBAN]", isValidIBANMod97)
	count += n

	// 3. Spanish DNI / NIE (case-insensitive, optional hyphen, modulo-23 check digit verified)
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

// SanitizeJSONValue recursively sanitizes both object keys and values inside a decoded JSON tree.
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
			keyRes := SanitizeText(cfg, k)
			if !keyRes.Allowed {
				return nil, 0, keyRes.Verdict
			}
			clean, n, verdict := SanitizeJSONValue(cfg, v)
			if verdict != nil {
				return nil, 0, verdict
			}
			out[keyRes.SanitizedText] = clean
			total += keyRes.RedactedPIICount + n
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

func stripInvisibleChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func onlyASCIIAlnum(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			sb.WriteByte(c)
		}
	}
	return sb.String()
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
	compact := strings.ToUpper(strings.ReplaceAll(candidate, "-", ""))
	if len(compact) != 9 {
		return false
	}
	digits := compact[:8]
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
	return dniCheckLetters[num%23] == compact[8]
}

// isValidIBANMod97 enforces ISO 13616 length and ISO 7064 Mod-97-10 checksum == 1.
func isValidIBANMod97(candidate string) bool {
	compact := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(candidate))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		ch := rearranged[i]
		switch {
		case ch >= '0' && ch <= '9':
			rem = (rem*10 + int(ch-'0')) % 97
		case ch >= 'A' && ch <= 'Z':
			val := int(ch-'A') + 10
			rem = (rem*100 + val) % 97
		default:
			return false
		}
	}
	return rem == 1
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
