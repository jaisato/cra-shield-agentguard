package domain

import (
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxSafeFloatInt = float64(1 << 53)

var (
	pathTraversalPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?:^|[/\\])\.\.(?:$|[/\\])`),
		regexp.MustCompile(`(?i)(/etc/passwd|/etc/shadow|/proc/self|file://)`),
	}
	sqliPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(--|/\*|\*/)`),
		regexp.MustCompile(`(?i);\s*(select|insert|update|delete|drop|alter|create|attach|pragma|with)\b`),
		regexp.MustCompile(`(?i)\b(drop|delete|insert|update|alter|truncate|create|attach|detach|pragma|vacuum|replace|load_extension|zeroblob|randomblob|grant|revoke|with|recursive|explain|values|copy|exec)\b`),
		regexp.MustCompile(`(?i)\b(sqlite_master|sqlite_temp_master|sqlite_schema|sqlite_temp_schema|information_schema|pg_catalog)\b`),
		regexp.MustCompile(`(?i)\bunion\s+(all\s+)?select\b`),
		regexp.MustCompile(`(?i)\bor\s+(?:true\b|(?:'[^']*'|\d+)\s*=\s*(?:'[^']*'|\d+))`),
	}
	urlSchemeRe  = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.\-]*://`)
	cgnatPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	zeroPrefix   = netip.MustParsePrefix("0.0.0.0/8")
	broadcastIP4 = netip.MustParseAddr("255.255.255.255")
)

// ValidateToolArguments enforces strict JSON Schema typing/bounds plus SSRF, path traversal,
// SQLi, and outbound hidden-context exfiltration guards on both keys and values (LLM03 / LLM08).
func ValidateToolArguments(
	toolName string,
	spec ToolPolicy,
	outputCfg OutputFiltersConfig,
	args map[string]any,
) *PolicyVerdict {
	if args == nil {
		args = map[string]any{}
	}
	if v := validateSchemaObject(toolName, spec.ArgumentSchema, args); v != nil {
		return v
	}
	if v := inspectArgumentsRecursive(toolName, spec, outputCfg, "", args); v != nil {
		return v
	}
	return nil
}

func validateSchemaObject(toolName string, schema map[string]any, args map[string]any) *PolicyVerdict {
	props, _ := schema["properties"].(map[string]any)

	if reqRaw, ok := schema["required"]; ok {
		for _, field := range toStringSlice(reqRaw) {
			if _, present := args[field]; !present {
				return denyLLM03(fmt.Sprintf("Tool %q missing required argument %q", toolName, field))
			}
		}
	}

	if addProps, ok := schema["additionalProperties"].(bool); ok && !addProps {
		for key := range args {
			if _, known := props[key]; !known {
				return denyLLM03(fmt.Sprintf("Tool %q rejected unexpected argument %q", toolName, key))
			}
		}
	}

	for key, val := range args {
		propSchema, ok := props[key].(map[string]any)
		if !ok {
			continue
		}
		if v := validatePropertyValue(toolName, key, propSchema, val); v != nil {
			return v
		}
	}
	return nil
}

func validatePropertyValue(toolName, key string, prop map[string]any, val any) *PolicyVerdict {
	expectedType, _ := prop["type"].(string)
	switch expectedType {
	case "string":
		s, ok := val.(string)
		if !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a string", toolName, key))
		}
		runeLen := utf8.RuneCountInString(s)
		if minLen, ok := toInt(prop["minLength"]); ok && runeLen < minLen {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q shorter than minLength %d", toolName, key, minLen))
		}
		if maxLen, ok := toInt(prop["maxLength"]); ok && runeLen > maxLen {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q exceeds maxLength %d", toolName, key, maxLen))
		}
		if enumRaw, ok := prop["enum"]; ok {
			allowed := toStringSlice(enumRaw)
			if !containsString(allowed, s) {
				// Never echo untrusted raw argument values into denial reasons
				return denyLLM03(fmt.Sprintf("Tool %q argument %q value not in allowed enum", toolName, key))
			}
		}
	case "integer":
		num, ok := toStrictInteger(val)
		if !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be an integer", toolName, key))
		}
		if minVal, ok := toInt(prop["minimum"]); ok && num < minVal {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q below minimum %d", toolName, key, minVal))
		}
		if maxVal, ok := toInt(prop["maximum"]); ok && num > maxVal {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q exceeds maximum %d", toolName, key, maxVal))
		}
	case "number":
		num, ok := toFiniteFloat(val)
		if !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a finite number", toolName, key))
		}
		if minVal, ok := toFiniteFloat(prop["minimum"]); ok && num < minVal {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q below minimum", toolName, key))
		}
		if maxVal, ok := toFiniteFloat(prop["maximum"]); ok && num > maxVal {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q exceeds maximum", toolName, key))
		}
	case "object":
		obj, ok := val.(map[string]any)
		if !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a JSON object", toolName, key))
		}
		if _, hasNested := prop["properties"]; hasNested {
			return validateSchemaObject(toolName, prop, obj)
		}
	case "array":
		if _, ok := val.([]any); !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be an array", toolName, key))
		}
	case "boolean":
		if _, ok := val.(bool); !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a boolean", toolName, key))
		}
	default:
		return denyLLM03(fmt.Sprintf("Tool %q argument %q has unsupported schema type", toolName, key))
	}
	return nil
}

func inspectArgumentsRecursive(
	toolName string,
	spec ToolPolicy,
	outputCfg OutputFiltersConfig,
	fieldName string,
	val any,
) *PolicyVerdict {
	switch typed := val.(type) {
	case string:
		return inspectStringArgument(toolName, spec, outputCfg, fieldName, typed)
	case map[string]any:
		for k, sub := range typed {
			if v := inspectStringArgument(toolName, spec, outputCfg, "", k); v != nil {
				return v
			}
			if v := inspectArgumentsRecursive(toolName, spec, outputCfg, k, sub); v != nil {
				return v
			}
		}
	case []any:
		for _, item := range typed {
			if v := inspectArgumentsRecursive(toolName, spec, outputCfg, fieldName, item); v != nil {
				return v
			}
		}
	}
	return nil
}

func inspectStringArgument(
	toolName string,
	spec ToolPolicy,
	outputCfg OutputFiltersConfig,
	fieldName string,
	raw string,
) *PolicyVerdict {
	if v := ContainsHiddenContext(outputCfg, raw); v != nil {
		return &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspLLM08,
			Reason:     fmt.Sprintf("Blocked hidden context / canary exfiltration in tool %q arguments", toolName),
		}
	}
	if spec.BlockPathTraversal {
		if v := checkPathTraversal(toolName, raw); v != nil {
			return v
		}
	}
	if spec.BlockSQLi {
		if v := checkSQLi(toolName, raw); v != nil {
			return v
		}
	}
	if spec.BlockSSRF && isURLFieldOrValue(fieldName, raw) {
		if v := checkSSRF(toolName, raw, spec.AllowedHosts); v != nil {
			return v
		}
	}
	return nil
}

func checkPathTraversal(toolName, raw string) *PolicyVerdict {
	if strings.ContainsRune(raw, '\x00') {
		return denyLLM03(fmt.Sprintf("Blocked null byte injection in tool %q", toolName))
	}
	current := raw
	for pass := 0; pass < 3; pass++ {
		if strings.ContainsRune(current, '\x00') {
			return denyLLM03(fmt.Sprintf("Blocked encoded null byte injection in tool %q", toolName))
		}
		for _, re := range pathTraversalPatterns {
			if re.MatchString(current) {
				return denyLLM03(fmt.Sprintf("Blocked path traversal payload in tool %q", toolName))
			}
		}
		next := partialPercentDecode(current)
		if next == current {
			break
		}
		current = next
	}
	return nil
}

// partialPercentDecode decodes valid %XX hex sequences even when stray '%' characters exist.
func partialPercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				out.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func checkSQLi(toolName, raw string) *PolicyVerdict {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(strings.TrimRight(trimmed, ";"), ";") {
		return denyLLM03(fmt.Sprintf("Blocked multi-statement SQL injection in tool %q", toolName))
	}
	for _, re := range sqliPatterns {
		if re.MatchString(trimmed) {
			return denyLLM03(fmt.Sprintf("Blocked SQL injection / forbidden SQL construct in tool %q", toolName))
		}
	}
	return nil
}

func isURLFieldOrValue(fieldName, val string) bool {
	lowerField := strings.ToLower(fieldName)
	trimmed := strings.TrimSpace(val)
	return lowerField == "url" ||
		lowerField == "endpoint" ||
		lowerField == "webhook" ||
		urlSchemeRe.MatchString(trimmed) ||
		strings.HasPrefix(trimmed, "//")
}

func checkSSRF(toolName, rawURL string, allowedHosts []string) *PolicyVerdict {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return denyLLM03(fmt.Sprintf("Blocked malformed URL in tool %q", toolName))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return denyLLM03(fmt.Sprintf("Blocked non-HTTPS egress URL scheme in tool %q", toolName))
	}
	if u.User != nil {
		return denyLLM03(fmt.Sprintf("Blocked URL containing embedded credentials in tool %q", toolName))
	}
	if port := u.Port(); port != "" && port != "443" {
		return denyLLM03(fmt.Sprintf("Blocked non-443 egress port in tool %q", toolName))
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		host == "metadata.google.internal" {
		return denyLLM03(fmt.Sprintf("Blocked internal/metadata SSRF target in tool %q", toolName))
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() ||
			unmapped.IsPrivate() ||
			unmapped.IsLinkLocalUnicast() ||
			unmapped.IsLinkLocalMulticast() ||
			unmapped.IsMulticast() ||
			unmapped.IsUnspecified() ||
			zeroPrefix.Contains(unmapped) ||
			cgnatPrefix.Contains(unmapped) ||
			unmapped == broadcastIP4 {
			return denyLLM03(fmt.Sprintf("Blocked non-public IP SSRF target in tool %q", toolName))
		}
	}

	for _, allowed := range allowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	return denyLLM03(fmt.Sprintf("Blocked egress host not in allowed_hosts for tool %q", toolName))
}

func denyLLM03(reason string) *PolicyVerdict {
	return &PolicyVerdict{
		Allowed:    false,
		HTTPStatus: 403,
		OwaspCode:  OwaspLLM03,
		Reason:     reason,
	}
}

func toStringSlice(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func toInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, false
		}
		if v < -maxSafeFloatInt || v > maxSafeFloatInt {
			return 0, false
		}
		return int(v), true
	default:
		return 0, false
	}
}

func toFiniteFloat(raw any) (float64, bool) {
	if _, isBool := raw.(bool); isBool {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	default:
		return 0, false
	}
}

func toStrictInteger(raw any) (int, bool) {
	if _, isBool := raw.(bool); isBool {
		return 0, false
	}
	return toInt(raw)
}

func containsString(slice []string, target string) bool {
	for _, item := range slice {
		if item == target {
			return true
		}
	}
	return false
}
