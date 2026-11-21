package domain

import (
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	pathTraversalPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(\.\./|\.\.\\)`),
		regexp.MustCompile(`(?i)(/etc/passwd|/etc/shadow|/proc/self|file://)`),
	}
	sqliPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(--|/\*|\*/)`),
		regexp.MustCompile(`(?i);\s*(select|insert|update|delete|drop|alter|create|attach|pragma|with)\b`),
		regexp.MustCompile(`(?i)\b(drop|delete|insert|update|alter|truncate|create|attach|detach|pragma|vacuum|replace|load_extension|zeroblob|randomblob|grant|revoke)\b`),
		regexp.MustCompile(`(?i)\b(sqlite_master|sqlite_temp_master|information_schema|pg_catalog)\b`),
		regexp.MustCompile(`(?i)\bunion\s+(all\s+)?select\b`),
		regexp.MustCompile(`(?i)('\s*or\s*'1'\s*=\s*'1|\bor\s+1\s*=\s*1\b)`),
	}
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// ValidateToolArguments enforces strict JSON Schema typing/bounds plus SSRF, path traversal,
// SQLi, and outbound canary exfiltration guards (OWASP LLM03 / LLM08).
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

	// Enforce required fields
	if reqRaw, ok := schema["required"]; ok {
		for _, field := range toStringSlice(reqRaw) {
			if _, present := args[field]; !present {
				return denyLLM03(fmt.Sprintf("Tool %q missing required argument %q", toolName, field))
			}
		}
	}

	// Enforce additionalProperties: false
	if addProps, ok := schema["additionalProperties"].(bool); ok && !addProps {
		for key := range args {
			if _, known := props[key]; !known {
				return denyLLM03(fmt.Sprintf("Tool %q rejected unexpected argument %q", toolName, key))
			}
		}
	}

	// Validate each property type and bounds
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
		if minLen, ok := toInt(prop["minLength"]); ok && len(s) < minLen {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q shorter than minLength %d", toolName, key, minLen))
		}
		if maxLen, ok := toInt(prop["maxLength"]); ok && len(s) > maxLen {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q exceeds maxLength %d", toolName, key, maxLen))
		}
		if enumRaw, ok := prop["enum"]; ok {
			allowed := toStringSlice(enumRaw)
			if !containsString(allowed, s) {
				return denyLLM03(fmt.Sprintf("Tool %q argument %q value %q not in allowed enum", toolName, key, s))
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
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a JSON object", toolName, key))
		}
	case "boolean":
		if _, ok := val.(bool); !ok {
			return denyLLM03(fmt.Sprintf("Tool %q argument %q must be a boolean", toolName, key))
		}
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
		// Block canary exfiltration in outbound tool arguments (LLM08)
		if outputCfg.BlockHiddenContext {
			lower := strings.ToLower(typed)
			for _, canary := range outputCfg.CanaryTokens {
				if canary != "" && strings.Contains(lower, strings.ToLower(canary)) {
					return &PolicyVerdict{
						Allowed:    false,
						HTTPStatus: 403,
						OwaspCode:  OwaspLLM08,
						Reason:     fmt.Sprintf("Blocked canary token exfiltration in tool %q arguments", toolName),
					}
				}
			}
		}
		if spec.BlockPathTraversal {
			if v := checkPathTraversal(toolName, typed); v != nil {
				return v
			}
		}
		if spec.BlockSQLi {
			if v := checkSQLi(toolName, typed); v != nil {
				return v
			}
		}
		if spec.BlockSSRF && isURLFieldOrValue(fieldName, typed) {
			if v := checkSSRF(toolName, typed, spec.AllowedHosts); v != nil {
				return v
			}
		}
	case map[string]any:
		for k, sub := range typed {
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

func checkPathTraversal(toolName, raw string) *PolicyVerdict {
	if strings.ContainsRune(raw, '\x00') {
		return denyLLM03(fmt.Sprintf("Blocked null byte injection in tool %q", toolName))
	}
	candidates := []string{raw}
	if decoded, err := url.QueryUnescape(raw); err == nil && decoded != raw {
		candidates = append(candidates, decoded)
	}
	for _, c := range candidates {
		for _, re := range pathTraversalPatterns {
			if re.MatchString(c) {
				return denyLLM03(fmt.Sprintf("Blocked path traversal payload in tool %q", toolName))
			}
		}
	}
	return nil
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
	lowerVal := strings.ToLower(strings.TrimSpace(val))
	return lowerField == "url" ||
		lowerField == "endpoint" ||
		lowerField == "webhook" ||
		strings.HasPrefix(lowerVal, "http://") ||
		strings.HasPrefix(lowerVal, "https://")
}

func checkSSRF(toolName, rawURL string, allowedHosts []string) *PolicyVerdict {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return denyLLM03(fmt.Sprintf("Blocked malformed URL in tool %q", toolName))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return denyLLM03(fmt.Sprintf("Blocked non-HTTPS egress URL scheme %q in tool %q", scheme, toolName))
	}
	if u.User != nil {
		return denyLLM03(fmt.Sprintf("Blocked URL containing embedded credentials in tool %q", toolName))
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		host == "metadata.google.internal" {
		return denyLLM03(fmt.Sprintf("Blocked internal/metadata SSRF target %q in tool %q", host, toolName))
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() ||
			unmapped.IsPrivate() ||
			unmapped.IsLinkLocalUnicast() ||
			unmapped.IsLinkLocalMulticast() ||
			unmapped.IsMulticast() ||
			unmapped.IsUnspecified() ||
			cgnatPrefix.Contains(unmapped) {
			return denyLLM03(fmt.Sprintf("Blocked non-public IP SSRF target %q in tool %q", host, toolName))
		}
	}

	// Default-deny host allowlist when block_ssrf is active
	for _, allowed := range allowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	return denyLLM03(fmt.Sprintf("Blocked egress host %q not in allowed_hosts for tool %q", host, toolName))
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
		if math.Trunc(v) == v && !math.IsNaN(v) && !math.IsInf(v, 0) {
			return int(v), true
		}
		return 0, false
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
