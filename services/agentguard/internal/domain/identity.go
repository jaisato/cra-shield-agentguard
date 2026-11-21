package domain

import (
	"fmt"
	"strings"
)

// ResolveEffectiveIdentity computes the least-agency intersection of Human User + Agent NHI
// credentials against policy grants (OWASP ASI03).
func ResolveEffectiveIdentity(
	policy *Policy,
	user UserClaims,
	agent AgentClaims,
	claimedRole string,
	claimedAgentID string,
) (EffectiveIdentity, *PolicyVerdict) {
	role := strings.ToLower(strings.TrimSpace(user.Role))
	agentID := strings.TrimSpace(agent.AgentID)

	if cr := strings.ToLower(strings.TrimSpace(claimedRole)); cr != "" && cr != role {
		return EffectiveIdentity{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("X-User-Role header %q does not match verified token role %q", cr, role),
		}
	}
	if ca := strings.TrimSpace(claimedAgentID); ca != "" && ca != agentID {
		return EffectiveIdentity{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("X-Agent-Id header %q does not match verified NHI token %q", ca, agentID),
		}
	}

	policyRoleScopes, ok := policy.Identities.UserRoles[role]
	if !ok {
		return EffectiveIdentity{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("Unregistered human role %q denied by default-deny policy", role),
		}
	}
	policyAgentGrant, ok := policy.Identities.AgentGrants[agentID]
	if !ok {
		return EffectiveIdentity{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("Unregistered agent NHI %q denied by default-deny policy", agentID),
		}
	}

	// Intersect policy role scopes with scopes embedded in the human JWT (fail-closed if token empty).
	policyScopeSet := sliceToSet(policyRoleScopes)
	effectiveScopes := make(map[string]struct{})
	for _, s := range user.Scopes {
		if _, allowed := policyScopeSet[s]; allowed {
			effectiveScopes[s] = struct{}{}
		}
	}

	// Intersect policy agent allowed_tools with tools embedded in the agent NHI JWT.
	policyToolSet := sliceToSet(policyAgentGrant.AllowedTools)
	effectiveTools := make(map[string]struct{})
	for _, t := range agent.AllowedTools {
		if _, allowed := policyToolSet[t]; allowed {
			effectiveTools[t] = struct{}{}
		}
	}

	// Effective max delegated risk is the minimum of policy cap and token cap.
	maxRisk := policyAgentGrant.MaxDelegatedRisk
	if agent.MaxDelegatedRisk.Rank() < 0 {
		return EffectiveIdentity{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("Invalid max_delegated_risk %q in agent NHI token", agent.MaxDelegatedRisk),
		}
	}
	if agent.MaxDelegatedRisk.Rank() < maxRisk.Rank() {
		maxRisk = agent.MaxDelegatedRisk
	}

	return EffectiveIdentity{
		UserSubject:      user.Subject,
		UserRole:         role,
		AgentID:          agentID,
		EffectiveScopes:  effectiveScopes,
		AllowedTools:     effectiveTools,
		MaxDelegatedRisk: maxRisk,
	}, nil
}

// AuthorizeTool checks whether EffectiveIdentity is permitted to execute toolName.
func AuthorizeTool(id EffectiveIdentity, policy *Policy, toolName string) (ToolPolicy, *PolicyVerdict) {
	spec, exists := policy.Tools[toolName]
	if !exists {
		return ToolPolicy{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspLLM03,
			Reason:     fmt.Sprintf("Tool %q is not in AgentGuard allowlist (default-deny)", toolName),
		}
	}
	if _, ok := id.AllowedTools[toolName]; !ok {
		return ToolPolicy{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason:     fmt.Sprintf("Agent NHI %q is not granted access to tool %q", id.AgentID, toolName),
		}
	}
	if spec.RiskLevel.Rank() > id.MaxDelegatedRisk.Rank() {
		return ToolPolicy{}, &PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  OwaspASI03,
			Reason: fmt.Sprintf(
				"Tool %q risk level %q exceeds agent %q max delegated risk %q",
				toolName, spec.RiskLevel, id.AgentID, id.MaxDelegatedRisk,
			),
		}
	}
	for _, reqScope := range spec.RequiredScopes {
		if _, hasScope := id.EffectiveScopes[reqScope]; !hasScope {
			return ToolPolicy{}, &PolicyVerdict{
				Allowed:    false,
				HTTPStatus: 403,
				OwaspCode:  OwaspASI03,
				Reason: fmt.Sprintf(
					"Caller role %q lacks required scope %q for tool %q",
					id.UserRole, reqScope, toolName,
				),
			}
		}
	}
	return spec, nil
}

func sliceToSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		set[item] = struct{}{}
	}
	return set
}
