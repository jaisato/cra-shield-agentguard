"""Application Use Cases orchestrating K8s/Kyverno audits & offline Falco noise benchmarks."""

from __future__ import annotations

from dataclasses import dataclass

from k8s_security_validator.domain import (
    AdmissionVerdict,
    FalcoNoiseMetrics,
    ManifestRepositoryPort,
    SignatureAttestationPort,
    audit_k8s_manifests,
    audit_kyverno_policies,
    build_synthetic_syscall_trace,
    evaluate_falco_rules_against_trace,
    evaluate_pod_against_kyverno,
    validate_falco_ruleset_structure,
)


@dataclass(frozen=True, slots=True)
class FalcoTuningComparison:
    """Before-vs-after offline Falco noise comparison."""

    baseline: FalcoNoiseMetrics
    tuned: FalcoNoiseMetrics


class AuditClusterSecurityUseCase:
    """Audits Kubernetes manifests, Zero-Trust NetworkPolicies, and Kyverno ClusterPolicies."""

    def __init__(self, repo: ManifestRepositoryPort) -> None:
        self._repo = repo

    def execute(self) -> list[str]:
        violations = audit_k8s_manifests(self._repo.load_k8s_manifests())
        violations.extend(audit_kyverno_policies(self._repo.load_kyverno_policies()))
        return violations


class EvaluateAdmissionFixtureUseCase:
    """Evaluates a Pod fixture against the repository's actual Kyverno ClusterPolicies."""

    def __init__(
        self,
        repo: ManifestRepositoryPort,
        attestations: SignatureAttestationPort,
    ) -> None:
        self._repo = repo
        self._attestations = attestations

    def execute(self, fixture_filename: str) -> AdmissionVerdict:
        pod = self._repo.load_pod_fixture(fixture_filename)
        policies = self._repo.load_kyverno_policies()
        return evaluate_pod_against_kyverno(pod, policies, self._attestations)


class BenchmarkFalcoTuningUseCase:
    """Validates baseline & tuned Falco YAML files and compares simulated alert noise."""

    def __init__(self, repo: ManifestRepositoryPort) -> None:
        self._repo = repo

    def execute(self) -> tuple[list[str], FalcoTuningComparison]:
        baseline_rules = self._repo.load_falco_ruleset("rules-baseline.yaml")
        tuned_rules = self._repo.load_falco_ruleset("rules-tuned.yaml")
        errors = validate_falco_ruleset_structure(baseline_rules)
        errors.extend(validate_falco_ruleset_structure(tuned_rules))

        trace = build_synthetic_syscall_trace()
        before = evaluate_falco_rules_against_trace(baseline_rules, trace, label="baseline")
        after = evaluate_falco_rules_against_trace(tuned_rules, trace, label="tuned")
        return errors, FalcoTuningComparison(baseline=before, tuned=after)
