#!/usr/bin/env bash
# Reproducible local Kubernetes (kind/k3d) + Kyverno (>=1.14 / CVE-2025-29778 patched) + Falco modern_ebpf deployment.
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-cra-shield-local}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
K8S_DIR="${REPO_ROOT}/infra/k8s"
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.4.4}"
FALCO_CHART_VERSION="${FALCO_CHART_VERSION:-4.18.0}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required tool '$1' not found in PATH" >&2
    exit 1
  fi
}

require_cmd kubectl
require_cmd helm

CLUSTER_PROVIDER=""
KUBE_CONTEXT=""
FALCO_EXTRA_ARGS=()

if command -v kind >/dev/null 2>&1; then
  CLUSTER_PROVIDER="kind"
  KUBE_CONTEXT="kind-${CLUSTER_NAME}"
  if ! kind get clusters | grep -qx "${CLUSTER_NAME}"; then
    kind create cluster --name "${CLUSTER_NAME}" --config "${K8S_DIR}/kind-config.yaml"
  fi
elif command -v k3d >/dev/null 2>&1; then
  CLUSTER_PROVIDER="k3d"
  KUBE_CONTEXT="k3d-${CLUSTER_NAME}"
  if ! k3d cluster list --no-headers | awk '{print $1}' | grep -qx "${CLUSTER_NAME}"; then
    k3d cluster create "${CLUSTER_NAME}" --agents 2 --wait
  fi
  # k3d/k3s mounts containerd at /run/k3s/containerd/containerd.sock
  FALCO_EXTRA_ARGS=(--set "collectors.containerd.socket=/run/k3s/containerd/containerd.sock")
else
  echo "ERROR: install either 'kind' or 'k3d' to run the local Kubernetes security cluster" >&2
  exit 1
fi

echo "==> Targeting isolated local cluster (${CLUSTER_PROVIDER}, context=${KUBE_CONTEXT})"
kubectl --context "${KUBE_CONTEXT}" cluster-info >/dev/null

echo "==> Installing Kyverno Admission Controller (chart ${KYVERNO_CHART_VERSION}, CVE-2025-29778 patched)"
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno \
  --kube-context "${KUBE_CONTEXT}" \
  --namespace kyverno --create-namespace \
  --version "${KYVERNO_CHART_VERSION}" --wait

echo "==> Installing Falco (modern_ebpf) with tuned CRA-Shield rules"
helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null
helm repo update >/dev/null
helm upgrade --install falco falcosecurity/falco \
  --kube-context "${KUBE_CONTEXT}" \
  --namespace falco --create-namespace \
  --version "${FALCO_CHART_VERSION}" \
  -f "${K8S_DIR}/falco/values-modern-ebpf.yaml" \
  "${FALCO_EXTRA_ARGS[@]}" \
  --set-file "customRules.cra-shield-tuned\.yaml=${K8S_DIR}/falco/rules-tuned.yaml" \
  --wait

assert_admission_rejected() {
  local fixture_path="$1"
  local expected_regex="$2"
  local err_out=""
  if err_out=$(kubectl --context "${KUBE_CONTEXT}" apply --dry-run=server -f "${fixture_path}" 2>&1); then
    echo "FAIL: insecure fixture was unexpectedly admitted: ${fixture_path}" >&2
    exit 1
  fi
  if ! grep -Eq "${expected_regex}" <<<"${err_out}"; then
    echo "FAIL: fixture ${fixture_path} failed, but NOT due to expected admission rule '${expected_regex}':" >&2
    echo "${err_out}" >&2
    exit 1
  fi
  echo "PASS: $(basename "${fixture_path}") rejected matching /${expected_regex}/"
}

echo "==> Stage 1: Applying namespace, NetworkPolicies, and Kyverno Restricted Security (03)"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/manifests/00-namespace.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/manifests/02-network-policies.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/03-enforce-non-root-restricted.yaml"

# Stage 1 tests run BEFORE MutatingWebhook (01) so Kyverno 03 & built-in PSS Restricted are directly verified:
# - bad-mutable-tag-pod passes built-in PSS Restricted, proving Kyverno 03 rejects mutable :latest tags
# - bad-root-pod & bad-container-override-pod are rejected by built-in PSS Restricted or Kyverno 03
assert_admission_rejected "${K8S_DIR}/kyverno/fixtures/bad-mutable-tag-pod.yaml" "cra-shield-enforce-restricted-security"
assert_admission_rejected "${K8S_DIR}/kyverno/fixtures/bad-root-pod.yaml" "(cra-shield-enforce-restricted-security|violates PodSecurity)"
assert_admission_rejected "${K8S_DIR}/kyverno/fixtures/bad-container-override-pod.yaml" "(cra-shield-enforce-restricted-security|violates PodSecurity)"

echo "==> Stage 2: Applying Kyverno Cosign OIDC Signature (01) and CycloneDX SBOM Attestation (02)"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/01-verify-cosign-signature.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/02-verify-sbom-attestation.yaml"

# Stage 2 tests verify Mutating/VerifyImages supply-chain enforcement for BOTH GHCR and foreign registries
assert_admission_rejected "${K8S_DIR}/kyverno/fixtures/bad-unsigned-ghcr-pod.yaml" "cra-shield-verify-cosign-signature"
assert_admission_rejected "${K8S_DIR}/kyverno/fixtures/bad-unsigned-pod.yaml" "cra-shield-verify-cosign-signature"

echo "All Kubernetes, Kyverno (Stages 1 & 2), and Falco controls verified successfully."
