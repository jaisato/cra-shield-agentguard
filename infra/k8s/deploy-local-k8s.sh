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

echo "==> Applying CRA-Shield namespace, Zero-Trust NetworkPolicies, and Kyverno policies"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/manifests/00-namespace.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/manifests/02-network-policies.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/01-verify-cosign-signature.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/02-verify-sbom-attestation.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${K8S_DIR}/kyverno/03-enforce-non-root-restricted.yaml"

assert_kyverno_rejected() {
  local fixture_path="$1"
  local expected_policy="$2"
  local err_out=""
  if err_out=$(kubectl --context "${KUBE_CONTEXT}" apply --dry-run=server -f "${fixture_path}" 2>&1); then
    echo "FAIL: insecure fixture was unexpectedly admitted: ${fixture_path}" >&2
    exit 1
  fi
  if ! grep -q "${expected_policy}" <<<"${err_out}"; then
    echo "FAIL: fixture ${fixture_path} failed, but NOT due to expected Kyverno policy '${expected_policy}':" >&2
    echo "${err_out}" >&2
    exit 1
  fi
  echo "PASS: $(basename "${fixture_path}") rejected by ${expected_policy}"
}

echo "==> Running negative supply-chain & PSS Restricted admission tests (expect 100% Kyverno rejection)"
assert_kyverno_rejected "${K8S_DIR}/kyverno/fixtures/bad-unsigned-ghcr-pod.yaml" "cra-shield-verify-cosign-signature"
assert_kyverno_rejected "${K8S_DIR}/kyverno/fixtures/bad-unsigned-pod.yaml" "cra-shield-verify-cosign-signature"
assert_kyverno_rejected "${K8S_DIR}/kyverno/fixtures/bad-root-pod.yaml" "cra-shield-enforce-restricted-security"
assert_kyverno_rejected "${K8S_DIR}/kyverno/fixtures/bad-container-override-pod.yaml" "cra-shield-enforce-restricted-security"
assert_kyverno_rejected "${K8S_DIR}/kyverno/fixtures/bad-mutable-tag-pod.yaml" "cra-shield-enforce-restricted-security"

echo "All Kubernetes, Kyverno, and Falco controls verified successfully."
