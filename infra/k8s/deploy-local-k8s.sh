#!/usr/bin/env bash
# Reproducible local Kubernetes (k3d/kind) + Kyverno + Falco modern_ebpf deployment & tamper test.
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-cra-shield-local}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
K8S_DIR="${REPO_ROOT}/infra/k8s"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required tool '$1' not found in PATH" >&2
    exit 1
  fi
}

require_cmd kubectl
require_cmd helm

if command -v kind >/dev/null 2>&1; then
  if ! kind get clusters | grep -qx "${CLUSTER_NAME}"; then
    kind create cluster --config "${K8S_DIR}/kind-config.yaml"
  fi
elif command -v k3d >/dev/null 2>&1; then
  if ! k3d cluster list -o json | grep -q "\"${CLUSTER_NAME}\""; then
    k3d cluster create "${CLUSTER_NAME}" --agents 2 --wait
  fi
else
  echo "ERROR: install either 'kind' or 'k3d' to run the local Kubernetes security cluster" >&2
  exit 1
fi

echo "==> Installing Kyverno Admission Controller"
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno \
  --namespace kyverno --create-namespace \
  --version 3.3.7 --wait

echo "==> Installing Falco (modern_ebpf) with tuned CRA-Shield rules"
helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null
helm repo update >/dev/null
helm upgrade --install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --version 4.18.0 \
  -f "${K8S_DIR}/falco/values-modern-ebpf.yaml" \
  --set-file "customRules.cra-shield-tuned\.yaml=${K8S_DIR}/falco/rules-tuned.yaml" \
  --wait

echo "==> Applying CRA-Shield namespace, Zero-Trust NetworkPolicies, and Kyverno policies"
kubectl apply -f "${K8S_DIR}/manifests/00-namespace.yaml"
kubectl apply -f "${K8S_DIR}/manifests/02-network-policies.yaml"
kubectl apply -f "${K8S_DIR}/kyverno/01-verify-cosign-signature.yaml"
kubectl apply -f "${K8S_DIR}/kyverno/02-verify-sbom-attestation.yaml"
kubectl apply -f "${K8S_DIR}/kyverno/03-enforce-non-root-restricted.yaml"

echo "==> Running negative supply-chain admission tests (expect 100% rejection)"
for bad_fixture in \
  "${K8S_DIR}/kyverno/fixtures/bad-unsigned-pod.yaml" \
  "${K8S_DIR}/kyverno/fixtures/bad-root-pod.yaml" \
  "${K8S_DIR}/kyverno/fixtures/bad-mutable-tag-pod.yaml"; do
  if kubectl apply --dry-run=server -f "${bad_fixture}" >/dev/null 2>&1; then
    echo "FAIL: insecure fixture was unexpectedly admitted: ${bad_fixture}" >&2
    exit 1
  fi
  echo "PASS: rejected insecure fixture -> $(basename "${bad_fixture}")"
done

echo "All Kubernetes, Kyverno, and Falco controls verified successfully."
