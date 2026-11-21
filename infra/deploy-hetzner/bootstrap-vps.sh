#!/usr/bin/env bash
# Idempotent Hetzner Cloud Ubuntu 24.04 LTS VPS bootstrap for CRA-Shield & AgentGuard.
# Usage (as root on a fresh CX22 / CAX11 VPS):
#   sudo bash infra/deploy-hetzner/bootstrap-vps.sh [--tunnel-only]

set -euo pipefail

TUNNEL_ONLY=false
for arg in "$@"; do
  case "$arg" in
    --tunnel-only)
      TUNNEL_ONLY=true
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--tunnel-only]" >&2
      exit 2
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "This script must be run as root (use sudo)." >&2
  exit 1
fi

DEPLOY_USER="deploy"
DEPLOY_DIR="/opt/cra-shield-agentguard"

echo "[1/6] Installing baseline OS security packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg ufw fail2ban unattended-upgrades jq

echo "[2/6] Installing native Docker Engine & Compose v2 from official Docker APT repo..."
install -m 0755 -d /etc/apt/keyrings
if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
fi

ARCH="$(dpkg --print-architecture)"
# shellcheck source=/dev/null
UBUNTU_SUITE="$(. /etc/os-release && printf '%s' "${UBUNTU_CODENAME:-$VERSION_CODENAME}")"
cat <<EOF >/etc/apt/sources.list.d/docker.list
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${UBUNTU_SUITE} stable
EOF

apt-get update -qq
apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

echo "[3/6] Configuring Docker daemon log rotation & hardening defaults..."
install -m 0755 -d /etc/docker
cat <<'EOF' >/etc/docker/daemon.json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "live-restore": true,
  "no-new-privileges": true
}
EOF
systemctl enable docker
# Restart (not SIGHUP reload) so no-new-privileges and log-driver take effect immediately.
systemctl restart docker

echo "[4/6] Creating dedicated non-root deploy user and ${DEPLOY_DIR}..."
if ! id -u "$DEPLOY_USER" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash --groups docker "$DEPLOY_USER"
else
  usermod -aG docker "$DEPLOY_USER"
fi
install -d -m 0750 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$DEPLOY_DIR"
install -d -m 0750 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "${DEPLOY_DIR}/infra/deploy-hetzner"

echo "[5/6] Configuring UFW firewall (default deny incoming)..."
ufw --force default deny incoming
ufw --force default allow outgoing
ufw allow OpenSSH
if [[ "$TUNNEL_ONLY" == "false" ]]; then
  ufw allow 80/tcp
  ufw allow 443/tcp
else
  # Remove any previously opened HTTP/HTTPS rules when transitioning to --tunnel-only
  ufw --force delete allow 80/tcp >/dev/null 2>&1 || true
  ufw --force delete allow 443/tcp >/dev/null 2>&1 || true
fi
ufw --force enable

echo "[6/6] Enabling fail2ban & deterministic unattended security upgrades..."
systemctl enable --now fail2ban
cat <<'EOF' >/etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
dpkg-reconfigure -f noninteractive unattended-upgrades

echo "Bootstrap complete! Next steps:"
echo "  1. Add SSH public key to /home/${DEPLOY_USER}/.ssh/authorized_keys"
echo "  2. Populate ${DEPLOY_DIR}/.env from .env.prod.example (chmod 0600, owned by ${DEPLOY_USER})"
echo "  3. Trigger GitHub Actions workflow 'Deploy Production to Hetzner VPS' with a signed release tag."
