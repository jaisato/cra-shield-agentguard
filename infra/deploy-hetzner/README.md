# Production Deployment Guide — Hetzner EU VPS + Cloudflare (`cra-shield-agentguard.jasato.com`)

This guide deploys **CRA-Shield & AgentGuard** on an EU-resident Hetzner Cloud VPS (e.g., **CX22** x86_64 or **CAX11** arm64 in Falkenstein/Nuremberg/Helsinki — multi-arch images are published for both `linux/amd64` and `linux/arm64`) fronted by **Cloudflare** at `https://cra-shield-agentguard.jasato.com`.

## 1. Provision & Bootstrap the Hetzner VPS (Ubuntu 24.04 LTS)

```bash
# Option A: Direct Caddy Auto-TLS behind Cloudflare Orange Cloud (Full Strict SSL)
sudo bash infra/deploy-hetzner/bootstrap-vps.sh

# Option B (Recommended): Cloudflare Zero Trust Tunnel — keeps ports 80/443 closed on VPS!
sudo bash infra/deploy-hetzner/bootstrap-vps.sh --tunnel-only
```

## 2. Configure Production Secrets (`/opt/cra-shield-agentguard/.env`)

```bash
cp .env.prod.example /opt/cra-shield-agentguard/.env
chown deploy:deploy /opt/cra-shield-agentguard/.env
chmod 0600 /opt/cra-shield-agentguard/.env
```

Generate cryptographically strong secrets (never reuse dev placeholders — `agentguard` refuses to start in `APP_ENV=production` with weak/placeholder keys):

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "REDIS_PASSWORD=$(openssl rand -hex 24)"
echo "AGENTGUARD_JWT_SECRET=$(openssl rand -hex 32)"
echo "AGENTGUARD_AGENT_SECRET=$(openssl rand -hex 32)"
echo "CRA_CORRELATOR_API_KEY=$(openssl rand -hex 24)"
```

> **Production Security Defaults**:
> - `APP_ENV=production`
> - `AGENT_MODE=hardened`
> - `ALLOW_BASELINE_MODE=false` (set `true` only if hosting a public Before-vs-After demo sandbox)
> - `AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER=false` (AgentGuard refuses startup in production if `true`!)

## 3. Cloudflare DNS / Tunnel Setup (`cra-shield-agentguard.jasato.com`)

- **Option A (Cloudflare Proxied DNS + Caddy TLS)**:
  1. Create an `A` record for `cra-shield-agentguard.jasato.com` -> Hetzner VPS IPv4 (Proxied / Orange Cloud).
  2. Set Cloudflare SSL/TLS mode to **Full (Strict)** and enable **Always Use HTTPS** + **HSTS**.
- **Option B (Cloudflare Zero Trust Tunnel — Zero Open Inbound Ports)**:
  1. In Cloudflare Zero Trust -> Networks -> Tunnels, create a tunnel and point public hostname `cra-shield-agentguard.jasato.com` to service `http://posture-console:8080`.
  2. Store the tunnel token in `CLOUDFLARE_TUNNEL_TOKEN` inside `/opt/cra-shield-agentguard/.env`.
  3. Deploy with `--profile cloudflare-tunnel`.

## 4. Automated Verified CD Pipeline (`.github/workflows/deploy-hetzner.yml`)

Configure the following GitHub Actions Environment (`production`) secrets:

| Secret | Purpose |
| --- | --- |
| `HETZNER_HOST` | VPS IPv4 or SSH hostname |
| `HETZNER_SSH_USER` | Non-root deploy user (`deploy`) |
| `HETZNER_SSH_KEY` | Dedicated Ed25519 SSH private key for `deploy` |
| `HETZNER_SSH_KNOWN_HOSTS` | Output of `ssh-keyscan -t ed25519 <HETZNER_HOST>` (prevents MITM) |
| `GHCR_READ_TOKEN` | Read-only `read:packages` token for pulling private GHCR images on the VPS |

Every deployment run performs **Cosign keyless OIDC signature & CycloneDX SBOM attestation verification** on all 5 GHCR images **before** connecting to the Hetzner VPS over SSH, then verifies `https://cra-shield-agentguard.jasato.com/healthz`.

## 5. Rollback & Secret Rotation Runbook

- **Rollback to previous signed release**: Re-run `deploy-hetzner.yml` with the previous `release_version` tag (e.g., `v0.1.0`), or on the VPS run:
  ```bash
  cd /opt/cra-shield-agentguard
  IMAGE_TAG=v0.1.0 docker compose --env-file .env \
    -f docker-compose.yml -f infra/deploy-hetzner/docker-compose.prod.yml up -d
  ```
- **Secret rotation**: Update `AGENTGUARD_JWT_SECRET` / `AGENTGUARD_AGENT_SECRET` / `CRA_CORRELATOR_API_KEY` in `/opt/cra-shield-agentguard/.env` and recreate the affected containers (`docker compose up -d --force-recreate agentguard cra-correlator`). All existing short-lived JWTs invalidate immediately.
