# Production Deployment Guide — Hetzner EU VPS + Cloudflare (`cra-shield-agentguard.jasato.com`)

This guide deploys **CRA-Shield & AgentGuard** on an EU-resident Hetzner Cloud VPS (e.g., **CX22** x86_64 or **CAX11** arm64 in Falkenstein/Nuremberg/Helsinki — multi-arch images are published for both `linux/amd64` and `linux/arm64`) fronted by **Cloudflare** at `https://cra-shield-agentguard.jasato.com`.

## 1. Provision & Bootstrap the Hetzner VPS (Ubuntu 24.04 LTS)

```bash
# Option A: Direct Caddy Auto-TLS behind Cloudflare Orange Cloud (opens 80/443)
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

> **Important**: Update the embedded credentials in `DATABASE_URL` and `REDIS_URL` inside `/opt/cra-shield-agentguard/.env` so they match the generated `POSTGRES_PASSWORD` and `REDIS_PASSWORD` values (`agentguard` authenticates to Redis using the password parsed from `REDIS_URL`).

> **Production Security Defaults**:
> - `APP_ENV=production` (enforced on `target-agent`, `cra-correlator`, and `agentguard`)
> - `AGENT_MODE=hardened`
> - `ALLOW_BASELINE_MODE=false` (set `true` only if hosting a public Before-vs-After demo sandbox)
> - `AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER=false` (AgentGuard refuses startup in production if `true`!)
> - `GITHUB_ISSUE_TOKEN=` (empty keeps `DryRunIssueTrackerAdapter` active; set a fine-grained `issues:write` PAT only when live GitHub Issue creation is desired)

## 3. Cloudflare DNS / Tunnel Setup (`cra-shield-agentguard.jasato.com`)

`infra/deploy-hetzner/docker-compose.prod.yml` uses **two mutually exclusive edge profiles** (`cloudflare-tunnel` vs `direct-tls`) so `caddy` never starts or binds host ports 80/443 when running in tunnel-only mode:

- **Option B (Recommended — Cloudflare Zero Trust Tunnel, Zero Open Inbound Ports)**:
  1. In Cloudflare Zero Trust -> Networks -> Tunnels, create a tunnel and point public hostname `cra-shield-agentguard.jasato.com` to service `http://posture-console:8080`.
  2. Store the tunnel token in `CLOUDFLARE_TUNNEL_TOKEN` inside `/opt/cra-shield-agentguard/.env`.
  3. Deploy with `--profile cloudflare-tunnel` (default `use_cloudflare_tunnel: true` in `.github/workflows/deploy-hetzner.yml`).
- **Option A (Cloudflare Proxied DNS + Direct Caddy TLS `--profile direct-tls`)**:
  1. Create an `A` record for `cra-shield-agentguard.jasato.com` -> Hetzner VPS IPv4 (Proxied / Orange Cloud).
  2. Set Cloudflare SSL/TLS mode to **Full (Strict)** and enable **Always Use HTTPS** + **HSTS**.
  3. **Initial ACME Issuance Caveat**: Behind Cloudflare Proxied + *Always Use HTTPS*, TLS-ALPN-01 is terminated by Cloudflare and HTTP-01 is 301-redirected. Either install a **Cloudflare Origin Certificate** in Caddy (recommended for Orange Cloud) or add a Cloudflare Configuration Rule exempting `/.well-known/acme-challenge/*` from *Always Use HTTPS* so Caddy can complete HTTP-01 issuance.
  4. Deploy with `--profile direct-tls` (`use_cloudflare_tunnel: false` in `.github/workflows/deploy-hetzner.yml`).

## 4. Automated Cosign-Verified CD Pipeline (`.github/workflows/deploy-hetzner.yml`)

Configure the following GitHub Actions Environment (`production`) secrets:

| Secret | Purpose |
| --- | --- |
| `HETZNER_HOST` | VPS IPv4 or SSH hostname |
| `HETZNER_SSH_USER` | Non-root deploy user (`deploy`) |
| `HETZNER_SSH_KEY` | Dedicated Ed25519 SSH private key for `deploy` |
| `HETZNER_SSH_KNOWN_HOSTS` | Output of `ssh-keyscan -t ed25519 <HETZNER_HOST>` (prevents MITM) |
| `GHCR_READ_TOKEN` | Read-only `read:packages` token for pulling private GHCR images on the VPS (logged out via `EXIT` trap after pull) |

Every deployment run resolves each image's immutable **`@sha256:`** digest, performs **Cosign keyless OIDC signature & CycloneDX SBOM attestation verification** on all 5 pinned digests **before** connecting to the Hetzner VPS over SSH, deploys **only those verified `@sha256:` digests** (eliminating tag-to-digest TOCTOU), logs out of GHCR on exit, and smoke-tests `https://cra-shield-agentguard.jasato.com/healthz`.

## 5. Rollback & Secret Rotation Runbook

- **Rollback to previous signed release (Preferred — re-verifies Cosign digests)**: Re-run GitHub Actions workflow `Deploy Production to Hetzner VPS` with the previous signed `release_version` tag (e.g., `v0.1.0`).
- **Emergency Manual Rollback on VPS** (pass the active profile: `--profile cloudflare-tunnel` or `--profile direct-tls`):
  ```bash
  cd /opt/cra-shield-agentguard
  IMAGE_TAG=v0.1.0 docker compose --env-file .env \
    -f docker-compose.yml -f infra/deploy-hetzner/docker-compose.prod.yml \
    --profile cloudflare-tunnel up -d --remove-orphans
  ```
- **Secret rotation**: Update `AGENTGUARD_JWT_SECRET` / `AGENTGUARD_AGENT_SECRET` / `CRA_CORRELATOR_API_KEY` in `/opt/cra-shield-agentguard/.env` and recreate the affected containers (`docker compose --env-file .env -f docker-compose.yml -f infra/deploy-hetzner/docker-compose.prod.yml --profile cloudflare-tunnel up -d --force-recreate agentguard cra-correlator`). All existing short-lived JWTs invalidate immediately.
