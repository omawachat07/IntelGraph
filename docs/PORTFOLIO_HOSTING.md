# IntelGraph — Portfolio Hosting & Production Deployment Guide
**Milestone:** M11 Portfolio Release Readiness  
**Target:** Manual Self-Hosted Deployment Linked from Personal Portfolio Website  
**Security Classification:** TLP:CLEAR / Public Product  

---

## 1. Overview & Architecture

IntelGraph is an independent, full-stack cyber threat intelligence platform and infrastructure exploration graph. This guide details how to host IntelGraph on a virtual private server (e.g. Hetzner, DigitalOcean, AWS EC2, GCP Compute Engine, or Linode) and link to it from your portfolio website.

### Multi-Container Topology (`docker-compose.yml`)

```
               [ Portfolio Website ]
                        │
                        ▼ (HTTPS Link / Iframe)
        [ Reverse Proxy: Caddy / Nginx / Cloudflare ]
                        │
        ┌───────────────┴───────────────┐
        ▼ (Port 8502)                   ▼ (Port 8000)
┌──────────────────────┐        ┌──────────────────────┐
│  intelgraph-ui       │        │  intelgraph-api      │
│  (Streamlit UI)      │        │  (FastAPI REST)      │
└──────────┬───────────┘        └──────────┬───────────┘
           │                               │
           ├───────────────────────────────┤
           │                               │
           ▼ (Shared PostgreSQL 16)        ▼
┌──────────────────────────────────────────────────────┐
│  intelgraph-postgres (Shared Database Container)    │
│  - Persistent Volume: postgres_data                  │
└──────────────────────┬───────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────┐
│  intelgraph-worker (Background Ingestion Scheduler)  │
│  - Scheduled pull from ThreatFox (6h) & URLhaus (4h) │
└──────────────────────────────────────────────────────┘
```

---

## 2. Prerequisites & Accounts

1. **Linux VPS:** Ubuntu 22.04 LTS or Debian 12 (Minimum: 2 vCPU, 4GB RAM, 20GB SSD).
2. **Container Engine:** Docker Engine (>= 24.0) and Docker Compose (>= 2.20).
3. **Domain / DNS:** A domain or subdomain (e.g., `intelgraph.yourdomain.com`) pointing to the VPS public IP (`A` record).
4. **Threat Intelligence Provider API Keys (Free Registration):**
   - **abuse.ch (ThreatFox & URLhaus):** Register a free account at [https://auth.abuse.ch/](https://auth.abuse.ch/). A single Auth-Key works for both ThreatFox and URLhaus.
   - **AlienVault OTX:** Register a free API key at [https://otx.alienvault.com/](https://otx.alienvault.com/) for analyst-initiated on-demand pulse lookups. OTX results remain session-scoped and are not inserted into the public corpus or STIX exports.

---

## 3. Environment Configuration (`.env`)

On your production server, copy `.env.example` to `.env`:

```bash
cp .env.example .env
chmod 600 .env
```

Populate the required environment variables:

```ini
# Application Runtime
INTELGRAPH_APP_NAME="IntelGraph"
INTELGRAPH_APP_VERSION="1.0.0"
INTELGRAPH_APP_MODE=hosted
INTELGRAPH_ENV=production
INTELGRAPH_DEBUG=false
INTELGRAPH_LOG_LEVEL=INFO

# PostgreSQL Credentials
POSTGRES_DB=intelgraph_db
POSTGRES_USER=intelgraph_user
POSTGRES_PASSWORD=generate_a_strong_random_password_here

# Threat Intelligence Provider Keys
# One abuse.ch Auth-Key authenticates both ThreatFox and URLhaus ingestion.
INTELGRAPH_ABUSECH_API_KEY=your_abuse_ch_auth_key
# OTX is used only for analyst-initiated, read-only, session-scoped enrichment.
INTELGRAPH_OTX_API_KEY=your_alienvault_otx_api_key

# Public Ports
PORT=8502
INTELGRAPH_API_PORT=8000
```

> [!CAUTION]
> Never commit `.env` or paste live API keys into Git, public screenshots, or portfolio code.

---

## 4. Manual Deployment Procedure

### Step 1: Clone Repository
```bash
git clone https://github.com/omawachat07/IntelGraph.git
cd IntelGraph
```

### Step 2: Build & Start Containers
```bash
docker compose up -d --build
```

### Step 3: Verify Container Health
```bash
docker compose ps
```
Expected output:
- `intelgraph-postgres`: `Up (healthy)`
- `intelgraph-ui`: `Up (healthy)`
- `intelgraph-api`: `Up`
- `intelgraph-worker`: `Up`

### Step 4: Verify Database Connectivity
```bash
docker compose exec intelgraph-ui python run.py health
```

### Step 5: Trigger Initial Feed Synchronization
```bash
docker compose exec intelgraph-worker python run.py sync --force
```

---

## 5. Reverse Proxy & HTTPS Configuration

Use **Caddy** (recommended for automatic Let's Encrypt SSL) or **Nginx**:

### Caddyfile Example
```caddy
intelgraph.yourdomain.com {
    reverse_proxy localhost:8502 {
        header_up Host {host}
        header_up X-Real-IP {remote}
    }
}

api.intelgraph.yourdomain.com {
    reverse_proxy localhost:8000
}
```

### Nginx Example
```nginx
server {
    server_name intelgraph.yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:8502;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 86400;
    }

    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/intelgraph.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/intelgraph.yourdomain.com/privkey.pem;
}
```

---

## 6. Portfolio Integration

### Option A: External Showcase Link (Recommended)
Add a direct showcase card or navigation link from your portfolio website:

```html
<a href="https://intelgraph.yourdomain.com" target="_blank" rel="noopener noreferrer" class="portfolio-btn">
    Launch IntelGraph Live Platform ↗
</a>
```

### Option B: Iframe Embed
If embedding directly within your portfolio page:
1. Ensure your reverse proxy permits framing by setting:
   `add_header X-Frame-Options "ALLOW-FROM https://yourportfolio.com";`
2. Add to `.streamlit/config.toml`:
   ```toml
   [server]
   enableCORS = false
   enableXsrfProtection = false
   ```
3. Embed HTML:
   ```html
   <iframe src="https://intelgraph.yourdomain.com" width="100%" height="800" frameborder="0"></iframe>
   ```

---

## 7. Rollback & Maintenance Procedures

### Update Application Code
```bash
git pull origin master
docker compose up -d --build
```

### Emergency Rollback
```bash
git checkout <previous_commit_hash>
docker compose up -d --build
```

### Persistent Volume Backup
```bash
docker compose exec postgres pg_dump -U intelgraph_user -d intelgraph_db > backup_$(date +%Y%m%d).sql
```
