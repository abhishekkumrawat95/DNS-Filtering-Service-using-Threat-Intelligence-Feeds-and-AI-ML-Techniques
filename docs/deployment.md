# Deployment and Operations Guide

This guide details deployment options, service configuration, systemd daemonization, containerization, and production HTTPS reverse-proxy configuration for the **DNS Filtering Service using Threat Intelligence Feeds and AI/ML Techniques**.

---

## 1. Service Architecture & Port Overview

| Subsystem | Transport / Protocol | Default Port | Environment Variable | Description |
|---|---|:---:|---|---|
| **DNS Resolver** | UDP | `5354` | `DNS_PORT` | Main DNS resolution engine. Unprivileged by default; set to `53` in production. |
| **Web Dashboard** | HTTP (TCP) | `8080` | `WEB_PORT` | Administrative dashboard, metrics, and source-IP attribution UI. |
| **DoH Endpoint** | HTTP/HTTPS (TCP) | `8080` (path: `/dns-query`) | `WEB_PORT` | RFC 8484 DNS-over-HTTPS endpoint for encrypted DNS clients. |
| **Upstream DNS** | UDP | `53` | `UPSTREAM_DNS` | Upstream recursive DNS resolver (default: `8.8.8.8`). |

---

## 2. Local Development & Testing

### 2.1 Prerequisites
- Python 3.10+ (tested on Python 3.11, 3.12, 3.14)
- Virtual environment recommended

```bash
# Create and activate virtual environment
python -m venv venv
# Linux / macOS:
source venv/bin/activate
# Windows PowerShell:
.\venv\Scripts\Activate.ps1

# Install required dependencies
pip install -r requirements.txt
```

### 2.2 Running the Integrated Service
```bash
python service.py --dns-host 127.0.0.1 --dns-port 5354 --web-host 127.0.0.1 --web-port 8080
```

### 2.3 Querying the Local Service
- **UDP DNS Query:**
  ```bash
  # Using dig
  dig @127.0.0.1 -p 5354 example.com A

  # Using Python dnspython
  python -c "import dns.message, dns.query; q = dns.message.make_query('example.com', 'A'); r = dns.query.udp(q, '127.0.0.1', port=5354); print(r)"
  ```
- **DoH (HTTP) Query:**
  ```bash
  # RFC 8484 POST wire-format query using curl
  python -c "import dns.message, base64; q = dns.message.make_query('example.com', 'A'); open('query.bin', 'wb').write(q.to_wire())"
  curl -v -H "Content-Type: application/dns-message" --data-binary @query.bin http://127.0.0.1:8080/dns-query -o response.bin
  python -c "import dns.message; r = dns.message.from_wire(open('response.bin', 'rb').read()); print(r)"
  ```

---

## 3. Docker Container Deployment

### 3.1 Building the Docker Image
```bash
docker build -t dns-filtering-service:latest .
```

### 3.2 Running with Docker Compose
Use `docker-compose.yml` to launch the service with a dedicated volume for SQLite database persistence:

```bash
docker compose up -d
```

To view real-time logs:
```bash
docker compose logs -f
```

To stop the container:
```bash
docker compose down
```

### 3.3 Running Directly via Docker CLI
```bash
docker run -d \
  --name dns-filtering-service \
  --restart unless-stopped \
  -p 5354:5354/udp \
  -p 8080:8080/tcp \
  -v dns_data:/data \
  -e RETENTION_DAYS=30 \
  -e UPSTREAM_DNS=8.8.8.8 \
  dns-filtering-service:latest
```

> [!NOTE]
> Standard DNS runs on privileged UDP port `53`. When deploying on Linux hosts with Docker, you can map host port `53` to container port `5354`:
> `-p 53:5354/udp`. Ensure local resolvers like `systemd-resolved` do not conflict on host port 53.

---

## 4. Linux Production Deployment (systemd)

For standalone Linux servers (Debian, Ubuntu, RHEL), use a dedicated service account and `systemd` to manage lifecycle, automatic restarts, and log collection.

### 4.1 System Setup
```bash
# 1. Create a dedicated system user
sudo useradd --system --shell /bin/false --no-create-home dnsfilter

# 2. Deploy repository to /opt
sudo git clone https://github.com/Abhishekkumrawat/Major-Project.git /opt/dns-filtering-service
cd /opt/dns-filtering-service

# 3. Create persistent storage directory
sudo mkdir -p /var/lib/dns-filtering /etc/dns-filtering
sudo chown -R dnsfilter:dnsfilter /var/lib/dns-filtering /opt/dns-filtering-service

# 4. Set up Python virtualenv
sudo -u dnsfilter python3 -m venv /opt/dns-filtering-service/venv
sudo -u dnsfilter /opt/dns-filtering-service/venv/bin/pip install -r /opt/dns-filtering-service/requirements.txt
```

### 4.2 Configuration File (`/etc/dns-filtering/dns-filtering.env`)
```bash
sudo cp .env.example /etc/dns-filtering/dns-filtering.env
sudo chmod 600 /etc/dns-filtering/dns-filtering.env
```

### 4.3 Install Systemd Unit
Copy `deploy/systemd/dns-filtering.service` to `/etc/systemd/system/`:

```bash
sudo cp deploy/systemd/dns-filtering.service /etc/systemd/system/dns-filtering.service
sudo systemctl daemon-reload
sudo systemctl enable --now dns-filtering
```

Check status and logs:
```bash
sudo systemctl status dns-filtering
sudo journalctl -u dns-filtering -f
```

> [!TIP]
> **Binding Port 53 Without Root Privileges:**  
> The systemd unit sets `AmbientCapabilities=CAP_NET_BIND_SERVICE`. This grants the non-root `dnsfilter` process permission to bind privileged port 53 without running as root.

---

## 5. Production HTTPS & DoH Reverse Proxy

The Flask application runs plain HTTP. **DoH clients expect standard HTTPS on port 443.**  
A TLS-terminating reverse proxy (Caddy or Nginx) must be placed in front to handle TLS encryption, automatic certificate renewal, and access control.

```mermaid
flowchart LR
    Client["DoH Client (Firefox / Chrome / Android / iOS)"] -->|HTTPS :443| Proxy["TLS Reverse Proxy (Caddy / Nginx)"]
    Proxy -->|HTTP :8080 (/dns-query)| Service["Flask Service (service.py)"]
    Admin["SecOps Admin"] -.->|Protected :443 (Dashboard)| Proxy
```

### 5.1 Option A: Caddy Configuration (Recommended)

Caddy provides automatic TLS certificate provisioning via Let's Encrypt / ZeroSSL.

```caddy
# /etc/caddy/Caddyfile

dns.example.com {
    # 1. Public DoH endpoint (RFC 8484)
    handle /dns-query* {
        reverse_proxy 127.0.0.1:8080 {
            header_up X-Forwarded-For {remote_host}
            header_up X-Forwarded-Proto https
        }
    }

    # 2. Administrative Dashboard & REST APIs (Restricted to internal subnet or VPN)
    handle {
        @internal_network {
            remote_ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.1
        }
        handle @internal_network {
            reverse_proxy 127.0.0.1:8080 {
                header_up X-Forwarded-For {remote_host}
            }
        }
        # Deny unauthorized public access to administrative dashboard
        respond "Access Denied" 403
    }

    # Logging
    log {
        output file /var/log/caddy/doh_access.log
        format json
    }
}
```

### 5.2 Option B: Nginx Configuration

```nginx
# /etc/nginx/sites-available/dns-filtering.conf

server {
    listen 80;
    server_name dns.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name dns.example.com;

    # SSL Certificates (managed via Certbot)
    ssl_certificate /etc/letsencrypt/live/dns.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dns.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    # 1. Public DoH Endpoint (RFC 8484)
    location /dns-query {
        proxy_pass http://127.0.0.1:8080/dns-query;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # DoH message headers
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Accept $http_accept;

        # Tuning
        proxy_read_timeout 10s;
        proxy_send_timeout 10s;
        client_max_body_size 128k;
    }

    # 2. Administrative Dashboard & REST API (Restricted Access)
    location / {
        # Allow internal management IPs only
        allow 192.168.1.0/24;
        allow 127.0.0.1;
        deny all;

        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

---

## 6. Security & Hardening Checklist

1. **Dashboard Isolation:** Never expose the administrative monitoring dashboard (`/`, `/api/*`) publicly without authentication or IP allowlisting.
2. **Client IP Attribution:** Ensure reverse proxies set `X-Forwarded-For` so DASH-04 source-IP attribution identifies the actual client rather than the proxy loopback IP (`127.0.0.1`).
3. **Log Retention:** Enforce 30-day retention (`RETENTION_DAYS=30`) to minimize privacy exposure and prevent disk space exhaustion.
4. **TLS Integrity:** Upstream HTTPS and DoH connections must preserve certificate verification. Do NOT disable certificate checks.
5. **Least Privilege:** Do not execute the service as root. On Linux, use `CAP_NET_BIND_SERVICE`. In Docker, run as `dnsfilter` (UID `10001`).
