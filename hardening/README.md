# Hardening lab: Docker and Nginx

## Vulnerabilities closed

| Starting issue | Risk | Fix |
|---|---|---|
| Container runs as `root` | A compromised app controls the container | UID 10001, `cap_drop: ALL`, `no-new-privileges`, read-only filesystem |
| `FROM node:20`, single stage | Node 20 is end of life; extra tools help an attacker | Multi-stage `node:24-alpine` build; npm and Yarn removed |
| No health check | A hung app keeps receiving traffic | `HEALTHCHECK` on `/health` |
| Nginx version exposed | Helps attackers match known flaws | `server_tokens off` |
| No TLS | Credentials readable in transit | TLS 1.2/1.3 only, HTTP redirects to HTTPS |
| No security headers | Downgrade, XSS, clickjacking, MIME sniffing | HSTS, CSP, `X-Frame-Options`, `nosniff`, all with `always` |
| `/.env` publicly readable | Secret leakage | Dotfiles denied; `.env` excluded by `.dockerignore` |
| Unlimited login attempts | Brute force and credential stuffing | 10 requests/min per IP on `/api/auth/`, burst 5 |

## Run

Create a self-signed certificate for local testing (never commit it):

```bash
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" -keyout certs/key.pem -out certs/cert.pem
docker compose up --build
```

If the proxy cannot read `certs/key.pem` on Linux, give UID 101 read access to it.

## Verification

- `nginx -t`: passes (upstream and certificate paths pointed at local test values).
- Hadolint: no findings.
- Live Nginx test: headers present, `/.env` and `/.git/config` return 403, HTTP returns 301,
  rapid requests to `/api/auth/` return 429 after the burst.
- Not yet verified: image build, container health check and `docker compose up`.

## Trade-offs and limits

- A per-IP limit can throttle many users behind one NAT, and does not stop distributed attacks.
- Image tags are not pinned by digest; pin them before production.
- Use a certificate from a trusted CA in production.
