# Public HTTPS/TCP Edge

A Warp edge terminates TLS for public subdomains (`*.example.app`) or custom domains and accepts authenticated reverse QUIC connections (`EDGE_ALPN`) from enrolled mesh agents.

## Registering & Running an Edge

1. Create the edge record and mint a one-time registration token on the control plane:

```sh
warp admin edge create \
  --org home \
  --name gate-eu-1 \
  --domain apps.example.com \
  --region eu-central \
  --capacity-limit 200 \
  --json
```

2. Start the edge with `warp edge register` (or `warp edge run` once state is persisted in `WARP_EDGE_STATE_DIR`):

```sh
warp edge register \
  --control-url https://gate.example.com \
  --token <EDGE_TOKEN> \
  --https-bind 0.0.0.0:443 \
  --cert /etc/warp/wildcard.crt \
  --key /etc/warp/wildcard.key \
  --state-dir /var/lib/warp-edge
```

## TLS Modes

- **Wildcard certificate (`--cert` / `--key`)** — recommended for wildcard tunnel domains (`*.apps.example.com`), using externally provisioned PEM files (e.g. ACME DNS-01).
- **Built-in ACME HTTP-01 (`--acme-domain` / `--acme-email`)** — automatically obtains and renews Let's Encrypt certificates for explicit comma-separated hostnames (not wildcards).

## Configuration Reference

| Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--control-url` | `CONTROL_PLANE_URL` | — | Control plane URL |
| `--token` | `WARP_EDGE_TOKEN` | — | Edge registration/auth bearer token |
| `--https-bind` | `WARP_EDGE_HTTPS_BIND` | `0.0.0.0:443` | Public HTTPS listener |
| `--cert` | `WARP_EDGE_CERT` | — | Wildcard TLS certificate PEM path |
| `--key` | `WARP_EDGE_KEY` | — | Wildcard TLS private key PEM path |
| `--state-dir` | `WARP_EDGE_STATE_DIR` | — | Persistent edge identity & ACME cache |
| `--acme-email` | `WARP_EDGE_ACME_EMAIL` | — | Let's Encrypt contact email |
| `--acme-domain` | `WARP_EDGE_ACME_DOMAIN` | — | Comma-separated ACME HTTP-01 hostnames |
| `--acme-dir` | `WARP_EDGE_ACME_DIR` | `<state_dir>/acme` | ACME account/certificate cache directory |
| `--acme-staging` | `WARP_EDGE_ACME_STAGING` | `false` | Use Let's Encrypt staging CA |
| `--metrics-bind` | `WARP_EDGE_METRICS_BIND` | `127.0.0.1:9090` | Internal `/metrics` and `/ready` bind |
| `--open-auth` | `WARP_EDGE_OPEN_AUTH` | `false` | Development only: allow any token when auth store is empty |
