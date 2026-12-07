# Connectivity Relay

`warp relay run` starts a self-hosted `iroh-relay` server that optionally registers and heartbeats with the Warp control plane. All peer traffic remains end-to-end encrypted between endpoints; the relay never sees plaintext payloads.

## Registering & Running a Relay

1. Create the relay on the control plane and obtain a registration token:

```sh
warp admin relay create \
  --org home \
  --name relay-fsn \
  --url https://relay.example.com \
  --region eu-central \
  --json
```

2. Run the relay with TLS and optional QUIC Address Discovery (QAD):

```sh
warp relay run \
  --control-url https://gate.example.com \
  --token <RELAY_TOKEN> \
  --relay-url https://relay.example.com \
  --region eu-central \
  --https-bind 0.0.0.0:443 \
  --tls-cert /etc/warp/relay.crt \
  --tls-key /etc/warp/relay.key \
  --enable-qad \
  --access-token <SHARED_CLIENT_TOKEN> \
  --metrics-bind 127.0.0.1:9093
```

## Standalone & Development Mode

`warp relay run` can also operate without a control plane (omitting `--control-url`) or in local plaintext development mode:

```sh
warp relay run --dev --http-bind 127.0.0.1:3340
```

## Configuration Reference

| Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--config` (`-c`) | `WARP_RELAY_CONFIG` | — | Optional `iroh-relay`-compatible TOML config |
| `--http-bind` | `WARP_RELAY_HTTP_BIND` | — | Plaintext HTTP listener |
| `--https-bind` | `WARP_RELAY_HTTPS_BIND` | — | HTTPS listener (requires TLS cert/key) |
| `--tls-cert` | `WARP_RELAY_TLS_CERT` | — | TLS certificate PEM path |
| `--tls-key` | `WARP_RELAY_TLS_KEY` | — | TLS private key PEM path |
| `--enable-qad` | `WARP_RELAY_ENABLE_QAD` | `false` | Enable QUIC Address Discovery |
| `--access-token` | `IROH_RELAY_ACCESS_TOKEN` | — | Shared client access token |
| `--metrics-bind` | `WARP_RELAY_METRICS_BIND` | — | Prometheus metrics listener |
| `--control-url` | `WARP_CONTROL_URL` | — | Control plane URL for registration/heartbeat |
| `--token` | `WARP_RELAY_TOKEN` | — | Control plane relay registration token |
| `--relay-url` | `WARP_RELAY_URL` | — | Public URL advertised to the control plane |
| `--region` | `WARP_RELAY_REGION` | `unknown` | Region label advertised to the control plane |
| `--metrics-url` | `WARP_RELAY_METRICS_URL` | — | Optional public metrics URL |
| `--dev` | — | `false` | Plaintext localhost development mode |
