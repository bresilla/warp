# Exposing Services, SSH & File Send

Warp includes built-in primitives for private port sharing, public ingress tunnels, zero-trust SSH, and peer-to-peer file transfer—all over encrypted QUIC streams.

## Public Tunnels (`warp tunnel`)

Expose a local HTTP or TCP port publicly through a registered Warp edge (`*.example.app`) without opening inbound firewall ports on the host:

```sh
# Public HTTPS tunnel on a chosen subdomain
warp tunnel 8080 --subdomain staging

# Public TCP tunnel (e.g. Postgres or custom protocol)
warp tunnel 5432 --protocol tcp --subdomain pg-stage
```

## Private Mesh Serves (`warp share`)

Share a local port privately inside the mesh with internal DNS naming and peer/tag-scoped access control:

```sh
# Share port 3000 to peers carrying tag:admin
warp share 3000 --allow tag:admin
```

## Zero-Trust Mesh SSH (`warp ssh`)

Connect to peers over the mesh without managing static SSH authorized_keys or exposing port 22 to the internet:

```sh
warp ssh hive
warp ssh root@hive

# OpenSSH ProxyCommand helper and host-key discovery
warp ssh-proxy hive
warp ssh-keyscan hive
```

When SSH policies have session recording enabled, the agent streams transcripts for audit retention.

## Peer-to-Peer File Transfer (`warp send`)

Send files or archives directly between mesh peers with receiver consent enforcement (`auto_accept`, `prompt`, or `deny`):

```sh
warp send ./closure.nar.zst nas
```
