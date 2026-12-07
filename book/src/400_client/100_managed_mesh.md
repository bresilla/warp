# Managed Mesh Operations

## Enrolling a Device

Mint a token on the control plane (`warp admin token create --network <UUID>`), then enroll the host:

```sh
sudo warp enroll --control-url https://gate.example.com --token <TOKEN>
sudo warp up
```

To tear down the tunnel or wipe local enrollment state:

```sh
sudo warp down
sudo warp reset
```

## Routes & Exit Nodes

Advertise local subnets or inspect active mesh routes:

```sh
warp route list
sudo warp route add 192.168.10.0/24
```

DNS resolution for enrolled peers and custom hostname routes is automatically handled by the local split-DNS resolver (`warp dns status`).

## Tags, Labels & Machine Metadata

Manage machine identity, key-value labels, and ACL tags directly from the CLI:

```sh
warp tag list
warp labels list
warp machine info
```

## Local Config Validation & Reload

```sh
warp validate
sudo warp reload
```
