# Direct P2P Meshes & Graduation

Direct P2P meshes require **no control plane and no database**. One peer initializes a mesh as coordinator, generates cryptographic invite codes, and admits joining peers over direct QUIC connections.

## Creating a P2P Mesh

```sh
# Create a coordinator mesh with approval queue (default)
sudo warp create lab --cidr 10.88.0.0/24 --hostname hive

# Or allow instant open join for anyone holding a valid invite
sudo warp create field --cidr 10.88.1.0/24 --open
```

## Inviting & Admitting Peers

```sh
# Generate an invite code on the coordinator
warp invite --network lab --expires 24h --reusable --require-approval

# Join from another machine
sudo warp join warp-inv1-... --hostname thinkpad

# Review and decide pending join requests on the coordinator
warp requests --network lab
warp accept --network lab <peer-id>
warp deny --network lab <peer-id>

# Remove an existing peer
warp kick --network lab <peer-id>
```

## Peer Keep-Alive & Direct Firewall

```sh
# Maintain persistent keep-alive tunnels to a peer
warp keep-alive --network lab <peer-id>

# Manage inbound/outbound P2P firewall rules
warp firewall list --network lab
warp firewall add --network lab --direction inbound --action allow --protocol tcp --ports 22,443 --peer "*"
warp firewall remove --network lab 0

# Manage coordinator-wide P2P policy
warp coordinator-policy list --network lab
```

## Graduating to a Central Control Plane

When a P2P mesh outgrows ad-hoc management, migrate it seamlessly to a centrally managed Warp network:

```sh
sudo warp upgrade-to-managed \
  --control-url https://gate.example.com \
  --token <ENROLLMENT_TOKEN>
```

## Leaving a P2P Mesh

```sh
sudo warp leave --network lab
```
