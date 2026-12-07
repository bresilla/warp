# Client Agent & CLI

On endpoint hosts, Warp runs as a privileged background daemon (`warp agent`, managed via `warp service`) paired with an interactive CLI (`warp <command>`) that communicates over a local management API socket.

## Service Lifecycle

```sh
sudo warp service install
sudo warp service start
warp service status
sudo warp service restart
sudo warp service stop
sudo warp service uninstall
```

## Diagnostics & Connectivity Checks

```sh
warp status --json       # Full daemon, peer, path, and mesh status
warp ping <peer>         # End-to-end mesh latency test
warp netcheck            # NAT type, STUN/QAD, and relay reachability check
warp diag                # Detailed daemon diagnostic bundle
warp dns status          # Local split-DNS resolver state
warp route list          # Active mesh, subnet, and exit routes
```

## Shell Completions

```sh
warp gen-completions bash > /etc/bash_completion.d/warp
warp gen-completions zsh > ~/.zsh/completions/_warp
warp gen-completions fish > ~/.config/fish/completions/warp.fish
```
