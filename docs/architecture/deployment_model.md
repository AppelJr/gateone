# Deployment Model

## Port Assignment

| Service | Port | Notes |
|---|---|---|
| Koder frontend | **9898** | Internal frontend port |
| Node.js backend | **9899** | External backend port |
| Python backend | **9897** | Internal backend port |

These assignments are immutable and must never be changed. No service may use ports
in the 3000, 5000, or 8000 ranges. Keycloak is the sole exception permitted to use
**8080/8443**; it is not exposed or configured by this deployment.

## Modes

### Local (default)
Single-user, single-machine. All state on device. Run with:
```bash
python3 -m http.server 9898 --directory src/dashboard
```

### Self-Hosted (Docker)
```bash
cd deploy/docker
docker compose up -d
```

## Security Posture

- Run as non-root user (UID 1001)
- Read-only root filesystem
- No privileged containers
- Internal-only Docker network (`internal: true`) to fail closed on unmanaged egress
- Pinned local image tag (`sovereignty-ai-gate:0.1.0`), never `:latest`
- Explicit offline defaults (`SIA_OFFLINE=1`, `SIA_ALLOW_CLOUD=0`)
- No external network calls from core services

## Container scope and exposure

The current `deploy/docker` image is a **static dashboard preview**, served by Python's built-in HTTP server. It is not the GateOne authorization API, Genesis runtime, or a complete production control plane. The Python authority package is copied into the image but is not exposed as a network API by this container command.

Compose publishes the dashboard on `127.0.0.1:9898` only. The Docker network is internal and offline mode is explicit. Do not change this to a public bind. The image does not provide TLS termination, user authentication, or an internet-facing reverse proxy. A production ingress must provide TLS and authenticated access under an owner-controlled deployment policy before any non-loopback exposure.

The container healthcheck verifies only that the static dashboard responds. It does not prove that Gate authorization, Genesis signature verification, policy-epoch freshness, provider adapters, SCAR durability, or the full runtime are operational.
