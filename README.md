# AI Ops Firewall

A lightweight policy gate prototype for AI-generated Kubernetes operation requests. No paid AI API or cloud credentials required.

## Business value
Review risky production mutations and deletions before execution, and produce structured audit events.

## Architecture
```mermaid
flowchart LR
 A[AI agent or CI] --> B[Structured request]
 B --> C[Policy evaluator]
 C --> D[Allow]
 C --> E[Review or deny]
 C --> F[JSON audit event]
```

## Quick start
Python 3.10+:
```sh
python -m unittest -v
echo '{"namespace":"prod","verb":"delete","resource":"pods"}' | python firewall.py
```
Expected decision: review, exit status 1. Allow returns 0.

```sh
docker build -t aiops-firewall .
echo '{"namespace":"dev","verb":"get","resource":"pods"}' | docker run --rm -i aiops-firewall
```

## Policy
Known namespaces: dev, qa, uat, prod. Known resources: pods, deployments, services, configmaps. Reads allowed; production mutations and all deletions require review. Unknown or malformed requests denied.

## Limitations
Advisory prototype only, not an enforced security boundary. No command execution, caller authentication, approval verification, payload inspection or live cluster integration. Namespace is caller supplied. A trusted gateway must derive target identity, enforce RBAC, bind decisions to exact requests and persist audit events. Review is non-authorizing. No measured production savings or safety claims.

## Roadmap
OPA, MCP adapter, authenticated approvals, trusted Kubernetes gateway, EKS/GKE integration and integration tests.
