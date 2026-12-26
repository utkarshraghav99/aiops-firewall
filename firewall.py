"""Fail-closed advisory policy evaluator for structured Kubernetes requests."""
import json
import sys
from datetime import datetime, timezone
from uuid import uuid4

READ = {"get", "list", "watch"}
WRITE = {"create", "update", "patch", "delete"}
RESOURCES = {"pods", "deployments", "services", "configmaps"}
NAMESPACES = {"dev", "qa", "uat", "prod"}

def evaluate(request):
    if not isinstance(request, dict) or set(request) != {"namespace", "verb", "resource"}:
        return "deny", "Invalid request schema"
    ns, verb, resource = (request[k] for k in ("namespace", "verb", "resource"))
    if not all(isinstance(v, str) for v in (ns, verb, resource)):
        return "deny", "Invalid field types"
    if ns not in NAMESPACES or resource not in RESOURCES:
        return "deny", "Unknown namespace or restricted resource"
    if verb in READ:
        return "allow", "Read-only operation"
    if verb not in WRITE:
        return "deny", "Unsupported operation"
    if ns == "prod":
        return "review", "Production mutation requires external approval"
    if verb == "delete":
        return "review", "Deletion requires external approval"
    return "allow", "Non-production mutation"

def audit(request):
    decision, reason = evaluate(request)
    return {"id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
            "decision": decision, "reason": reason}

def main():
    try:
        request = json.load(sys.stdin)
    except (ValueError, UnicodeError):
        request = None
    result = audit(request)
    print(json.dumps(result))
    return 0 if result["decision"] == "allow" else 1

if __name__ == "__main__":
    sys.exit(main())
