import unittest
from firewall import evaluate, audit

class PolicyTests(unittest.TestCase):
    def check(self, ns, verb, resource, expected):
        self.assertEqual(evaluate(dict(namespace=ns, verb=verb, resource=resource))[0], expected)
    def test_read(self): self.check("prod", "get", "pods", "allow")
    def test_dev_patch(self): self.check("dev", "patch", "deployments", "allow")
    def test_prod_patch(self): self.check("prod", "patch", "deployments", "review")
    def test_delete(self): self.check("qa", "delete", "pods", "review")
    def test_secrets(self): self.check("dev", "get", "secrets", "deny")
    def test_exec(self): self.check("dev", "exec", "pods", "deny")
    def test_unknown_namespace(self): self.check("production", "get", "pods", "deny")
    def test_invalid(self):
        for value in (None, [], {}, {"namespace": [], "verb": "get", "resource": "pods"}):
            self.assertEqual(evaluate(value)[0], "deny")
    def test_extra_fields(self):
        self.assertEqual(evaluate(dict(namespace="dev", verb="get", resource="pods", command="anything"))[0], "deny")
    def test_audit(self):
        self.assertIn("timestamp", audit({}))
        self.assertNotEqual(audit({})["id"], audit({})["id"])

if __name__ == "__main__":
    unittest.main()
