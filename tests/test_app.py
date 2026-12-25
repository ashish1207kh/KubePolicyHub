from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)

def test_kube_validation():
    bad = "apiVersion: v1\nkind: Pod\nmetadata:\n  namespace: default\nspec:\n  containers:\n    - securityContext:\n        privileged: true\n"
    r = client.post("/api/validate", json={"manifest_yaml": bad}).json()
    rules = {f["rule"] for f in r["findings"]}
    assert {"KP-001", "KP-002", "KP-003", "KP-004", "KP-006"}.issubset(rules)
