"""Fail-closed checks for issuer data and mode transitions that real tokens cannot express."""
import os
from pathlib import Path
import tempfile
import time
import unittest


@unittest.skipUnless(os.name == "posix", "M3 local role state uses POSIX permissions")
class OAuthTests(unittest.TestCase):
    def test_introspection_claims(self):
        from meadeo_mcp.server.oauth import principal, Refusal

        issuer, resource, scope = "https://id.example", "https://meadeo.example/mcp", "devices:read"
        valid = {"active": True, "iss": issuer, "aud": resource, "sub": "subject", "exp": int(time.time()) + 60,
                 "token_type": "Bearer", "scope": scope}
        actor = principal({**valid, "aud": [resource]}, issuer, resource, scope)
        self.assertEqual((actor.issuer, actor.subject, actor.audience, actor.scopes),
                         (issuer, "subject", resource, {scope}))
        for key in valid:
            with self.subTest(missing=key), self.assertRaises(Refusal):
                principal({k: v for k, v in valid.items() if k != key}, issuer, resource, scope)
        for change in ({"active": "true"}, {"active": 1}, {"iss": issuer + "/"}, {"aud": [resource, resource+"/admin"]},
                       {"aud": None}, {"sub": ""}, {"exp": True}, {"exp": 0}, {"exp": float("inf")},
                       {"nbf": int(time.time())+60}, {"scope": "devices:readmore"}, {"scope": [scope]},
                       {"token_type": "refresh_token"}, {"cnf": {}}):
            with self.subTest(change=change), self.assertRaises(Refusal):
                principal({**valid, **change}, issuer, resource, scope)

    def test_migration_switch_to_external_origin_and_no_bootstrap_on_fresh_oauth(self):
        from meadeo_mcp.server.state import open_home, publish, CREDENTIAL, exists
        from meadeo_mcp.server.store import migrate, database, identity
        from meadeo_mcp.server.config import DEFAULT_STATIC

        for upgrade in (True, False):
            with self.subTest(upgrade=upgrade), tempfile.TemporaryDirectory() as tmp:
                with open_home(Path(tmp).resolve(), "server") as home, home.lock():
                    previous = migrate(home)["instanceId"] if upgrade else None
                    origin = "https://service.example"
                    publish(home.fd, "server.json", {**DEFAULT_STATIC, "externalOrigin": origin,
                            "issuer": "https://id.example/tenant"}, replace=upgrade)
                    current = migrate(home)["instanceId"]
                    if upgrade:
                        self.assertEqual(current, previous)
                    with database(home) as db:
                        self.assertEqual(identity(db, origin)["status"], "revoked")
                    with home.private() as private:
                        self.assertEqual(exists(private, CREDENTIAL), upgrade)
                    self.assertEqual(migrate(home)["instanceId"], current)
