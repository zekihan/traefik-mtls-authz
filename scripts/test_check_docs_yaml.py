import json
import tempfile
import unittest
from pathlib import Path

from check_docs_yaml import check_file, check_policy, find_plugin_blocks

FINGERPRINT = "0123456789abcdef" * 4


class DocumentInputTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.catalog = Path(directory.name, ".traefik.yml")
        self.example = Path(directory.name, "example.md")

    def test_rejects_non_mapping_catalog(self):
        for text in ("", "[]", "middleware"):
            with self.subTest(text=text):
                self.catalog.write_text(text, encoding="utf-8")
                count, errors = check_file(str(self.catalog))
                self.assertEqual(count, 1)
                self.assertIn(f"{self.catalog}: catalog metadata must be a mapping", errors)

    def test_catalog_requires_policy_json(self):
        self.catalog.write_text(
            "testData:\n  policy:\n    schemaVersion: 1\n    app: test\n"
            "    identityPrefix: 'urn:noqer:mtls:clients:'\n"
            f"    trustedIssuers: ['{FINGERPRINT}']\n",
            encoding="utf-8",
        )
        _, errors = check_file(str(self.catalog))
        self.assertIn(f"{self.catalog}:testData", "\n".join(errors))
        self.assertIn("policyJSON", "\n".join(errors))

    def test_reports_unreadable_documents(self):
        for content in (None, b"\xff"):
            with self.subTest(content=content):
                if content is not None:
                    self.example.write_bytes(content)
                count, errors = check_file(str(self.example))
                self.assertEqual(count, 0)
                self.assertIn(f"{self.example}: cannot read", "\n".join(errors))

    def test_reports_invalid_yaml_dates(self):
        for path, text in (
            (self.catalog, "expires: 2026-02-30"),
            (self.example, "```yaml\nexpires: 2026-02-30\n```\n"),
        ):
            with self.subTest(path=path):
                path.write_text(text, encoding="utf-8")
                count, errors = check_file(str(path))
                self.assertEqual(count, 1)
                self.assertIn("YAML parse error", "\n".join(errors))

    def test_reports_non_string_yaml_keys(self):
        for policy, message in (
            ({1: True, "typo": True}, "unknown policy keys"),
            ({"constraints": {1: {}}}, "constraint key"),
        ):
            with self.subTest(policy=policy):
                errors = check_policy({"policy": policy}, "fixture")
                self.assertIn(message, "\n".join(errors))

    def test_policy_json_must_be_text(self):
        errors = check_policy({"policyJSON": b"{}"}, "fixture")
        self.assertIn("policyJSON must be a string", "\n".join(errors))


class PluginBlockDiscoveryTest(unittest.TestCase):
    def test_middleware_name_can_match_plugin_name(self):
        block = {"policyJSON": "{}"}
        document = {
            "http": {
                "middlewares": {
                    "traefik-mtls-authz": {"plugin": {"traefik-mtls-authz": block}},
                },
            },
        }
        self.assertEqual(list(find_plugin_blocks(document)), [block])

    def test_ignores_matching_kubernetes_label(self):
        block = {"policyJSON": "{}"}
        document = {
            "metadata": {"labels": {"traefik-mtls-authz": "enabled"}},
            "spec": {"plugin": {"traefik-mtls-authz": block}},
        }
        self.assertEqual(list(find_plugin_blocks(document)), [block])


class FingerprintValidationTest(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "schemaVersion": 1,
            "app": "test",
            "identityPrefix": "urn:noqer:mtls:clients:",
            "trustedIssuers": [FINGERPRINT],
            "blockedFingerprints": [{"fingerprint": FINGERPRINT}],
        }

    def errors(self):
        return check_policy({"policy": self.policy}, "fixture")

    def test_accepts_valid_fingerprints(self):
        self.assertEqual(self.errors(), [])
        del self.policy["blockedFingerprints"]
        self.assertEqual(self.errors(), [])

    def test_rejects_invalid_trusted_issuer_fingerprints(self):
        for value in (FINGERPRINT + "\n", FINGERPRINT.upper(), int("1" * 64)):
            with self.subTest(value=value):
                self.policy["trustedIssuers"] = [value]
                self.assertRegex("\n".join(self.errors()), "trustedIssuers")

    def test_rejects_invalid_blocked_fingerprints(self):
        for value in (FINGERPRINT + "\n", FINGERPRINT.upper(), int("1" * 64)):
            with self.subTest(value=value):
                self.policy["blockedFingerprints"] = [{"fingerprint": value}]
                self.assertRegex("\n".join(self.errors()), "blockedFingerprints")

    def test_rejects_non_list_blocked_fingerprints(self):
        for value in (None, {}, ""):
            with self.subTest(value=value):
                self.policy["blockedFingerprints"] = value
                self.assertRegex("\n".join(self.errors()), "blockedFingerprints must be a list")


class ForwardHeaderValidationTest(unittest.TestCase):
    def policy(self, **headers):
        body = {
            "schemaVersion": 1,
            "app": "test",
            "identityPrefix": "urn:noqer:mtls:clients:",
            "trustedIssuers": [FINGERPRINT],
        }
        body.update(headers)
        return body

    def test_rejects_underscore_alias_of_another_forward_header(self):
        policy = self.policy(
            forwardIdentityHeader="X-Mtls-Same-Name",
            forwardFingerprintHeader="x-mtls-SAME_NAME",
        )
        errors = check_policy({"policyJSON": json.dumps(policy)}, "fixture")
        self.assertRegex("\n".join(errors), "forwardFingerprintHeader duplicates")

    def test_accepts_distinct_forward_headers(self):
        policy = self.policy(
            forwardIdentityHeader="X-Mtls-Identity",
            forwardFingerprintHeader="X-Mtls-Fingerprint",
            forwardNotAfterHeader="X-Mtls-Not-After",
        )
        self.assertEqual(check_policy({"policy": policy}, "fixture"), [])


class ConstraintValidationTest(unittest.TestCase):
    def setUp(self):
        identity = "urn:noqer:mtls:clients:alice"
        self.rule = {"methods": ["POST"], "paths": ["/upload"]}
        self.policy = {
            "schemaVersion": 1,
            "app": "test",
            "identityPrefix": "urn:noqer:mtls:clients:",
            "trustedIssuers": [FINGERPRINT],
            "identities": [identity],
            "constraints": {identity: self.rule},
        }

    def errors(self):
        return check_policy({"policyJSON": json.dumps(self.policy)}, "fixture")

    def test_accepts_valid_constraint_lists(self):
        self.assertEqual(self.errors(), [])

    def test_rejects_invalid_constraint_lists(self):
        for field in ("methods", "paths"):
            valid = self.rule[field]
            for value in (valid[0], {"value": valid[0]}, [valid[0], None], [], None):
                with self.subTest(field=field, value=value):
                    self.rule[field] = value
                    self.assertIn(field, "\n".join(self.errors()))
            self.rule[field] = valid
