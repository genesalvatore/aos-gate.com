from __future__ import annotations

import unittest

from _support import REPO

from aos_gate_sdk import LocalPolicy, PiiFinding, PolicyConfigError, is_model_allowed, redact_pii, scan_pii


class PolicyTests(unittest.TestCase):
    def test_pii_scan_and_redaction(self) -> None:
        cases = {
            "000-11-2222": ("SSN", "[REDACTED_SSN]"),
            "4111-1111-1111-1111": ("Credit Card", "[REDACTED_CARD]"),
            "a.b+c@corp.example.com": ("Email", "[REDACTED_EMAIL]"),
            "415-555-0100": ("Phone (US)", "[REDACTED_PHONE]"),
            "AKIA" + "A" * 16: ("AWS Access Key", "[REDACTED_KEY]"),
            "sk-proj-" + "a" * 24: ("API Secret Key", "[REDACTED_KEY]"),
        }
        for text, (kind, token) in cases.items():
            with self.subTest(kind):
                self.assertEqual(scan_pii(f"x {text} y"), (PiiFinding(kind, 1),))
                self.assertEqual(redact_pii(f"x {text} y"), f"x {token} y")
        self.assertEqual(scan_pii("nothing here"), ())

    def test_pii_uses_ascii_digits_like_javascript(self) -> None:
        self.assertEqual(scan_pii("\u0660\u0660\u0660-\u0661\u0661-\u0662\u0662\u0662\u0662"), ())

    def test_model_globs(self) -> None:
        allowed = ["gpt-4o*", "o?-mini", "a.b"]
        for model in ("gpt-4o", "GPT-4O-mini", "o3-mini", "a.b"):
            self.assertTrue(is_model_allowed(model, allowed), model)
        for model in ("", "gpt-4", "xgpt-4o", "o33-mini", "aXb", "gpt-4o\n", "gpt-4o\nx"):
            self.assertFalse(is_model_allowed(model, allowed), repr(model))
        self.assertTrue(is_model_allowed("", []))
        self.assertTrue(is_model_allowed("", ["*"]))

    def test_rule_precedence(self) -> None:
        policy = LocalPolicy.from_file(REPO / "policy.json")
        text = "DROP TABLE a; a@b.com"
        self.assertEqual(policy.evaluate(text, model="nope").reason, 'Model "nope" not in allowlist')
        self.assertEqual(policy.evaluate(text, model="gpt-4o").action, "BLOCKED")
        self.assertEqual(policy.evaluate("hi", response="stripe cancel").action, "INTENT_BLOCKED")
        self.assertEqual(policy.evaluate("a@b.com").action, "PII_WARNING")
        self.assertEqual(policy.evaluate("a@b.com", pii_action="redact").redacted_prompt, "[REDACTED_EMAIL]")
        self.assertFalse(policy.evaluate("a@b.com", pii_action="block").allowed)
        self.assertEqual(policy.evaluate("hi").action, "PASSED")

    def test_invalid_configuration(self) -> None:
        for patterns in ([{"pattern": "("}], [{"label": "x"}], [{"pattern": "x", "flags": "q"}]):
            with self.subTest(patterns), self.assertRaises(PolicyConfigError):
                LocalPolicy(blocked_patterns=patterns)
        with self.assertRaises(PolicyConfigError):
            LocalPolicy.from_dict({"piiAction": "mask"})
        with self.assertRaises(PolicyConfigError):
            LocalPolicy.from_file(REPO / "README.md")


if __name__ == "__main__":
    unittest.main()
