"""Inventory loading, every rule and the CLI."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from fnconfig.audit import Application, Function, InventoryError, audit, load_inventory
from fnconfig.cli import main

PINNED = "registry.example/fn@sha256:" + "a" * 64


def function(**overrides):
    base = {
        "name": "create-order",
        "image": PINNED,
        "memory_mbs": 256,
        "timeout_seconds": 60,
        "concurrency": 5,
        "provisioned_concurrency": 2,
        "config": {"LOG_LEVEL": "info"},
    }
    base.update(overrides)
    return Function(**base)


def app(**overrides):
    base = {"name": "orders-functions", "subnet_ids": ["ocid1.subnet.oc1.test"], "functions": [function()]}
    base.update(overrides)
    return Application(**base)


def codes(findings):
    return [finding.code for finding in findings]


class CleanAppTest(unittest.TestCase):
    def test_a_healthy_application_has_no_findings(self):
        self.assertEqual(audit(app()), [])

    def test_image_pinning_is_detected(self):
        self.assertTrue(function().image_pinned)
        self.assertFalse(function(image="registry.example/fn:latest").image_pinned)


class MemoryRuleTest(unittest.TestCase):
    def test_memory_under_the_minimum_is_high(self):
        findings = audit(app(functions=[function(memory_mbs=64, provisioned_concurrency=0)]))
        self.assertIn("FNC001", codes(findings))
        self.assertEqual(findings[0].severity, "high")

    def test_memory_over_the_maximum_is_high(self):
        self.assertIn("FNC001", codes(audit(app(functions=[function(memory_mbs=2048)]))))

    def test_the_bounds_themselves_pass(self):
        for memory in (128, 1024):
            self.assertNotIn("FNC001", codes(audit(app(functions=[function(memory_mbs=memory, provisioned_concurrency=0)]))))


class TimeoutRuleTest(unittest.TestCase):
    def test_a_short_timeout_is_high(self):
        self.assertIn("FNC002", codes(audit(app(functions=[function(timeout_seconds=5)]))))

    def test_a_long_timeout_is_high(self):
        self.assertIn("FNC002", codes(audit(app(functions=[function(timeout_seconds=900)]))))

    def test_a_timeout_inside_the_range_passes(self):
        self.assertNotIn("FNC002", codes(audit(app(functions=[function(timeout_seconds=300)]))))


class ImageRuleTest(unittest.TestCase):
    def test_an_unpinned_image_is_high(self):
        self.assertIn("FNC003", codes(audit(app(functions=[function(image="registry.example/fn:1.2.3")]))))


class SecretRuleTest(unittest.TestCase):
    def test_a_password_in_config_is_high(self):
        findings = audit(app(functions=[function(config={"DB_PASSWORD": "hunter2"})]))
        self.assertIn("FNC004", codes(findings))
        self.assertEqual(findings[0].severity, "high")

    def test_a_token_in_config_is_high(self):
        self.assertIn("FNC004", codes(audit(app(functions=[function(config={"STRIPE_TOKEN": "sk"})]))))

    def test_a_plain_setting_passes(self):
        self.assertNotIn("FNC004", codes(audit(app(functions=[function(config={"LOG_LEVEL": "info"})]))))


class ConcurrencyRuleTest(unittest.TestCase):
    def test_zero_concurrency_is_medium(self):
        findings = audit(app(functions=[function(concurrency=0)]))
        self.assertIn("FNC006", codes(findings))

    def test_concurrency_over_the_limit_is_medium(self):
        self.assertIn("FNC006", codes(audit(app(functions=[function(concurrency=120)]))))


class ColdStartRuleTest(unittest.TestCase):
    def test_a_large_slow_function_without_provisioned_concurrency_is_medium(self):
        findings = audit(app(functions=[function(memory_mbs=1024, timeout_seconds=120, provisioned_concurrency=0)]))
        self.assertIn("FNC005", codes(findings))

    def test_provisioned_concurrency_removes_the_finding(self):
        findings = audit(app(functions=[function(memory_mbs=1024, timeout_seconds=120, provisioned_concurrency=2)]))
        self.assertNotIn("FNC005", codes(findings))


class ProvisionedRuleTest(unittest.TestCase):
    def test_provisioned_concurrency_on_a_small_function_is_low(self):
        findings = audit(app(functions=[function(memory_mbs=128, provisioned_concurrency=4)]))
        low = [f for f in findings if f.code == "FNC009"]
        self.assertEqual(low[0].severity, "low")


class ShapeRuleTest(unittest.TestCase):
    def test_no_functions_is_medium(self):
        self.assertIn("FNC008", codes(audit(app(functions=[]))))

    def test_no_subnet_is_high(self):
        findings = audit(app(subnet_ids=[]))
        self.assertIn("FNC011", codes(findings))
        self.assertEqual(findings[0].code, "FNC011")


class OrderingTest(unittest.TestCase):
    def test_findings_are_worst_first(self):
        findings = audit(app(functions=[function(memory_mbs=4096, provisioned_concurrency=4)]))
        severities = [f.severity for f in findings]
        self.assertEqual(severities, sorted(severities, key=["high", "medium", "low"].index))


class LoadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "app.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _load(self, payload):
        self.path.write_text(json.dumps(payload))
        return load_inventory(self.path)

    def test_reads_an_application(self):
        loaded = self._load({"name": "a", "subnet_ids": ["s"], "functions": [{"name": "f", "image": "i", "memory_mbs": 256}]})
        self.assertEqual(loaded.functions[0].timeout_seconds, 30)
        self.assertEqual(loaded.functions[0].concurrency, 1)

    def test_missing_name_is_rejected(self):
        with self.assertRaises(InventoryError):
            self._load({"functions": []})

    def test_function_without_image_is_rejected(self):
        with self.assertRaises(InventoryError):
            self._load({"name": "a", "functions": [{"name": "f", "memory_mbs": 256}]})

    def test_fractional_memory_is_rejected(self):
        with self.assertRaises(InventoryError):
            self._load({"name": "a", "functions": [{"name": "f", "image": "i", "memory_mbs": 256.5}]})

    def test_duplicate_function_is_rejected(self):
        entry = {"name": "f", "image": "i", "memory_mbs": 256}
        with self.assertRaises(InventoryError):
            self._load({"name": "a", "functions": [entry, entry]})

    def test_bad_json_is_rejected(self):
        self.path.write_text("{oops")
        with self.assertRaises(InventoryError):
            load_inventory(self.path)

    def test_missing_file_is_rejected(self):
        with self.assertRaises(InventoryError):
            load_inventory(Path(self.tmp.name) / "absent.json")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clean = self.root / "clean.json"
        self.clean.write_text(json.dumps({"name": "a", "subnet_ids": ["s"], "functions": [
            {"name": "f", "image": PINNED, "memory_mbs": 256, "timeout_seconds": 60, "concurrency": 2}]}))
        self.broken = self.root / "broken.json"
        self.broken.write_text(json.dumps({"name": "b", "subnet_ids": ["s"], "functions": [
            {"name": "f", "image": "i:latest", "memory_mbs": 256}]}))

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_clean_application_exits_zero(self):
        code, out, _ = self._run(str(self.clean))
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_broken_application_reports_findings(self):
        code, out, _ = self._run(str(self.broken))
        self.assertEqual(code, 0)
        self.assertIn("FNC003", out)

    def test_fail_on_high_exits_two(self):
        code, _, _ = self._run(str(self.broken), "--fail-on", "high")
        self.assertEqual(code, 2)

    def test_json_output_parses(self):
        code, out, _ = self._run(str(self.broken), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["counts"]["high"], 1)

    def test_missing_file_is_a_usage_error(self):
        code, _, err = self._run(str(self.root / "absent.json"))
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)
