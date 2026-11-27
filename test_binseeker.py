#!/usr/bin/env python3
"""Tests for BinSeeker — run with:  python -m unittest test_binseeker -v"""

import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import binseeker
from binseeker import (
    AXMLParser, AXMLParseError, AXMLWriter, analyze_apk, analyze_manifest,
    build_fixture_apk, extract_strings, find_secrets, format_text,
    shannon_entropy, DANGEROUS_PERMISSIONS,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ANDROID_NS = binseeker.ANDROID_NS


def _simple_tree():
    return {
        "name": "manifest",
        "attrs": [
            (None, "package", ("string", "com.test.app")),
            (ANDROID_NS, "versionCode", ("int", 42)),
            (ANDROID_NS, "versionName", ("string", "2.5")),
        ],
        "children": [
            {"name": "uses-sdk", "attrs": [
                (ANDROID_NS, "minSdkVersion", ("int", 24)),
                (ANDROID_NS, "targetSdkVersion", ("int", 34)),
            ], "children": []},
            {"name": "uses-permission", "attrs": [
                (ANDROID_NS, "name", ("string", "android.permission.INTERNET")),
            ], "children": []},
            {"name": "application", "attrs": [
                (ANDROID_NS, "debuggable", ("bool", False)),
                (ANDROID_NS, "allowBackup", ("bool", False)),
            ], "children": [
                {"name": "activity", "attrs": [
                    (ANDROID_NS, "name", ("string", ".Main")),
                    (ANDROID_NS, "exported", ("bool", True)),
                ], "children": [
                    {"name": "intent-filter", "attrs": [], "children": [
                        {"name": "action", "attrs": [
                            (ANDROID_NS, "name",
                             ("string", "android.intent.action.MAIN")),
                        ], "children": []},
                    ]},
                ]},
                {"name": "activity", "attrs": [
                    (ANDROID_NS, "name", ("string", ".Hidden")),
                ], "children": []},
                {"name": "service", "attrs": [
                    (ANDROID_NS, "name", ("string", ".Bg")),
                ], "children": [
                    {"name": "intent-filter", "attrs": [], "children": [
                        {"name": "action", "attrs": [
                            (ANDROID_NS, "name",
                             ("string", "com.test.CUSTOM")),
                        ], "children": []},
                    ]},
                ]},
            ]},
        ],
    }


class TestAXMLRoundTrip(unittest.TestCase):
    def test_writer_produces_parseable_axml(self):
        data = AXMLWriter().build(_simple_tree())
        self.assertEqual(struct.unpack_from("<H", data, 0)[0], 0x0003)
        root = AXMLParser().parse(data)
        self.assertEqual(root.tag, "manifest")

    def test_package_and_version(self):
        root = AXMLParser().parse(AXMLWriter().build(_simple_tree()))
        self.assertEqual(root.attr("package"), "com.test.app")
        self.assertEqual(root.attr("versionCode"), "42")
        self.assertEqual(root.attr("versionName"), "2.5")

    def test_namespaced_attrs(self):
        root = AXMLParser().parse(AXMLWriter().build(_simple_tree()))
        app = root.find("application")
        self.assertEqual(app.attr("android:debuggable"), "false")
        self.assertEqual(app.attr("debuggable"), "false")  # fallback spelling

    def test_children_and_nesting(self):
        root = AXMLParser().parse(AXMLWriter().build(_simple_tree()))
        app = root.find("application")
        self.assertEqual(len(app.find_all("activity")), 2)
        self.assertEqual(app.find_all("service")[0].attr("name"), ".Bg")

    def test_bool_and_int_typed_values(self):
        root = AXMLParser().parse(AXMLWriter().build(_simple_tree()))
        sdk = root.find("uses-sdk")
        self.assertEqual(sdk.attr("minSdkVersion"), "24")
        self.assertEqual(sdk.attr("targetSdkVersion"), "34")

    def test_not_axml_raises(self):
        with self.assertRaises(AXMLParseError):
            AXMLParser().parse(b"this is not axml at all........")

    def test_empty_bytes_raise(self):
        with self.assertRaises(AXMLParseError):
            AXMLParser().parse(b"")

    def test_string_pool_dedup(self):
        w = AXMLWriter()
        data = w.build(_simple_tree())
        # "android.permission.INTERNET" etc. appear once in the pool
        self.assertEqual(w.strings.count("android.permission.INTERNET"), 1)


class TestManifestAnalysis(unittest.TestCase):
    def setUp(self):
        root = AXMLParser().parse(AXMLWriter().build(_simple_tree()))
        self.man = analyze_manifest(root)

    def test_package_version_sdk(self):
        self.assertEqual(self.man["package"], "com.test.app")
        self.assertEqual(self.man["version_code"], 42)
        self.assertEqual(self.man["version_name"], "2.5")
        self.assertEqual(self.man["min_sdk"], 24)
        self.assertEqual(self.man["target_sdk"], 34)

    def test_permissions(self):
        self.assertEqual(self.man["permissions"],
                         ["android.permission.INTERNET"])
        self.assertEqual(self.man["dangerous_permissions"], [])

    def test_flags(self):
        self.assertFalse(self.man["application"]["debuggable"])
        self.assertFalse(self.man["application"]["allow_backup"])

    def test_explicit_exported(self):
        act = self.man["components"]["activities"][0]
        self.assertEqual(act["name"], ".Main")
        self.assertTrue(act["exported"])
        self.assertFalse(act["exported_implicit"])
        self.assertEqual(act["intent_filters"][0]["actions"],
                         ["android.intent.action.MAIN"])

    def test_no_intent_filter_not_exported(self):
        act = self.man["components"]["activities"][1]
        self.assertFalse(act["exported"])

    def test_implicit_exported_via_intent_filter(self):
        svc = self.man["components"]["services"][0]
        self.assertTrue(svc["exported"])
        self.assertTrue(svc["exported_implicit"])

    def test_total_exported(self):
        self.assertEqual(self.man["total_exported"], 2)

    def test_non_manifest_root_raises(self):
        root = AXMLParser().parse(AXMLWriter().build(
            {"name": "other", "attrs": [], "children": []}))
        with self.assertRaises(AXMLParseError):
            analyze_manifest(root)


class TestStringsAndSecrets(unittest.TestCase):
    def test_ascii_strings(self):
        data = b"\x00\x00hello world\x00\x00short\x00ab\x00"
        strings = extract_strings(data)
        self.assertIn("hello world", strings)
        self.assertIn("short", strings)
        self.assertNotIn("ab", strings)  # below min_len=4

    def test_utf16le_strings(self):
        data = "secret_token_here".encode("utf-16-le") + b"\x00\x00"
        self.assertIn("secret_token_here", extract_strings(data))

    # NOTE: secret-format test inputs are assembled from parts so no
    # secret-format literal appears in this committed file — GitHub
    # secret scanning would block the push. All values are fabricated.
    def test_aws_key(self):
        findings = find_secrets(["AKIA" + "IOSFODNN7EXAMPLE"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "AWS Access Key")
        self.assertEqual(findings[0]["severity"], "High")

    def test_google_api_key(self):
        findings = find_secrets(["AIza" + "SyA-EXAMPLEKEY1234567890abcdefghijk"])
        self.assertTrue(any(f["type"] == "Google API Key" for f in findings))

    def test_jwt(self):
        token = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0."
                 "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
        self.assertTrue(any(f["type"] == "JWT Token"
                            for f in find_secrets([token])))

    def test_hardcoded_password(self):
        findings = find_secrets(["password=SuperSecret123"])
        self.assertTrue(any(f["type"] == "Hardcoded Password"
                            for f in findings))

    def test_private_key(self):
        findings = find_secrets(["-----BEGIN " + "RSA PRIVATE KEY-----"])
        self.assertTrue(any(f["severity"] == "High" for f in findings))

    def test_clean_string_no_findings(self):
        self.assertEqual(find_secrets(["hello world", "com.example.app"]), [])

    def test_dedup_same_secret_twice(self):
        findings = find_secrets(["AKIA" + "IOSFODNN7EXAMPLE",
                                 "AKIA" + "IOSFODNN7EXAMPLE"])
        self.assertEqual(len([f for f in findings
                              if f["type"] == "AWS Access Key"]), 1)

    def test_entropy(self):
        self.assertGreater(shannon_entropy("aB3$xY9!qW2#eR7*tU5"), 4.0)
        self.assertLess(shannon_entropy("aaaaaaaaaaaaaaaaaaaa"), 1.0)

    def test_high_entropy_flagged(self):
        blob = "kQ9xZ2vL8mN4pR7sT1wY5uI3oP6aS8dF0gH"
        findings = find_secrets([blob])
        self.assertTrue(any("High-entropy" in f["type"] for f in findings))

    def test_urls_extracted_by_analyzer_not_here(self):
        # URL regex lives in analyze_apk; secrets must not flag plain URLs
        self.assertEqual(find_secrets(["https://example.com/api"]), [])


class TestFixtureEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.apk = os.path.join(cls.tmp, "vuln.apk")
        build_fixture_apk(cls.apk)
        cls.report = analyze_apk(cls.apk)

    def test_fixture_is_valid_zip(self):
        self.assertTrue(zipfile.is_zipfile(self.apk))

    def test_package(self):
        self.assertEqual(self.report["manifest"]["package"],
                         "com.example.vulnapp")

    def test_version(self):
        self.assertEqual(self.report["manifest"]["version_code"], 1)
        self.assertEqual(self.report["manifest"]["version_name"], "1.0")

    def test_sdk(self):
        self.assertEqual(self.report["manifest"]["min_sdk"], 21)
        self.assertEqual(self.report["manifest"]["target_sdk"], 28)

    def test_dangerous_permissions(self):
        dangerous = self.report["manifest"]["dangerous_permissions"]
        self.assertIn("android.permission.CAMERA", dangerous)
        self.assertIn("android.permission.ACCESS_FINE_LOCATION", dangerous)
        self.assertIn("android.permission.READ_EXTERNAL_STORAGE", dangerous)
        self.assertNotIn("android.permission.INTERNET", dangerous)

    def test_flags(self):
        app = self.report["manifest"]["application"]
        self.assertTrue(app["debuggable"])
        self.assertTrue(app["allow_backup"])
        self.assertTrue(app["uses_cleartext_traffic"])

    def test_exported_components(self):
        self.assertEqual(self.report["manifest"]["total_exported"], 4)
        names = [c["name"] for bucket in
                 self.report["manifest"]["components"].values()
                 for c in bucket if c["exported"]]
        self.assertIn(".MainActivity", names)
        self.assertIn(".DataProvider", names)

    def test_intent_filter_launcher(self):
        acts = self.report["manifest"]["components"]["activities"]
        main = [a for a in acts if a["name"] == ".MainActivity"][0]
        self.assertIn("android.intent.action.MAIN",
                      main["intent_filters"][0]["actions"])
        self.assertIn("android.intent.category.LAUNCHER",
                      main["intent_filters"][0]["categories"])

    def test_provider_authorities(self):
        prov = self.report["manifest"]["components"]["providers"][0]
        self.assertEqual(prov["authorities"],
                         "com.example.vulnapp.provider")

    def test_secrets_found(self):
        types = {s["type"] for s in self.report["secrets"]}
        self.assertIn("AWS Access Key", types)
        self.assertIn("Google API Key", types)
        self.assertIn("JWT Token", types)
        self.assertIn("Hardcoded Password", types)
        self.assertIn("Firebase Database URL", types)

    def test_urls_found(self):
        self.assertIn("https://api.example.com/v1/secret",
                      self.report["urls"])
        self.assertIn("http://insecure.example.com/sync",
                      self.report["urls"])

    def test_emails_found(self):
        self.assertIn("support@example.com", self.report["emails"])

    def test_native_libs(self):
        self.assertEqual(len(self.report["native_libs"]), 3)
        self.assertEqual(self.report["architectures"],
                         ["arm64-v8a", "armeabi-v7a", "x86"])

    def test_trackers(self):
        names = {t["name"] for t in self.report["trackers"]}
        self.assertIn("Google Mobile Ads", names)
        self.assertIn("Facebook SDK", names)

    def test_signed(self):
        self.assertTrue(self.report["signed"])

    def test_risk_is_high_or_critical(self):
        self.assertIn(self.report["risk"]["level"], ("High", "Critical"))
        self.assertGreaterEqual(self.report["risk"]["score"], 40)

    def test_disclaimer_in_report(self):
        self.assertIn("AUTHORIZED USE ONLY", self.report["disclaimer"])

    def test_text_report(self):
        text = format_text(self.report)
        self.assertIn("com.example.vulnapp", text)
        self.assertIn("AUTHORIZED USE ONLY", text)
        self.assertIn("AWS Access Key", text)
        self.assertIn("[Risk]", text)

    def test_json_serializable(self):
        blob = json.dumps(self.report)
        back = json.loads(blob)
        self.assertEqual(back["manifest"]["package"], "com.example.vulnapp")


class TestEdgeCases(unittest.TestCase):
    def test_not_a_zip(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
            fh.write(b"not a zip file at all")
            path = fh.name
        try:
            with self.assertRaises(ValueError):
                analyze_apk(path)
        finally:
            os.unlink(path)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            analyze_apk("/nonexistent/app.apk")

    def test_zip_without_manifest(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
            path = fh.name
        try:
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00hello")
            with self.assertRaises(ValueError):
                analyze_apk(path)
        finally:
            os.unlink(path)

    def test_manifest_only_apk_no_dex(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
            path = fh.name
        try:
            axml = AXMLWriter().build(_simple_tree())
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)
            report = analyze_apk(path)
            self.assertEqual(report["dex"]["files"], [])
            self.assertEqual(report["dex"]["string_count"], 0)
            self.assertEqual(report["secrets"], [])
            self.assertEqual(report["manifest"]["package"], "com.test.app")
        finally:
            os.unlink(path)

    def test_clean_apk_low_risk(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
            path = fh.name
        try:
            tree = {
                "name": "manifest",
                "attrs": [
                    (None, "package", ("string", "com.clean.app")),
                    (ANDROID_NS, "versionCode", ("int", 3)),
                    (ANDROID_NS, "versionName", ("string", "3.0")),
                ],
                "children": [
                    {"name": "uses-sdk", "attrs": [
                        (ANDROID_NS, "minSdkVersion", ("int", 26)),
                        (ANDROID_NS, "targetSdkVersion", ("int", 34)),
                    ], "children": []},
                    {"name": "uses-permission", "attrs": [
                        (ANDROID_NS, "name",
                         ("string", "android.permission.INTERNET")),
                    ], "children": []},
                    {"name": "application", "attrs": [
                        (ANDROID_NS, "debuggable", ("bool", False)),
                        (ANDROID_NS, "allowBackup", ("bool", False)),
                    ], "children": [
                        {"name": "activity", "attrs": [
                            (ANDROID_NS, "name", ("string", ".Main")),
                            (ANDROID_NS, "exported", ("bool", True)),
                        ], "children": []},
                    ]},
                ],
            }
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("AndroidManifest.xml",
                            AXMLWriter().build(tree))
                zf.writestr("classes.dex",
                            b"dex\n035\x00" + b"\x00" * 50 +
                            b"com/clean/app/Main\x00hello world\x00")
            report = analyze_apk(path)
            self.assertEqual(report["risk"]["level"], "Low")
            self.assertEqual(report["secrets"], [])
        finally:
            os.unlink(path)


class TestCLI(unittest.TestCase):
    def test_cli_json_output(self):
        tmp = tempfile.mkdtemp()
        apk = os.path.join(tmp, "v.apk")
        build_fixture_apk(apk)
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"), apk, "--json"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["manifest"]["package"], "com.example.vulnapp")

    def test_cli_text_output_has_banner(self):
        tmp = tempfile.mkdtemp()
        apk = os.path.join(tmp, "v.apk")
        build_fixture_apk(apk)
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"), apk],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("BinSeeker", proc.stdout)
        self.assertIn("AUTHORIZED USE ONLY", proc.stdout)

    def test_cli_make_fixture(self):
        tmp = tempfile.mkdtemp()
        out = os.path.join(tmp, "made.apk")
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"),
             "--make-fixture", out],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(zipfile.is_zipfile(out))
        self.assertEqual(analyze_apk(out)["manifest"]["package"],
                         "com.example.vulnapp")

    def test_cli_missing_apk_exit_1(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"),
             "/nonexistent/x.apk"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)

    def test_cli_version(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"), "--version"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("BinSeeker", proc.stdout)

    def test_cli_output_file(self):
        tmp = tempfile.mkdtemp()
        apk = os.path.join(tmp, "v.apk")
        build_fixture_apk(apk)
        out = os.path.join(tmp, "report.txt")
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "binseeker.py"), apk,
             "--output", out],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out) as fh:
            self.assertIn("com.example.vulnapp", fh.read())


if __name__ == "__main__":
    unittest.main()
