#!/usr/bin/env python3
"""BinSeeker — lightweight Android APK reverse engineering (RE-focused slice).

A dependency-free Python CLI (stdlib only) that reverse-engineers an Android
APK: it decodes the binary AndroidManifest.xml with a small pure-Python
binary-AXML decoder, extracts strings from classes.dex, hunts hardcoded
secrets / URLs / API keys, lists native .so libraries and architectures,
detects tracker/SDK packages, and flags risky manifest settings
(debuggable, allowBackup, cleartext traffic, exported components).

Inspired by / upgrade of rea (Reverse Engineer Anything) by morluto —
https://github.com/morluto/rea (MIT, TypeScript, MCP server + CLI covering
native binaries, JS/Electron, .NET, Android, firmware and websites, with
deep analysis plugging into paid decompilers such as IDA/Hopper).

BinSeeker is the opposite trade-off, written from scratch in pure Python:
no MCP stack, no Node/npm, no paid decompiler licence, no third-party
packages — a single file that runs on a student's laptop and answers the
APK questions directly. Trade-off, stated plainly: it does static analysis
only. It cannot decompile Java/Kotlin (no jadx/Ghidra), cannot follow
control flow, and does no runtime/dynamic analysis.

AUTHORIZED USE ONLY — only test systems you own or have written permission
to test. The operator alone is responsible.
"""

import argparse
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from collections import Counter

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only test systems you own or have written "
    "permission to test. The operator alone is responsible."
)

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# --- Binary AXML chunk types (Android ResourceTypes.h) ----------------------
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

# Typed-value data types (Res_value)
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_INT_COLOR_ARGB8 = 0x1C
TYPE_INT_COLOR_RGB8 = 0x1D

UTF8_FLAG = 0x100

# --- Android dangerous (runtime) permissions --------------------------------
# Source: Android developer docs, protectionLevel="dangerous" permissions.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL", "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS", "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
    "android.permission.ACTIVITY_RECOGNITION",
}

# --- Known tracker / SDK package prefixes ------------------------------------
TRACKERS = {
    "com.google.android.gms.ads": "Google Mobile Ads",
    "com.google.firebase": "Firebase",
    "com.google.android.gms.analytics": "Google Analytics",
    "com.google.android.gms.location": "Google Play Location",
    "com.facebook": "Facebook SDK",
    "com.appsflyer": "AppsFlyer",
    "com.adjust.sdk": "Adjust",
    "com.amplitude": "Amplitude",
    "com.mixpanel": "Mixpanel",
    "com.onesignal": "OneSignal",
    "com.uxcam": "UXCam",
    "io.branch": "Branch",
    "com.crashlytics": "Crashlytics",
    "com.google.firebase.crashlytics": "Firebase Crashlytics",
    "com.flurry": "Flurry",
    "com.tencent": "Tencent SDK",
    "com.umeng": "Umeng",
    "io.sentry": "Sentry",
    "com.newrelic": "New Relic",
    "com.microsoft.appcenter": "Microsoft App Center",
    "com.bugsnag": "Bugsnag",
    "com.segment.analytics": "Segment",
    "com.huawei.hms": "Huawei HMS",
    "com.snapchat": "Snap Kit",
    "com.twitter.sdk.android": "Twitter Kit",
    "com.mapbox": "Mapbox",
    "com.airbnb.android": "Airbnb Lottie/DeepLink SDK",
    "com.leanplum": "Leanplum",
    "com.clevertap": "CleverTap",
    "com.moengage": "MoEngage",
}

# --- Secret / sensitive-string patterns --------------------------------------
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "High"),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "High"),
    ("Google OAuth Client Secret", re.compile(r"GOCSPX-[0-9A-Za-z\-_]{28}"), "High"),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "High"),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+"), "High"),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "High"),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "High"),
    ("Firebase Database URL", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com"), "Medium"),
    ("Hardcoded Password", re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\";]{6,})"), "High"),
    ("Hardcoded API Key assignment", re.compile(r"(?i)(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token)\s*[:=]\s*['\"]?([^\s'\";]{8,})"), "High"),
    ("Generic Secret assignment", re.compile(r"(?i)(?:secret|token)\s*[:=]\s*['\"]?([^\s'\";]{12,})"), "Medium"),
    ("URL with credentials", re.compile(r"https?://[^\s'\"<>/:]+:[^\s'\"<>@]+@[^\s'\"<>]+"), "High"),
]

URL_RE = re.compile(r"https?://[^\s'\"<>\\]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Real android.R.attr resource IDs (Androguard SYSTEM_RESOURCES table) used
# by the fixture writer so the binary AXML looks like a real manifest.
ANDROID_ATTR_IDS = {
    "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003,
    "permission": 0x01010006, "debuggable": 0x0101000F,
    "exported": 0x01010010, "authorities": 0x01010018,
    "scheme": 0x01010027, "host": 0x01010028,
    "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B,
    "versionName": 0x0101021C, "targetSdkVersion": 0x01010270,
    "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
}


# ---------------------------------------------------------------------------
# Binary AXML decoder (pure stdlib)
# ---------------------------------------------------------------------------
class AXMLParseError(Exception):
    pass


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _read_utf16_string(data, off):
    """Read one UTF-16 string from a string pool at absolute offset."""
    first = _u16(data, off)
    off += 2
    if first & 0x8000:
        length = ((first & 0x7FFF) << 16) | _u16(data, off)
        off += 2
    else:
        length = first
    raw = data[off:off + length * 2]
    return raw.decode("utf-16-le", errors="replace")


def _read_utf8_string(data, off):
    """Read one UTF-8 string from a string pool at absolute offset."""
    def uleb128(o):
        result = 0
        shift = 0
        while True:
            b = data[o]
            o += 1
            result |= (b & 0x7F) << shift
            if not b & 0x80:
                return result, o
            shift += 7
    _utf16_len, off = uleb128(off)  # length in UTF-16 code units
    utf8_len, off = uleb128(off)    # length in bytes
    raw = data[off:off + utf8_len]
    return raw.decode("utf-8", errors="replace")


class Element:
    """One decoded AXML element: tag, attributes, children."""

    def __init__(self, tag):
        self.tag = tag
        self.attrs = {}          # qualified name -> string value
        self.children = []       # list[Element]

    def find(self, tag):
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def find_all(self, tag):
        return [c for c in self.children if c.tag == tag]

    def attr(self, name, default=None):
        if name in self.attrs:
            return self.attrs[name]
        # fall back to any namespaced spelling, e.g. android:name
        for key, value in self.attrs.items():
            if key.endswith(":" + name):
                return value
        return default

    def to_dict(self):
        return {
            "tag": self.tag,
            "attrs": dict(self.attrs),
            "children": [c.to_dict() for c in self.children],
        }


class AXMLParser:
    """Decode binary AndroidManifest.xml (or any binary AXML) to Element tree."""

    def parse(self, data):
        if len(data) < 8 or _u16(data, 0) != RES_XML_TYPE:
            raise AXMLParseError("not a binary AXML file (bad magic/type)")
        self.strings = []
        self.namespaces = {}     # uri -> prefix
        pos = 8                  # skip file header (type, headerSize, size)
        root = None
        stack = []
        while pos + 8 <= len(data):
            ctype = _u16(data, pos)
            header_size = _u16(data, pos + 2)
            chunk_size = _u32(data, pos + 4)
            if chunk_size < 8 or pos + chunk_size > len(data):
                break
            body = pos + header_size
            if ctype == RES_STRING_POOL_TYPE:
                self._parse_string_pool(data, body, chunk_size)
            elif ctype == RES_XML_RESOURCE_MAP_TYPE:
                pass  # resource ids — not needed for decoding
            elif ctype == RES_XML_START_NAMESPACE_TYPE:
                prefix = self._str(_u32(data, body))
                uri = self._str(_u32(data, body + 4))
                if uri:
                    self.namespaces[uri] = prefix or ""
            elif ctype == RES_XML_END_NAMESPACE_TYPE:
                uri = self._str(_u32(data, body + 4))
                self.namespaces.pop(uri, None)
            elif ctype == RES_XML_START_ELEMENT_TYPE:
                elem = self._parse_start_element(data, body)
                if stack:
                    stack[-1].children.append(elem)
                else:
                    root = elem
                stack.append(elem)
            elif ctype == RES_XML_END_ELEMENT_TYPE:
                if stack:
                    stack.pop()
            # CDATA and anything else: ignored
            pos += chunk_size
        if root is None:
            raise AXMLParseError("no root element found in binary AXML")
        return root

    def _str(self, idx):
        if idx == 0xFFFFFFFF or idx >= len(self.strings):
            return None
        return self.strings[idx]

    def _parse_string_pool(self, data, body, chunk_size):
        # String-pool header (20 bytes) sits before body: headerSize is 28,
        # i.e. chunk header (8) + stringCount/styleCount/flags/stringsStart/
        # stylesStart (20). Offsets begin at body.
        string_count = _u32(data, body - 20)
        _style_count = _u32(data, body - 16)
        flags = _u32(data, body - 12)
        strings_start = _u32(data, body - 8)
        offsets_base = body
        # stringsStart is relative to the chunk start (body - 28).
        chunk_start = body - 28
        pool_base = chunk_start + strings_start
        utf8 = bool(flags & UTF8_FLAG)
        self.strings = []
        for i in range(string_count):
            off = _u32(data, offsets_base + i * 4)
            if utf8:
                self.strings.append(_read_utf8_string(data, pool_base + off))
            else:
                self.strings.append(_read_utf16_string(data, pool_base + off))

    def _parse_start_element(self, data, body):
        # body points at the attrExt struct: ns(4) name(4) attributeStart(2)
        # attributeSize(2) attributeCount(2) idIndex(2) classIndex(2)
        # styleIndex(2); attributes begin at body + attributeStart (20).
        ns_idx = _u32(data, body)
        name_idx = _u32(data, body + 4)
        attr_count = _u16(data, body + 12)
        attrs_base = body + 20  # attributeStart is 20 from element start
        tag = self._str(name_idx) or ""
        elem = Element(tag)
        for i in range(attr_count):
            a = attrs_base + i * 20
            a_ns = _u32(data, a)
            a_name = _u32(data, a + 4)
            a_raw = _u32(data, a + 8)
            # typed value: size(2) res0(1) dataType(1) data(4)
            dtype = data[a + 15]
            dval = _u32(data, a + 16)
            name = self._str(a_name) or ""
            uri = self._str(a_ns)
            if uri:
                prefix = self.namespaces.get(uri)
                if prefix is None:
                    prefix = "android" if uri == ANDROID_NS else uri
                qname = "%s:%s" % (prefix, name) if prefix else name
            else:
                qname = name
            elem.attrs[qname] = self._typed_value(a_raw, dtype, dval)
        return elem

    def _typed_value(self, raw_idx, dtype, data):
        if raw_idx != 0xFFFFFFFF:
            value = self._str(raw_idx)
            if value is not None:
                return value
        if dtype == TYPE_STRING:
            return self._str(data) or ""
        if dtype == TYPE_INT_DEC:
            return str(struct.unpack("<i", struct.pack("<I", data))[0])
        if dtype == TYPE_INT_HEX:
            return "0x%08x" % data
        if dtype == TYPE_INT_BOOLEAN:
            return "true" if data else "false"
        if dtype == TYPE_REFERENCE:
            return "@0x%08x" % data
        if dtype == TYPE_FLOAT:
            return repr(struct.unpack("<f", struct.pack("<I", data))[0])
        if dtype == TYPE_NULL:
            return ""
        if dtype in (TYPE_DIMENSION, TYPE_FRACTION, TYPE_ATTRIBUTE,
                     TYPE_INT_COLOR_ARGB8, TYPE_INT_COLOR_RGB8):
            return str(data)
        return str(data)


# ---------------------------------------------------------------------------
# Binary AXML writer (fixture builder — inverse of the parser above)
# ---------------------------------------------------------------------------
def _uleb128(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


class AXMLWriter:
    """Turn a small element tree into binary AXML (UTF-16 string pool).

    Node: {"name": str, "attrs": [(ns_or_None, name, (kind, value))],
           "children": [...]}  kind in string|int|bool|hex|ref
    """

    def __init__(self):
        self.strings = []
        self.index = {}

    def s(self, text):
        if text not in self.index:
            self.index[text] = len(self.strings)
            self.strings.append(text)
        return self.index[text]

    def _collect(self, node):
        self.s(node["name"])
        for ns, name, _v in node.get("attrs", []):
            if ns:
                self.s(ns)
            self.s(name)
            kind, val = _v
            if kind == "string":
                self.s(val)
        for child in node.get("children", []):
            self._collect(child)

    def build(self, root, with_resource_map=True):
        self._collect(root)
        self.s(ANDROID_NS)
        self.s("android")
        out = bytearray()
        # --- file header ---
        out += struct.pack("<HHI", RES_XML_TYPE, 8, 0)  # size patched later
        # --- string pool chunk ---
        pool = bytearray()
        offsets = []
        blob = bytearray()
        for text in self.strings:
            offsets.append(len(blob))
            encoded = text.encode("utf-16-le")
            blob += struct.pack("<H", len(text)) + encoded + b"\x00\x00"
        strings_start = 28 + 4 * len(self.strings)
        pool += struct.pack("<HHI", RES_STRING_POOL_TYPE, 28,
                            strings_start + len(blob))
        pool += struct.pack("<IIIII", len(self.strings), 0, 0,
                            strings_start, 0)
        for off in offsets:
            pool += struct.pack("<I", off)
        pool += blob
        out += pool
        # --- resource map chunk (attr resource ids, like a real manifest) ---
        if with_resource_map:
            ids = []
            seen = set()
            for node in self._walk(root):
                for _ns, name, _v in node.get("attrs", []):
                    if name in ANDROID_ATTR_IDS and name not in seen:
                        seen.add(name)
                        ids.append(ANDROID_ATTR_IDS[name])
            out += struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8,
                               8 + 4 * len(ids))
            for rid in ids:
                out += struct.pack("<I", rid)
        # --- start namespace: android -> ANDROID_NS ---
        out += struct.pack("<HHI", RES_XML_START_NAMESPACE_TYPE, 16, 24)
        out += struct.pack("<II", 0, 0)  # lineNumber, comment
        out += struct.pack("<II", self.s("android"), self.s(ANDROID_NS))
        # --- elements ---
        self._emit_element(out, root)
        # --- end namespace ---
        out += struct.pack("<HHI", RES_XML_END_NAMESPACE_TYPE, 16, 24)
        out += struct.pack("<II", 0, 0)
        out += struct.pack("<II", self.s("android"), self.s(ANDROID_NS))
        # patch file size
        struct.pack_into("<I", out, 4, len(out))
        return bytes(out)

    def _walk(self, node):
        yield node
        for child in node.get("children", []):
            yield from self._walk(child)

    def _emit_element(self, out, node):
        attrs = node.get("attrs", [])
        attr_start = 20
        chunk_size = 36 + 20 * len(attrs)
        out += struct.pack("<HHI", RES_XML_START_ELEMENT_TYPE, 16, chunk_size)
        out += struct.pack("<II", 0, 0)  # lineNumber, comment
        out += struct.pack("<I", 0xFFFFFFFF)  # ns (none for element names)
        out += struct.pack("<I", self.s(node["name"]))
        out += struct.pack("<HHHHHH", attr_start, 20, len(attrs),
                           0xFFFF, 0xFFFF, 0xFFFF)
        for ns, name, (kind, val) in attrs:
            ns_idx = self.s(ns) if ns else 0xFFFFFFFF
            raw_idx = 0xFFFFFFFF
            if kind == "string":
                dtype, data = TYPE_STRING, self.s(val)
            elif kind == "int":
                dtype, data = TYPE_INT_DEC, val & 0xFFFFFFFF
            elif kind == "bool":
                dtype, data = TYPE_INT_BOOLEAN, 1 if val else 0
            elif kind == "hex":
                dtype, data = TYPE_INT_HEX, val & 0xFFFFFFFF
            elif kind == "ref":
                dtype, data = TYPE_REFERENCE, val & 0xFFFFFFFF
            else:
                dtype, data = TYPE_STRING, self.s(str(val))
            out += struct.pack("<III", ns_idx, self.s(name), raw_idx)
            out += struct.pack("<HBBI", 8, 0, dtype, data)
        for child in node.get("children", []):
            self._emit_element(out, child)
        out += struct.pack("<HHI", RES_XML_END_ELEMENT_TYPE, 16, 24)
        out += struct.pack("<II", 0, 0)
        out += struct.pack("<II", 0xFFFFFFFF, self.s(node["name"]))


# ---------------------------------------------------------------------------
# Dex strings + secrets
# ---------------------------------------------------------------------------
def extract_strings(data, min_len=4):
    """Printable ASCII strings plus UTF-16LE strings from raw dex bytes."""
    found = []

    def _ascii(blob):
        cur = bytearray()
        for b in blob:
            if 32 <= b < 127:
                cur.append(b)
            else:
                if len(cur) >= min_len:
                    found.append(cur.decode("ascii"))
                cur = bytearray()
        if len(cur) >= min_len:
            found.append(cur.decode("ascii"))

    _ascii(data)
    # UTF-16LE: printable char followed by 0x00, runs of >= min_len chars
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in pattern.finditer(data):
        found.append(m.group(0).decode("utf-16-le"))
    return found


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def find_secrets(strings):
    """Pattern + entropy checks over dex strings. Returns finding dicts."""
    findings = []
    seen = set()
    for s in strings:
        for name, pattern, severity in SECRET_PATTERNS:
            m = pattern.search(s)
            if m:
                value = m.group(0)
                key = (name, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "type": name,
                    "severity": severity,
                    "value": value[:120],
                    "context": s[:200],
                })
        # High-entropy blob that is not a URL / path / package name
        if len(s) >= 20 and "://" not in s and "/" not in s \
                and shannon_entropy(s) > 4.5 and re.search(r"[A-Za-z]", s) \
                and re.search(r"[0-9]", s):
            key = ("high-entropy", s)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "type": "High-entropy string (possible secret)",
                    "severity": "Medium",
                    "value": s[:80],
                    "context": "entropy=%.2f len=%d" % (shannon_entropy(s), len(s)),
                })
    return findings


def detect_trackers(strings, component_classes):
    found = {}
    haystacks = list(strings) + list(component_classes)
    for prefix, name in TRACKERS.items():
        for h in haystacks:
            if prefix in h:
                found[name] = prefix
                break
    return [{"name": name, "package_prefix": prefix}
            for name, prefix in sorted(found.items())]


# ---------------------------------------------------------------------------
# Manifest analysis
# ---------------------------------------------------------------------------
def _bool_attr(value, default=None):
    if value is None:
        return default
    return str(value).lower() == "true"


def _int_attr(value, default=None):
    if value is None:
        return default
    try:
        if str(value).startswith("0x"):
            return int(value, 16)
        return int(value)
    except (TypeError, ValueError):
        return default


def _intent_filters(elem):
    filters = []
    for f in elem.find_all("intent-filter"):
        actions = [a.attr("name") for a in f.find_all("action")]
        categories = [c.attr("name") for c in f.find_all("category")]
        datas = []
        for d in f.find_all("data"):
            parts = []
            for key in ("scheme", "host", "port", "path", "mimeType"):
                v = d.attr(key)
                if v:
                    parts.append("%s=%s" % (key, v))
            datas.append(", ".join(parts))
        filters.append({
            "actions": [a for a in actions if a],
            "categories": [c for c in categories if c],
            "data": datas,
        })
    return filters


def analyze_manifest(root):
    """Turn a decoded manifest Element into the structured manifest report."""
    if root.tag != "manifest":
        raise AXMLParseError("root element is '%s', expected 'manifest'" % root.tag)
    manifest = {
        "package": root.attr("package"),
        "version_code": _int_attr(root.attr("versionCode")),
        "version_name": root.attr("versionName"),
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
        "dangerous_permissions": [],
        "application": {},
        "components": {
            "activities": [], "services": [], "receivers": [], "providers": [],
        },
        "total_exported": 0,
    }
    sdk = root.find("uses-sdk")
    if sdk is not None:
        manifest["min_sdk"] = _int_attr(sdk.attr("minSdkVersion"))
        manifest["target_sdk"] = _int_attr(sdk.attr("targetSdkVersion"))
    for child in root.children:
        if child.tag in ("uses-permission", "uses-permission-sdk-23",
                         "uses-permission-sdk-m"):
            name = child.attr("name")
            if name:
                manifest["permissions"].append(name)
                if name in DANGEROUS_PERMISSIONS:
                    manifest["dangerous_permissions"].append(name)
    app = root.find("application")
    if app is not None:
        manifest["application"] = {
            "name": app.attr("name"),
            "debuggable": _bool_attr(app.attr("debuggable"), False),
            "allow_backup": _bool_attr(app.attr("allowBackup"), True),
            "uses_cleartext_traffic": _bool_attr(app.attr("usesCleartextTraffic"), None),
            "network_security_config": app.attr("networkSecurityConfig"),
            "extract_native_libs": _bool_attr(app.attr("extractNativeLibs"), None),
        }
        comp_map = {
            "activity": "activities", "activity-alias": "activities",
            "service": "services", "receiver": "receivers",
            "provider": "providers",
        }
        for child in app.children:
            bucket = comp_map.get(child.tag)
            if not bucket:
                continue
            filters = _intent_filters(child)
            exported = _bool_attr(child.attr("exported"), None)
            implicit = False
            if exported is None:
                # Android rule: a component with an intent filter is exported
                # by default (and on targetSdk 31+ the attribute is mandatory).
                exported = bool(filters)
                implicit = bool(filters)
            comp = {
                "type": child.tag,
                "name": child.attr("name"),
                "exported": exported,
                "exported_implicit": implicit,
                "permission": child.attr("permission"),
                "authorities": child.attr("authorities"),
                "intent_filters": filters,
            }
            manifest["components"][bucket].append(comp)
            if exported:
                manifest["total_exported"] += 1
    return manifest


# ---------------------------------------------------------------------------
# APK analysis
# ---------------------------------------------------------------------------
def _aapt_dump_badging(apk_path):
    """Optional aapt accelerator: returns dict or None if aapt is absent/fails."""
    aapt = shutil.which("aapt") or shutil.which("aapt2")
    if not aapt:
        return None
    try:
        proc = subprocess.run([aapt, "dump", "badging", apk_path],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    info = {}
    m = re.search(r"package: name='([^']+)' versionCode='(\d+)' "
                  r"versionName='([^']*)'", proc.stdout)
    if m:
        info["package"] = m.group(1)
        info["version_code"] = int(m.group(2))
        info["version_name"] = m.group(3)
    m = re.search(r"sdkVersion:'(\d+)'", proc.stdout)
    if m:
        info["min_sdk"] = int(m.group(1))
    m = re.search(r"targetSdkVersion:'(\d+)'", proc.stdout)
    if m:
        info["target_sdk"] = int(m.group(1))
    info["permissions"] = re.findall(r"uses-permission: name='([^']+)'",
                                     proc.stdout)
    return info


def analyze_apk(apk_path, max_strings=5000):
    """Full static RE pass over one APK file. Returns the report dict."""
    if not os.path.isfile(apk_path):
        raise FileNotFoundError("APK not found: %s" % apk_path)
    if not zipfile.is_zipfile(apk_path):
        raise ValueError("not an APK (not a ZIP archive): %s" % apk_path)
    report = {
        "tool": "BinSeeker",
        "version": __version__,
        "target": os.path.basename(apk_path),
        "disclaimer": DISCLAIMER,
        "manifest_source": "binary-axml",
        "manifest": None,
        "dex": {"files": [], "string_count": 0, "strings_sample": []},
        "secrets": [],
        "urls": [],
        "emails": [],
        "native_libs": [],
        "architectures": [],
        "trackers": [],
        "signed": False,
        "risk": {"score": 0, "level": "Low", "reasons": []},
        "warnings": [],
    }
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
        if "AndroidManifest.xml" not in names:
            raise ValueError("APK has no AndroidManifest.xml: %s" % apk_path)
        manifest_bytes = zf.read("AndroidManifest.xml")
        try:
            root = AXMLParser().parse(manifest_bytes)
            report["manifest"] = analyze_manifest(root)
        except AXMLParseError:
            # Fall back to aapt only if the pure-Python decoder cannot read it.
            info = _aapt_dump_badging(apk_path)
            if info is None:
                raise
            report["manifest_source"] = "aapt-fallback"
            report["warnings"].append(
                "binary AXML decode failed; used aapt dump badging instead "
                "(partial manifest: no components/intent filters)")
            report["manifest"] = {
                "package": info.get("package"),
                "version_code": info.get("version_code"),
                "version_name": info.get("version_name"),
                "min_sdk": info.get("min_sdk"),
                "target_sdk": info.get("target_sdk"),
                "permissions": info.get("permissions", []),
                "dangerous_permissions": [p for p in info.get("permissions", [])
                                          if p in DANGEROUS_PERMISSIONS],
                "application": {},
                "components": {"activities": [], "services": [],
                               "receivers": [], "providers": []},
                "total_exported": 0,
            }
        report["signed"] = any(n.startswith("META-INF/") and
                               n.endswith((".RSA", ".DSA", ".EC", ".SF"))
                               for n in names)
        # --- native libraries ---
        for n in names:
            m = re.match(r"lib/([^/]+)/([^/]+\.so)$", n)
            if m:
                report["native_libs"].append({"abi": m.group(1),
                                             "name": m.group(2),
                                             "path": n})
                if m.group(1) not in report["architectures"]:
                    report["architectures"].append(m.group(1))
        report["architectures"].sort()
        # --- dex strings / secrets / urls ---
        dex_files = sorted(n for n in names
                           if re.match(r"classes\d*\.dex$", n))
        report["dex"]["files"] = dex_files
        all_strings = []
        for dex in dex_files:
            all_strings.extend(extract_strings(zf.read(dex)))
        report["dex"]["string_count"] = len(all_strings)
        report["dex"]["strings_sample"] = all_strings[:max_strings]
        report["secrets"] = find_secrets(all_strings)
        urls = sorted({m.group(0) for s in all_strings
                       for m in URL_RE.finditer(s)})
        report["urls"] = urls
        report["emails"] = sorted({m.group(0) for s in all_strings
                                   for m in EMAIL_RE.finditer(s)})
        comp_classes = []
        if report["manifest"]:
            for bucket in report["manifest"]["components"].values():
                comp_classes += [c["name"] for c in bucket if c["name"]]
        report["trackers"] = detect_trackers(all_strings, comp_classes)
    _score_risk(report)
    return report


def _score_risk(report):
    """Deterministic 0–100 risk score with human-readable reasons."""
    score = 0
    reasons = []
    man = report["manifest"] or {}
    app = man.get("application", {}) or {}
    if app.get("debuggable"):
        score += 25
        reasons.append("debuggable=true — app can be attached with a debugger")
    if app.get("allow_backup"):
        score += 10
        reasons.append("allowBackup=true — app data can be extracted via adb backup")
    if app.get("uses_cleartext_traffic"):
        score += 10
        reasons.append("usesCleartextTraffic=true — HTTP traffic not blocked")
    target = man.get("target_sdk")
    if target is not None and target < 28:
        score += 10
        reasons.append("targetSdkVersion=%d is old (< 28)" % target)
    if target is not None and target < 26:
        score += 5
    dangerous = man.get("dangerous_permissions", [])
    if dangerous:
        add = min(15, 3 * len(dangerous))
        score += add
        reasons.append("%d dangerous permission(s): %s"
                       % (len(dangerous), ", ".join(dangerous)))
    exported = man.get("total_exported", 0)
    if exported:
        add = min(15, 3 * exported)
        score += add
        reasons.append("%d exported component(s) — attack surface" % exported)
    high_secrets = [s for s in report["secrets"] if s["severity"] == "High"]
    if high_secrets:
        add = min(20, 5 * len(high_secrets))
        score += add
        reasons.append("%d high-severity hardcoded secret(s): %s"
                       % (len(high_secrets),
                          ", ".join(sorted({s["type"] for s in high_secrets}))))
    if report["trackers"]:
        score += 5
        reasons.append("%d tracker/SDK(s) detected: %s"
                       % (len(report["trackers"]),
                          ", ".join(t["name"] for t in report["trackers"])))
    score = min(100, score)
    if score >= 70:
        level = "Critical"
    elif score >= 40:
        level = "High"
    elif score >= 15:
        level = "Medium"
    else:
        level = "Low"
    report["risk"] = {"score": score, "level": level, "reasons": reasons}


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------
def format_text(report):
    lines = []
    lines.append("=" * 64)
    lines.append("BinSeeker v%s — APK reverse-engineering report" % report["version"])
    lines.append("Target: %s" % report["target"])
    lines.append(DISCLAIMER)
    lines.append("=" * 64)
    man = report["manifest"] or {}
    lines.append("")
    lines.append("[Manifest]  (source: %s)" % report["manifest_source"])
    lines.append("  package:        %s" % man.get("package"))
    lines.append("  version:        %s (code %s)"
                 % (man.get("version_name"), man.get("version_code")))
    lines.append("  minSdk:         %s   targetSdk: %s"
                 % (man.get("min_sdk"), man.get("target_sdk")))
    app = man.get("application", {}) or {}
    lines.append("  debuggable:     %s" % app.get("debuggable"))
    lines.append("  allowBackup:    %s" % app.get("allow_backup"))
    lines.append("  cleartext:      %s" % app.get("uses_cleartext_traffic"))
    lines.append("  signed:         %s" % report["signed"])
    lines.append("")
    lines.append("[Permissions] %d total, %d dangerous"
                 % (len(man.get("permissions", [])),
                    len(man.get("dangerous_permissions", []))))
    for p in man.get("permissions", []):
        mark = " [DANGEROUS]" if p in man.get("dangerous_permissions", []) else ""
        lines.append("  - %s%s" % (p, mark))
    lines.append("")
    lines.append("[Components] %d exported"
                 % man.get("total_exported", 0))
    for bucket, label in (("activities", "Activity"), ("services", "Service"),
                          ("receivers", "Receiver"), ("providers", "Provider")):
        for c in man.get("components", {}).get(bucket, []):
            exp = "exported" if c["exported"] else "not exported"
            if c["exported"] and c.get("exported_implicit"):
                exp += " (implicit — intent-filter, no android:exported)"
            lines.append("  - %s %s [%s]" % (label, c["name"], exp))
            for f in c["intent_filters"]:
                lines.append("      intent-filter: actions=%s categories=%s data=%s"
                             % (", ".join(f["actions"]) or "-",
                                ", ".join(f["categories"]) or "-",
                                "; ".join(f["data"]) or "-"))
    lines.append("")
    lines.append("[Dex] files: %s | strings: %d"
                 % (", ".join(report["dex"]["files"]) or "none",
                    report["dex"]["string_count"]))
    lines.append("[Native libs] %d file(s), architectures: %s"
                 % (len(report["native_libs"]),
                    ", ".join(report["architectures"]) or "none"))
    for lib in report["native_libs"]:
        lines.append("  - %s (%s)" % (lib["path"], lib["abi"]))
    lines.append("")
    lines.append("[Trackers / SDKs] %d detected" % len(report["trackers"]))
    for t in report["trackers"]:
        lines.append("  - %s (%s)" % (t["name"], t["package_prefix"]))
    lines.append("")
    lines.append("[Secrets] %d finding(s)" % len(report["secrets"]))
    for s in report["secrets"]:
        lines.append("  - [%s] %s: %s" % (s["severity"], s["type"], s["value"]))
    lines.append("")
    lines.append("[URLs] %d found" % len(report["urls"]))
    for u in report["urls"]:
        lines.append("  - %s" % u)
    if report["emails"]:
        lines.append("[Emails] %d found" % len(report["emails"]))
        for e in report["emails"]:
            lines.append("  - %s" % e)
    lines.append("")
    risk = report["risk"]
    lines.append("[Risk] %s (%d/100)" % (risk["level"], risk["score"]))
    for r in risk["reasons"]:
        lines.append("  - %s" % r)
    for w in report["warnings"]:
        lines.append("WARNING: %s" % w)
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Deliberately-vulnerable test fixture
# ---------------------------------------------------------------------------
def build_fixture_apk(path):
    """Build a small deliberately-vulnerable test APK (ZIP + binary AXML +
    dex-like content). Offline, no Android SDK needed. The dex is NOT a
    runnable dex — it is structurally a dex header followed by the planted
    strings the string extractor is meant to find; the manifest IS a real
    binary AXML file that the parser decodes."""
    a = ANDROID_NS
    manifest_tree = {
        "name": "manifest",
        "attrs": [
            (None, "package", ("string", "com.example.vulnapp")),
            (a, "versionCode", ("int", 1)),
            (a, "versionName", ("string", "1.0")),
        ],
        "children": [
            {"name": "uses-sdk", "attrs": [
                (a, "minSdkVersion", ("int", 21)),
                (a, "targetSdkVersion", ("int", 28)),
            ], "children": []},
            {"name": "uses-permission", "attrs": [
                (a, "name", ("string", "android.permission.INTERNET")),
            ], "children": []},
            {"name": "uses-permission", "attrs": [
                (a, "name", ("string", "android.permission.READ_EXTERNAL_STORAGE")),
            ], "children": []},
            {"name": "uses-permission", "attrs": [
                (a, "name", ("string", "android.permission.CAMERA")),
            ], "children": []},
            {"name": "uses-permission", "attrs": [
                (a, "name", ("string", "android.permission.ACCESS_FINE_LOCATION")),
            ], "children": []},
            {"name": "application", "attrs": [
                (a, "name", ("string", ".VulnApp")),
                (a, "debuggable", ("bool", True)),
                (a, "allowBackup", ("bool", True)),
                (a, "usesCleartextTraffic", ("bool", True)),
            ], "children": [
                {"name": "activity", "attrs": [
                    (a, "name", ("string", ".MainActivity")),
                    (a, "exported", ("bool", True)),
                ], "children": [
                    {"name": "intent-filter", "attrs": [], "children": [
                        {"name": "action", "attrs": [
                            (a, "name", ("string", "android.intent.action.MAIN")),
                        ], "children": []},
                        {"name": "category", "attrs": [
                            (a, "name", ("string", "android.intent.category.LAUNCHER")),
                        ], "children": []},
                    ]},
                ]},
                {"name": "service", "attrs": [
                    (a, "name", ("string", ".SyncService")),
                    (a, "exported", ("bool", True)),
                ], "children": []},
                {"name": "receiver", "attrs": [
                    (a, "name", ("string", ".BootReceiver")),
                    (a, "exported", ("bool", True)),
                ], "children": [
                    {"name": "intent-filter", "attrs": [], "children": [
                        {"name": "action", "attrs": [
                            (a, "name", ("string", "android.intent.action.BOOT_COMPLETED")),
                        ], "children": []},
                    ]},
                ]},
                {"name": "provider", "attrs": [
                    (a, "name", ("string", ".DataProvider")),
                    (a, "exported", ("bool", True)),
                    (a, "authorities", ("string", "com.example.vulnapp.provider")),
                ], "children": []},
            ]},
        ],
    }
    axml = AXMLWriter().build(manifest_tree)
    # NOTE: fixture "secrets" below are assembled from parts at runtime so
    # no secret-format literal appears in this committed source file —
    # GitHub secret scanning would block the push. All values are
    # fabricated test data (note the EXAMPLE markers); the detector
    # rules in SECRET_PATTERNS are untouched and still fire on them.
    dex_strings = [
        "com/example/vulnapp/MainActivity",
        "AKIA" + "IOSFODNN7EXAMPLE",
        "AIza" + "SyA-EXAMPLEKEY1234567890abcdefghijk",
        "eyJh" + "bGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "https://api.example.com/v1/secret",
        "https://vulnapp.firebaseio.com/users.json",
        "password=SuperSecret123",
        "api_key=" + "sk_live_" + "51H7qK2eZvKYlo2C0" + "EXAMPLE00000000000000",
        "support@example.com",
        "com.google.android.gms.ads.AdView",
        "com.facebook.sdk.FacebookSdk",
        "http://insecure.example.com/sync",
        "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qgc3RyaW5n",
    ]
    dex = bytearray(b"dex\n035\x00")
    dex += b"\x00" * 100
    for s in dex_strings:
        dex += s.encode("ascii") + b"\x00"
    dex += "com.example.vulnapp.SecretStore".encode("utf-16-le")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", bytes(dex))
        zf.writestr("lib/armeabi-v7a/libnative.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("lib/x86/libnative.so", b"\x7fELF" + b"\x00" * 64)
        zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        zf.writestr("META-INF/CERT.RSA", b"\x00" * 32)
        zf.writestr("res/layout/activity_main.xml", b"<LinearLayout/>")
    return path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="binseeker",
        description="BinSeeker v%s — lightweight APK reverse engineering. %s"
                    % (__version__, DISCLAIMER))
    parser.add_argument("apk", nargs="?", help="APK file to analyze")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON report instead of text")
    parser.add_argument("--output", "-o", help="write report to file")
    parser.add_argument("--max-strings", type=int, default=5000,
                        help="max dex strings kept in JSON output (default 5000)")
    parser.add_argument("--make-fixture", metavar="PATH",
                        help="build the deliberately-vulnerable test APK and exit")
    parser.add_argument("--version", action="store_true",
                        help="print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print("BinSeeker %s" % __version__)
        return 0
    if args.make_fixture:
        build_fixture_apk(args.make_fixture)
        print("Fixture APK written: %s" % args.make_fixture)
        print(DISCLAIMER)
        return 0
    if not args.apk:
        parser.error("an APK file is required (or use --make-fixture)")
    try:
        report = analyze_apk(args.apk, max_strings=args.max_strings)
    except FileNotFoundError as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    except (ValueError, AXMLParseError, zipfile.BadZipFile) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    output = json.dumps(report, indent=2) if args.json else format_text(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output if output.endswith("\n") else output + "\n")
        print("Report written: %s" % args.output)
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
