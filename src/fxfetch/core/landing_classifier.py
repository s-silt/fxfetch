"""Offline page shape and stable ordering of caller-supplied candidate indices."""
from __future__ import annotations

import hashlib
import json
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

LABELS = ("benign", "fake_appstore_landing", "supersign_ota_portal",
          "anti_block_interstitial", "js_redirect_gate", "webview_shell_h5")
FEATURES = ("store", "reviews", "install", "ota", "profile", "apk", "qr", "open_external",
            "overlay", "ua_test", "js_location", "login", "password", "app_mount",
            "forms", "editorial", "sources", "catalog", "links", "depth", "button_ratio",
            "qr_ratio", "install_ratio", "redirects", "cross_host", "csp", "attachment")
RANK_FEATURES = ("apk_path", "attachment", "apk_mime", "ota_manifest", "profile_path",
                 "download_anchor", "observed_success", "markup", "redirect", "failure")
VOID = frozenset(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"])

def _pairs(items):
    result = {}
    for key, value in items:
        key = unicodedata.normalize("NFC", key)
        if key in result:
            raise ValueError("duplicate canonical key")
        result[key] = value
    return result


def _normal(value):
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if type(value) is int and -(2**63) <= value < 2**63:
        return value
    if isinstance(value, list):
        return [_normal(item) for item in value]
    if isinstance(value, dict):
        return _pairs((key, _normal(item)) for key, item in value.items())
    raise ValueError("unexpected policy value")


def canonical(value):
    return json.dumps(_normal(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def seal(policy):
    body = dict(policy)
    body.pop("sha256", None)
    return {**body, "sha256": hashlib.sha256(canonical(body)).hexdigest()}


def _read(path):
    with Path(path).open("rb") as reader:
        raw = reader.read(65537)
    if len(raw) > 65536:
        raise ValueError("policy too large")
    policy = _normal(json.loads(raw, object_pairs_hook=_pairs))
    if not isinstance(policy, dict) or policy.get("sha256") != seal(policy)["sha256"]:
        raise ValueError("policy digest mismatch")
    return policy


def _url(value):
    try:
        return urlsplit(value[:8192]) if isinstance(value, str) else urlsplit("")
    except ValueError:
        return urlsplit("")


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = self.buttons = self.images = self.links = self.qr = self.installs = 0
        self.depth = self.max_depth = 0
        self.flags = set()

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or "" for k, v in attrs[:64]}
        self.tags += 1
        self.depth += tag not in VOID
        self.max_depth = max(self.depth, self.max_depth)
        self.buttons += tag == "button" or attrs.get("role") == "button"
        self.images += tag == "img"
        self.links += tag == "a"
        dest = _url(attrs.get("href", ""))
        for suffix, flag in ((".apk", "apk"), (".mobileconfig", "profile")):
            if dest.path.lower().endswith(suffix):
                self.flags.add(flag)
        if dest.scheme == "itms-services":
            self.flags.add("ota")
        if tag == "input" and attrs.get("type", "").lower() == "password":
            self.flags.add("password")
        if tag in {"article", "time", "blockquote"}:
            self.flags.add("editorial")
        if tag == "form":
            self.flags.add("forms")
        if attrs.get("id", "").lower() in {"app", "root"}:
            self.flags.add("app_mount")
        if attrs.get("role") == "dialog" or tag == "dialog":
            self.flags.add("overlay")
        if tag == "img" and any(x in (attrs.get("alt", "") + attrs.get("class", "")).lower()
                                for x in ("qr", "二维码")):
            self.qr += 1
            self.flags.add("qr")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag not in VOID:
            self.depth = max(0, self.depth - 1)

    def handle_data(self, data):
        txt = data.casefold()
        groups = {"store": ("app store", "google play"), "reviews": ("rating", "评分", "reviews"),
                  "install": ("install", "安装"), "open_external": ("open in browser", "浏览器打开"),
                  "ua_test": ("micromessenger", "navigator.platform", "navigator.useragent"),
                  "js_location": ("location.replace", "location.href", "window.location"),
                  "login": ("sign in", "登录"), "sources": ("source code", "release notes", "checksum"),
                  "catalog": ("shopping cart", "加入购物车", "shopping bag")}
        for key, needles in groups.items():
            if any(word in txt for word in needles):
                self.flags.add(key)
                if key == "install":
                    self.installs += 1


def features(html, har):
    if not isinstance(html, str) or not isinstance(har, dict):
        raise TypeError("saved HTML and HAR required")
    page = _Page()
    page.feed(unicodedata.normalize("NFC", html[:131072]))
    page.close()
    log = har.get("log", {})
    entries = log.get("entries", []) if isinstance(log, dict) else []
    if not isinstance(entries, list):
        raise TypeError("invalid HAR entries")
    redirects = 0
    hosts = set()
    for row in entries[:256]:
        if not isinstance(row, dict):
            continue
        req, res = row.get("request"), row.get("response")
        if not isinstance(req, dict) or not isinstance(res, dict):
            continue
        host = _url(req.get("url")).hostname
        if host:
            hosts.add(host)
        status = res.get("status")
        redirects += type(status) is int and 300 <= status < 400
        headers = res.get("headers", [])
        for h in headers[:64] if isinstance(headers, list) else ():
            if not isinstance(h, dict):
                continue
            name = str(h.get("name", "")).casefold()
            if name == "content-security-policy":
                page.flags.add("csp")
            if name == "content-disposition" and "attachment" in str(h.get("value", "")).casefold():
                page.flags.add("attachment")
    values = {key: 8 for key in page.flags}
    values.update(links=min(8, page.links), depth=min(8, page.max_depth),
                  button_ratio=min(8, 32 * page.buttons // max(1, page.tags)),
                  qr_ratio=min(8, 8 * page.qr // max(1, page.images)),
                  install_ratio=min(8, 32 * page.installs // max(1, page.tags)),
                  redirects=min(8, redirects * 2), cross_host=min(8, max(0, len(hosts) - 1) * 2))
    return tuple(values.get(name, 0) for name in FEATURES)


def candidate_features(row):
    dest = _url(row.get("url"))
    path = dest.path.casefold()
    mime = str(row.get("mime", "")).split(";", 1)[0].strip().casefold()
    status = row.get("status", 0)
    status = status if type(status) is int else 0
    return tuple(int(x) for x in (path.endswith(".apk"), bool(row.get("attachment")),
                 mime == "application/vnd.android.package-archive", dest.scheme == "itms-services",
                 path.endswith(".mobileconfig"), bool(row.get("download")), 200 <= status < 300,
                 mime == "text/html", 300 <= status < 400, status >= 400))


def _row(values, size):
    return isinstance(values, list) and len(values) == size and all(
        type(x) is int and abs(x) <= 2**32 for x in values)


def output_count(n, budget, minimum=min):
    return minimum(minimum(n, 256), budget)


class LandingClassifier:
    def __init__(self, path):
        p = _read(path)
        expected = {"schema", "features", "rank_features", "labels", "scale", "weights",
                    "bias", "rank_weights", "min_margin", "sha256"}
        if (set(p) != expected or p["schema"] != "fxfetch.landing-policy.v1"
                or p["labels"] != list(LABELS) or p["features"] != list(FEATURES)
                or p["rank_features"] != list(RANK_FEATURES) or p["scale"] != 64
                or not isinstance(p["weights"], list) or len(p["weights"]) != len(LABELS)
                or not all(_row(row, len(FEATURES)) for row in p["weights"])
                or not _row(p["bias"], len(LABELS)) or not _row(p["rank_weights"], len(RANK_FEATURES))
                or not _row([p["min_margin"]], 1) or p["min_margin"] < 0):
            raise ValueError("invalid landing policy")
        self.weights = tuple(tuple(row) for row in p["weights"])
        self.bias = tuple(p["bias"])
        self.rank_weights = tuple(p["rank_weights"])
        self.margin = p["min_margin"]

    def scores(self, vector):
        if len(vector) != len(FEATURES) or any(type(x) is not int or not 0 <= x <= 8 for x in vector):
            raise ValueError("invalid page features")
        return tuple(base + sum(a * b for a, b in zip(row, vector, strict=True))
                     for row, base in zip(self.weights, self.bias, strict=True))

    def predict(self, vector):
        scores = self.scores(vector)
        index = max(range(len(scores)), key=scores.__getitem__)
        return LABELS[index] if scores[index] - scores[0] >= self.margin else LABELS[0]

    def classify(self, html, har):
        return self.predict(features(html, har))

    def rank(self, candidates, limit):
        if type(limit) is not int or limit < 0:
            raise ValueError("invalid candidate budget")
        rows = candidates[:256]
        def score(i):
            vector = candidate_features(rows[i])
            return sum(a * b for a, b in zip(vector, self.rank_weights, strict=True))
        return sorted(range(len(rows)), key=score, reverse=True)[:output_count(len(candidates), limit)]
