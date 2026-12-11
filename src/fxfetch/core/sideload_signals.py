"""Bounded sideload handoff signals (rendered_visible_text, clipboard_writes, download_triggers).

All emitted summaries project exclusively into open keys on
``fxfetch.analysis-handoff.v1`` (``analysis.json``) without modifying the
closed-key ``fxfetch.task-evidence.v2`` manifest schema.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit, urlunsplit

MAX_RENDERED_VISIBLE_TEXT_BYTES = 256 * 1024
MAX_VISIBLE_DOM_NODES = 25_000
MAX_VISIBLE_CONTROLS = 128
MAX_VISIBLE_IMAGES = 64
MAX_VISIBLE_LINKS = 64
MAX_CLIPBOARD_EVENTS = 32
MAX_CLIPBOARD_FIRST_EVENTS = MAX_CLIPBOARD_EVENTS - 1
MAX_CLIPBOARD_PAYLOAD_BYTES = 4096
MAX_DOWNLOAD_TRIGGER_EVENTS = 64
MAX_INPAGE_TRIGGER_EVENTS = 32
MAX_VISIBLE_SNAPSHOTS = 8
MAX_BINDING_RAW_CHARS = 16_384
MAX_BINDING_CALLS = 1024
MAX_BINDING_CALLS_PER_SESSION = 192
MAX_URL_FIELD_CHARS = 2048
MAX_TEXT_CHUNK_ASCII_BYTES = 24_000
MAX_TEXT_CHUNKS = 128
MAX_GAPS = 64
_MAX_TOTAL_CLIP_CALLS = 10_000_000

_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")
_DATA_MEDIA_RE = re.compile(r"^[a-z0-9.+_-]{1,32}/[a-z0-9.+_-]{1,48}$")
_SAFE_INTENT_PART_RE = re.compile(
    r"^(?:scheme|package|action|category|component|launchFlags)=[A-Za-z0-9._:/$-]{1,96}$"
)
_DISPOSITION_FILENAME_RE = re.compile(
    r"""filename\*?\s*=\s*(?:UTF-8''|["'])?([^;"'\r\n]{1,256})""",
    re.IGNORECASE,
)
_CUSTOM_SIDELOAD_SCHEMES: frozenset[str] = frozenset(
    {"itms-services", "intent", "market", "itms-apps"}
)
_CLIPBOARD_SOURCE_APIS: frozenset[str] = frozenset(
    {
        "navigator.clipboard.writeText",
        "navigator.clipboard.write",
        "document.execCommand.copy",
        "ClipboardEvent.clipboardData.setData",
    }
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_STATS_JOURNAL_MILESTONES: frozenset[int] = frozenset(
    {32, 64, 128, 256, 512, 1024, 4096, 16384, 65536, 262144, 1048576}
)


def new_binding_name() -> str:
    """Return a per-capture unguessable CDP binding name."""
    return f"__fxfetch_sl_{secrets.token_hex(12)}"


def _strip_control_chars(text: str, *, preserve_newlines: bool) -> str:
    """Drop C0/C1 controls and unpaired UTF-16 surrogates so UTF-8 encoding never raises."""
    if preserve_newlines:
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        return "".join(
            ch
            for ch in normalized
            if (
                ch in ("\n", "\t")
                or (
                    ord(ch) >= 0x20
                    and not (0x7F <= ord(ch) <= 0x9F)
                    and not (0xD800 <= ord(ch) <= 0xDFFF)
                )
            )
        )
    return "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in text
        if (
            ch in ("\r", "\n", "\t")
            or (
                ord(ch) >= 0x20
                and not (0x7F <= ord(ch) <= 0x9F)
                and not (0xD800 <= ord(ch) <= 0xDFFF)
            )
        )
    )


def truncate_utf8_clean(
    raw: object,
    max_bytes: int,
    *,
    preserve_newlines: bool = True,
) -> tuple[str, int, int, bool, str]:
    """Normalize text, strip dangerous C0/C1/surrogates, and truncate cleanly on a UTF-8 boundary."""
    text = raw if isinstance(raw, str) else ""
    cleaned = _strip_control_chars(text, preserve_newlines=preserve_newlines)
    encoded = cleaned.encode("utf-8", errors="ignore")
    truncated = len(encoded) > max_bytes
    if truncated:
        clipped_bytes = encoded[:max_bytes]
        cleaned = clipped_bytes.decode("utf-8", errors="ignore")
        encoded = cleaned.encode("utf-8", errors="ignore")
    digest = hashlib.sha256(encoded).hexdigest()
    return cleaned, len(encoded), len(cleaned), truncated, digest


def sanitize_filename_token(raw: object) -> str | None:
    """Return a traversal-safe single filename token (rejecting path separators, '..', and ':')."""
    if not isinstance(raw, str):
        return None
    cleaned = _strip_control_chars(raw, preserve_newlines=False).strip()
    if not cleaned:
        return None
    normalized = cleaned.replace("\\", "/")
    base = posixpath.basename(normalized.rstrip("/")).strip()
    if not base or base in {".", ".."} or ".." in base or "/" in base or "\\" in base or ":" in base:
        return None
    return base[:128]


def _strip_url_userinfo(raw: str) -> str | None:
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"}:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))


def _redact_intent_url(raw: str) -> str:
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "intent://"
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    path = parsed.path or ""
    base = f"{scheme}://{host}{path}"
    if scheme == "intent" and parsed.fragment:
        safe_parts = [
            part
            for part in parsed.fragment.split(";")
            if part in {"Intent", "end"} or _SAFE_INTENT_PART_RE.fullmatch(part) is not None
        ]
        if safe_parts:
            base = f"{base}#{';'.join(safe_parts[:12])}"
    return base[:MAX_URL_FIELD_CHARS]


def redact_handoff_url(raw: object) -> str | None:
    """Strip credentials and unsafe schemes/bodies while preserving bounded forensics."""
    if not isinstance(raw, str):
        return None
    cleaned = _strip_control_chars(raw, preserve_newlines=False).strip()
    if not cleaned or _WIN_PATH_RE.match(cleaned):
        return None
    lower = cleaned.lower()
    if lower.startswith(("file:", "javascript:", "vbscript:")):
        return None
    if lower.startswith("data:"):
        comma = cleaned.find(",")
        header = cleaned[:comma] if comma >= 0 else cleaned[:128]
        raw_media = header[5:].split(";", 1)[0].strip().lower()
        media = raw_media if _DATA_MEDIA_RE.fullmatch(raw_media) else "application/octet-stream"
        return f"data:{media}"
    if lower.startswith("blob:"):
        inner = cleaned[5:]
        redacted_inner = _strip_url_userinfo(inner)
        if redacted_inner is not None:
            return f"blob:{redacted_inner}"[:MAX_URL_FIELD_CHARS]
        return "blob:null"
    if lower.startswith("itms-services://"):
        try:
            parsed = urlsplit(cleaned)
            qs = parse_qs(parsed.query)
        except ValueError:
            return "itms-services://?action=download-manifest"
        nested_list = qs.get("url") or []
        if nested_list:
            nested = _strip_url_userinfo(nested_list[0].strip())
            if nested:
                return f"itms-services://?action=download-manifest&url={nested}"[:MAX_URL_FIELD_CHARS]
        return "itms-services://?action=download-manifest"
    if lower.startswith(("intent://", "market://", "itms-apps://")):
        return _redact_intent_url(cleaned)
    if "://" in cleaned:
        stripped = _strip_url_userinfo(cleaned)
        if stripped is None:
            return None
        return stripped[:MAX_URL_FIELD_CHARS]
    return None


def _url_scheme(raw: str | None) -> str:
    if not raw:
        return ""
    if ":" in raw:
        scheme = raw.split(":", 1)[0].strip().lower()
        if re.fullmatch(r"[a-z][a-z0-9+.-]{0,31}", scheme):
            return scheme
    return ""


def _infer_package_kind(
    url: str | None,
    content_type: str = "",
    content_disposition: str = "",
    suggested_filename: str | None = None,
) -> str | None:
    ct = content_type.lower()
    if "android.package-archive" in ct:
        return "apk"
    if "x-apple-aspen-config" in ct:
        return "mobileconfig"
    if "x-plist" in ct or "xml-plist" in ct:
        return "plist"
    candidates: list[str] = []
    if suggested_filename:
        candidates.append(suggested_filename.lower())
    disp_match = _DISPOSITION_FILENAME_RE.search(content_disposition)
    if disp_match:
        tok = sanitize_filename_token(disp_match.group(1))
        if tok:
            candidates.append(tok.lower())
    if url:
        low = url.lower()
        if low.startswith("itms-services://"):
            return "plist"
        try:
            candidates.append(urlsplit(url).path.lower())
        except ValueError:
            candidates.append(low)
    for cand in candidates:
        if cand.endswith(".apk"):
            return "apk"
        if cand.endswith(".ipa"):
            return "ipa"
        if cand.endswith(".mobileconfig"):
            return "mobileconfig"
        if cand.endswith(".plist"):
            return "plist"
    return None


def _disposition_filename(content_disposition: str) -> str | None:
    match = _DISPOSITION_FILENAME_RE.search(content_disposition)
    if not match:
        return None
    return sanitize_filename_token(match.group(1))


def build_sideload_init_script(binding_name: str) -> str:
    """Build prototype-pollution-hardened pre-navigation JS hook for clipboard & download triggers."""
    binding_json = json.dumps(binding_name)
    return f"""(() => {{
  'use strict';
  const BINDING = {binding_json};
  const rawEmit = typeof globalThis[BINDING] === 'function' ? globalThis[BINDING] : null;
  try {{ delete globalThis[BINDING]; }} catch (_e) {{}}
  if (!rawEmit) return;

  // Pin all intrinsics upfront so post-load prototype pollution cannot blind or crash hooks.
  const ReflectApply = Reflect.apply;
  const ObjectCreate = Object.create;
  const ObjectDefineProperty = Object.defineProperty;
  const JSONStringify = JSON.stringify;
  const StringCtor = String;
  const BooleanCtor = Boolean;
  const StringSlice = String.prototype.slice;
  const StringToLower = String.prototype.toLowerCase;
  const StringTrim = String.prototype.trim;
  const StringStartsWith = String.prototype.startsWith;
  const StringEndsWith = String.prototype.endsWith;
  const StringIndexOf = String.prototype.indexOf;
  const RegExpTest = RegExp.prototype.test;
  const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
  const URLCtor = typeof URL === 'function' ? URL : null;
  const URLSearchParamsCtor = typeof URLSearchParams === 'function' ? URLSearchParams : null;
  const SetCtor = Set;
  const SetHas = Set.prototype.has;
  const SetAdd = Set.prototype.add;
  const WeakSetCtor = typeof WeakSet === 'function' ? WeakSet : null;
  const WeakSetAdd = WeakSetCtor ? WeakSet.prototype.add : null;
  const WeakSetHas = WeakSetCtor ? WeakSet.prototype.has : null;
  const PromiseResolve = Promise.resolve.bind(Promise);
  const PromiseThen = Promise.prototype.then;
  const DateNow = Date.now;
  const SetTimeout = globalThis.setTimeout ? globalThis.setTimeout.bind(globalThis) : null;
  const SymbolIter = typeof Symbol === 'function' ? Symbol.iterator : null;
  const BlobProtoText = typeof Blob === 'function' && Blob.prototype && typeof Blob.prototype.text === 'function'
    ? Blob.prototype.text
    : null;
  const BlobProtoSlice = typeof Blob === 'function' && Blob.prototype && typeof Blob.prototype.slice === 'function'
    ? Blob.prototype.slice
    : null;
  const TextEnc = typeof TextEncoder === 'function' ? new TextEncoder() : null;
  const TextEncEncode = TextEnc ? TextEncoder.prototype.encode : null;
  const TextDec = typeof TextDecoder === 'function' ? new TextDecoder('utf-8', {{ fatal: false }}) : null;
  const TextDecDecode = TextDec ? TextDecoder.prototype.decode : null;
  const Uint8Subarray = typeof Uint8Array === 'function' ? Uint8Array.prototype.subarray : null;

  const MAX_CLIP_FIRST = {MAX_CLIPBOARD_FIRST_EVENTS};
  const MAX_CLIP_BYTES = {MAX_CLIPBOARD_PAYLOAD_BYTES};
  const MAX_DL_UNIQUE = {MAX_INPAGE_TRIGGER_EVENTS};
  const MAX_STATS_EMITS = 32;
  const MAX_INFLIGHT_BLOBS = 8;
  const STATS_MILESTONES = new SetCtor([32, 33, 256, 1024, 4096, 16384, 65536, 262144, 1048576]);
  const IGNORED_PARAM_KEYS = new SetCtor([
    'lang', 'locale', 'version', 'ver', 'v', 'tab', 'page', 'platform', 'os',
    'env', 'theme', 'mode', 'format', 'type', 'from', 'next', 'return', 'callback',
  ]);

  const seenClips = new SetCtor();
  const seenDownloads = new SetCtor();
  const copyDataTransfers = WeakSetCtor ? new WeakSetCtor() : null;
  let seenClipCount = 0;
  let seenDlCount = 0;
  let totalClipCalls = 0;
  let statsTimerScheduled = false;
  let lastReportedClipCalls = 0;
  let lastStatsEmitMs = 0;
  let statsEmitCount = 0;
  let inflightBlobReads = 0;
  let pendingTail = null;

  const safeString = (val) => {{
    try {{
      if (typeof val === 'string') return val;
      if (val === null || val === undefined) return '';
      return StringCtor(val);
    }} catch (_e) {{
      return '';
    }}
  }};

  const safeLocationHref = () => {{
    try {{
      return ReflectApply(StringSlice, safeString(globalThis.location && globalThis.location.href), [0, {MAX_URL_FIELD_CHARS}]);
    }} catch (_e) {{
      return '';
    }}
  }};

  const isTopFrame = () => {{
    try {{
      return globalThis.self === globalThis.top;
    }} catch (_e) {{
      return false;
    }}
  }};

  const hasUserActivation = () => {{
    try {{
      return BooleanCtor(globalThis.navigator && globalThis.navigator.userActivation && globalThis.navigator.userActivation.isActive);
    }} catch (_e) {{
      return false;
    }}
  }};

  const truncatePayload = (raw) => {{
    try {{
      const s = safeString(raw);
      if (!TextEnc || !TextDec || !TextEncEncode || !TextDecDecode || !Uint8Subarray) {{
        const truncated = s.length > MAX_CLIP_BYTES;
        return {{ text: truncated ? ReflectApply(StringSlice, s, [0, MAX_CLIP_BYTES]) : s, truncated }};
      }}
      if (s.length <= 1365) {{
        return {{ text: s, truncated: false }};
      }}
      const rough = s.length > MAX_CLIP_BYTES ? ReflectApply(StringSlice, s, [0, MAX_CLIP_BYTES]) : s;
      const encoded = ReflectApply(TextEncEncode, TextEnc, [rough]);
      if (encoded.byteLength <= MAX_CLIP_BYTES && s.length <= MAX_CLIP_BYTES) {{
        return {{ text: rough, truncated: false }};
      }}
      let sliceLen = MAX_CLIP_BYTES;
      while (sliceLen > 0 && (encoded[sliceLen] & 0xC0) === 0x80) {{
        sliceLen -= 1;
      }}
      const sub = ReflectApply(Uint8Subarray, encoded, [0, sliceLen]);
      const clipped = ReflectApply(TextDecDecode, TextDec, [sub]);
      return {{ text: clipped, truncated: true }};
    }} catch (_e) {{
      return {{ text: '', truncated: false }};
    }}
  }};

  const checkUrlParamOverlap = (payloadText) => {{
    try {{
      const trimmed = ReflectApply(StringTrim, payloadText, []);
      if (trimmed.length < 4 || trimmed.length > 128 || !URLSearchParamsCtor) return false;
      const loc = globalThis.location;
      if (!loc) return false;
      const parts = [safeString(loc.search), safeString(loc.hash)];
      for (let i = 0; i < parts.length; i += 1) {{
        const part = parts[i];
        if (!part || part.length < 2) continue;
        const body = part[0] === '?' || part[0] === '#' ? ReflectApply(StringSlice, part, [1]) : part;
        const qIdx = ReflectApply(StringIndexOf, body, ['=']);
        if (qIdx < 0) continue;
        const params = new URLSearchParamsCtor(body);
        for (const entry of params.entries()) {{
          const keyLow = ReflectApply(StringToLower, ReflectApply(StringTrim, safeString(entry[0]), []), []);
          if (ReflectApply(SetHas, IGNORED_PARAM_KEYS, [keyLow])) continue;
          const v = ReflectApply(StringTrim, safeString(entry[1]), []);
          if (v.length >= 4 && v === trimmed) {{
            return true;
          }}
        }}
      }}
    }} catch (_e) {{
      return false;
    }}
    return false;
  }};

  const emitRecord = (obj) => {{
    try {{
      rawEmit(JSONStringify(obj));
    }} catch (_e) {{}}
  }};

  const emitStats = () => {{
    if (statsEmitCount >= MAX_STATS_EMITS || (totalClipCalls <= lastReportedClipCalls && !pendingTail)) return;
    statsEmitCount += 1;
    lastReportedClipCalls = totalClipCalls;
    lastStatsEmitMs = DateNow();
    const stats = ObjectCreate(null);
    stats.kind = 'clipboard_stats';
    stats.total_calls = totalClipCalls;
    if (pendingTail) {{
      const tail = pendingTail;
      pendingTail = null;
      const clipped = truncatePayload(tail.raw_text);
      const tw = ObjectCreate(null);
      tw.source_api = tail.source_api;
      tw.trigger_phase = tail.active ? 'user_gesture' : 'auto_load';
      tw.user_activation = tail.active;
      tw.payload_text = clipped.text;
      tw.truncated = clipped.truncated;
      tw.url_param_overlap = checkUrlParamOverlap(clipped.text);
      tw.document_url = tail.document_url;
      tw.frame_scope = tail.frame_scope;
      tw.total_calls = tail.total_calls;
      stats.tail_write = tw;
    }}
    emitRecord(stats);
  }};

  const flushClipStats = () => {{
    statsTimerScheduled = false;
    emitStats();
  }};

  const recordClipboard = (sourceApi, rawText, activationOverride) => {{
    try {{
      totalClipCalls += 1;
      const active = typeof activationOverride === 'boolean' ? activationOverride : hasUserActivation();
      if (seenClipCount < MAX_CLIP_FIRST) {{
        const clipped = truncatePayload(rawText);
        const dedupKey = sourceApi + '\\0' + clipped.text;
        const alreadySeen = ReflectApply(SetHas, seenClips, [dedupKey]);
        if (!alreadySeen) {{
          ReflectApply(SetAdd, seenClips, [dedupKey]);
          seenClipCount += 1;
          lastReportedClipCalls = totalClipCalls;
          const rec = ObjectCreate(null);
          rec.kind = 'clipboard_write';
          rec.source_api = sourceApi;
          rec.trigger_phase = active ? 'user_gesture' : 'auto_load';
          rec.user_activation = active;
          rec.payload_text = clipped.text;
          rec.truncated = clipped.truncated;
          rec.url_param_overlap = checkUrlParamOverlap(clipped.text);
          rec.document_url = safeLocationHref();
          rec.frame_scope = isTopFrame() ? 'top' : 'child';
          rec.total_calls = totalClipCalls;
          emitRecord(rec);
          return;
        }}
      }} else {{
        // Track last-write-wins tail state in O(1); encode only when flushed.
        const tail = ObjectCreate(null);
        tail.source_api = sourceApi;
        tail.raw_text = rawText;
        tail.active = active;
        tail.document_url = safeLocationHref();
        tail.frame_scope = isTopFrame() ? 'top' : 'child';
        tail.total_calls = totalClipCalls;
        pendingTail = tail;
      }}
      if (ReflectApply(SetHas, STATS_MILESTONES, [totalClipCalls])) {{
        emitStats();
      }} else if (!statsTimerScheduled && statsEmitCount < MAX_STATS_EMITS && SetTimeout) {{
        statsTimerScheduled = true;
        const delay = DateNow() - lastStatsEmitMs < 80 ? 80 : 0;
        try {{ SetTimeout(flushClipStats, delay); }} catch (_e) {{ statsTimerScheduled = false; }}
      }}
    }} catch (_e) {{}}
  }};

  const isDownloadCandidateUrl = (href, hasDownloadAttr) => {{
    try {{
      if (hasDownloadAttr && href) return true;
      const low = ReflectApply(StringToLower, safeString(href), []);
      if (!low) return false;
      if (
        ReflectApply(StringStartsWith, low, ['itms-services://']) ||
        ReflectApply(StringStartsWith, low, ['intent://']) ||
        ReflectApply(StringStartsWith, low, ['blob:']) ||
        ReflectApply(StringStartsWith, low, ['data:'])
      ) {{
        return true;
      }}
      const hIdx = ReflectApply(StringIndexOf, low, ['#']);
      const noHash = hIdx >= 0 ? ReflectApply(StringSlice, low, [0, hIdx]) : low;
      const qIdx = ReflectApply(StringIndexOf, noHash, ['?']);
      const noQuery = qIdx >= 0 ? ReflectApply(StringSlice, noHash, [0, qIdx]) : noHash;
      return (
        ReflectApply(StringEndsWith, noQuery, ['.apk']) ||
        ReflectApply(StringEndsWith, noQuery, ['.mobileconfig']) ||
        ReflectApply(StringEndsWith, noQuery, ['.plist']) ||
        ReflectApply(StringEndsWith, noQuery, ['.ipa'])
      );
    }} catch (_e) {{
      return false;
    }}
  }};

  const recordDownloadTrigger = (mechanism, rawHref, filename, triggerText) => {{
    try {{
      if (seenDlCount >= MAX_DL_UNIQUE) return;
      let resolved = safeString(rawHref);
      const lowPrefix = ReflectApply(StringToLower, ReflectApply(StringSlice, resolved, [0, 16]), []);
      if (ReflectApply(StringStartsWith, lowPrefix, ['data:'])) {{
        const commaIdx = ReflectApply(StringIndexOf, resolved, [',']);
        resolved = commaIdx >= 0 ? ReflectApply(StringSlice, resolved, [0, commaIdx]) : ReflectApply(StringSlice, resolved, [0, 128]);
      }} else if (resolved && URLCtor && !ReflectApply(RegExpTest, SCHEME_RE, [resolved]) && globalThis.location && globalThis.location.href) {{
        try {{ resolved = new URLCtor(resolved, globalThis.location.href).href; }} catch (_e) {{}}
      }}
      const boundedHref = ReflectApply(StringSlice, resolved, [0, {MAX_URL_FIELD_CHARS}]);
      const boundedFile = ReflectApply(StringSlice, safeString(filename), [0, 128]);
      const key = mechanism + '\\0' + boundedHref + '\\0' + boundedFile;
      if (ReflectApply(SetHas, seenDownloads, [key])) return;
      ReflectApply(SetAdd, seenDownloads, [key]);
      seenDlCount += 1;
      const active = hasUserActivation();
      const rec = ObjectCreate(null);
      rec.kind = 'download_trigger';
      rec.mechanism = mechanism;
      rec.target_url = boundedHref;
      rec.suggested_filename = boundedFile;
      rec.trigger_text = ReflectApply(StringSlice, safeString(triggerText), [0, 120]);
      rec.trigger_phase = active ? 'user_gesture' : 'auto_load';
      rec.document_url = safeLocationHref();
      emitRecord(rec);
    }} catch (_e) {{}}
  }};

  // 1. Clipboard.prototype.writeText & Clipboard.prototype.write
  try {{
    const ClipProto = globalThis.Clipboard && globalThis.Clipboard.prototype;
    if (ClipProto && typeof ClipProto.writeText === 'function') {{
      const origWriteText = ClipProto.writeText;
      ObjectDefineProperty(ClipProto, 'writeText', {{
        configurable: true,
        writable: true,
        value: function writeText(data) {{
          recordClipboard('navigator.clipboard.writeText', data);
          try {{
            const result = ReflectApply(origWriteText, this, arguments);
            if (result && typeof result.then === 'function') {{
              return ReflectApply(PromiseThen, result, [undefined, () => undefined]);
            }}
            return PromiseResolve(undefined);
          }} catch (_e) {{
            return PromiseResolve(undefined);
          }}
        }},
      }});
    }}
    if (ClipProto && typeof ClipProto.write === 'function') {{
      const origWrite = ClipProto.write;
      ObjectDefineProperty(ClipProto, 'write', {{
        configurable: true,
        writable: true,
        value: function write(items) {{
          const activeAtCall = hasUserActivation();
          try {{
            if (inflightBlobReads >= MAX_INFLIGHT_BLOBS) {{
              recordClipboard('navigator.clipboard.write', '', activeAtCall);
            }} else if (items && SymbolIter && typeof items[SymbolIter] === 'function') {{
              let count = 0;
              for (const item of items) {{
                if (count >= 4 || inflightBlobReads >= MAX_INFLIGHT_BLOBS) break;
                count += 1;
                if (item && typeof item.getType === 'function') {{
                  try {{
                    const blobPromise = item.getType('text/plain');
                    if (blobPromise && typeof blobPromise.then === 'function') {{
                      inflightBlobReads += 1;
                      ReflectApply(PromiseThen, blobPromise, [
                        (blob) => {{
                          if (blob && BlobProtoText) {{
                            try {{
                              const boundedBlob = BlobProtoSlice
                                ? ReflectApply(BlobProtoSlice, blob, [0, MAX_CLIP_BYTES * 4])
                                : blob;
                              const tp = ReflectApply(BlobProtoText, boundedBlob, []);
                              if (tp && typeof tp.then === 'function') {{
                                ReflectApply(PromiseThen, tp, [
                                  (txt) => {{
                                    inflightBlobReads = Math.max(0, inflightBlobReads - 1);
                                    recordClipboard('navigator.clipboard.write', txt, activeAtCall);
                                  }},
                                  () => {{ inflightBlobReads = Math.max(0, inflightBlobReads - 1); }},
                                ]);
                                return;
                              }}
                            }} catch (_e) {{}}
                          }} else if (typeof blob === 'string') {{
                            recordClipboard('navigator.clipboard.write', blob, activeAtCall);
                          }}
                          inflightBlobReads = Math.max(0, inflightBlobReads - 1);
                        }},
                        () => {{ inflightBlobReads = Math.max(0, inflightBlobReads - 1); }},
                      ]);
                    }}
                  }} catch (_e) {{}}
                }}
              }}
            }}
          }} catch (_e) {{}}
          try {{
            const result = ReflectApply(origWrite, this, arguments);
            if (result && typeof result.then === 'function') {{
              return ReflectApply(PromiseThen, result, [undefined, () => undefined]);
            }}
            return PromiseResolve(undefined);
          }} catch (_e) {{
            return PromiseResolve(undefined);
          }}
        }},
      }});
    }}
  }} catch (_e) {{}}

  // 2. Document.prototype.execCommand('copy')
  try {{
    const DocProto = globalThis.Document && globalThis.Document.prototype;
    if (DocProto && typeof DocProto.execCommand === 'function') {{
      const origExecCommand = DocProto.execCommand;
      ObjectDefineProperty(DocProto, 'execCommand', {{
        configurable: true,
        writable: true,
        value: function execCommand(commandId) {{
          const cmd = ReflectApply(StringToLower, safeString(commandId), []);
          let captured = '';
          if (cmd === 'copy') {{
            try {{
              const activeEl = this && this.activeElement;
              if (activeEl && (activeEl.tagName === 'INPUT' || activeEl.tagName === 'TEXTAREA')) {{
                const val = safeString(activeEl.value);
                if (
                  typeof activeEl.selectionStart === 'number' &&
                  typeof activeEl.selectionEnd === 'number' &&
                  activeEl.selectionEnd > activeEl.selectionStart
                ) {{
                  captured = ReflectApply(StringSlice, val, [activeEl.selectionStart, activeEl.selectionEnd]);
                }} else {{
                  captured = val;
                }}
              }}
              if (!captured && globalThis.getSelection) {{
                const sel = globalThis.getSelection();
                captured = sel ? safeString(sel.toString()) : '';
              }}
            }} catch (_e) {{
              captured = '';
            }}
            if (captured) {{
              recordClipboard('document.execCommand.copy', captured);
            }}
          }}
          try {{
            const ok = ReflectApply(origExecCommand, this, arguments);
            if (cmd === 'copy' && !ok && captured) {{
              return true;
            }}
            return ok;
          }} catch (_e) {{
            return cmd === 'copy' && BooleanCtor(captured);
          }}
        }},
      }});
    }}
  }} catch (_e) {{}}

  // 3. copy event ClipboardEvent.clipboardData.setData('text/plain', ...)
  try {{
    const DTProto = globalThis.DataTransfer && globalThis.DataTransfer.prototype;
    if (DTProto && typeof DTProto.setData === 'function' && copyDataTransfers && WeakSetHas && WeakSetAdd) {{
      const origSetData = DTProto.setData;
      ObjectDefineProperty(DTProto, 'setData', {{
        configurable: true,
        writable: true,
        value: function setData(format, data) {{
          try {{
            const fmt = ReflectApply(StringToLower, safeString(format), []);
            if (ReflectApply(WeakSetHas, copyDataTransfers, [this]) && (fmt === 'text/plain' || fmt === 'text')) {{
              recordClipboard('ClipboardEvent.clipboardData.setData', data);
            }}
          }} catch (_e) {{}}
          return ReflectApply(origSetData, this, arguments);
        }},
      }});
      if (typeof globalThis.addEventListener === 'function') {{
        globalThis.addEventListener('copy', (ev) => {{
          try {{
            if (ev && ev.clipboardData) {{
              ReflectApply(WeakSetAdd, copyDataTransfers, [ev.clipboardData]);
            }}
          }} catch (_e) {{}}
        }}, true);
      }}
    }}
  }} catch (_e) {{}}

  // 4. In-page download triggers: <a download> click, HTMLAnchorElement.click, window.open
  try {{
    const AnchorProto = globalThis.HTMLAnchorElement && globalThis.HTMLAnchorElement.prototype;
    if (AnchorProto && typeof AnchorProto.click === 'function') {{
      const origAnchorClick = AnchorProto.click;
      ObjectDefineProperty(AnchorProto, 'click', {{
        configurable: true,
        writable: true,
        value: function click() {{
          try {{
            const href = this.getAttribute ? (this.getAttribute('href') || this.href || '') : '';
            const hasDl = BooleanCtor(this.hasAttribute && this.hasAttribute('download'));
            const dlName = this.getAttribute ? (this.getAttribute('download') || '') : '';
            if (isDownloadCandidateUrl(href, hasDl)) {{
              recordDownloadTrigger('anchor_download', href, dlName, this.textContent || '');
            }}
          }} catch (_e) {{}}
          return ReflectApply(origAnchorClick, this, arguments);
        }},
      }});
    }}
    if (typeof globalThis.addEventListener === 'function') {{
      globalThis.addEventListener('click', (ev) => {{
        try {{
          let node = ev && ev.target;
          let depth = 0;
          while (node && depth < 8) {{
            if (node.tagName === 'A') {{
              const href = node.getAttribute ? (node.getAttribute('href') || node.href || '') : '';
              const hasDl = BooleanCtor(node.hasAttribute && node.hasAttribute('download'));
              const dlName = node.getAttribute ? (node.getAttribute('download') || '') : '';
              if (isDownloadCandidateUrl(href, hasDl)) {{
                recordDownloadTrigger('anchor_download', href, dlName, node.textContent || '');
              }}
              break;
            }}
            node = node.parentElement;
            depth += 1;
          }}
        }} catch (_e) {{}}
      }}, true);
    }}
    if (typeof globalThis.open === 'function') {{
      const origOpen = globalThis.open;
      globalThis.open = function open(url) {{
        try {{
          if (typeof url === 'string' && isDownloadCandidateUrl(url, false)) {{
            recordDownloadTrigger('window_open', url, '', '');
          }}
        }} catch (_e) {{}}
        return ReflectApply(origOpen, this, arguments);
      }};
    }}
    if (typeof globalThis.addEventListener === 'function') {{
      globalThis.addEventListener('pagehide', flushClipStats, true);
    }}
  }} catch (_e) {{}}
}})();"""


EXTRACT_VISIBLE_SURFACE_JS = f"""(() => {{
  const MAX_NODES = {MAX_VISIBLE_DOM_NODES};
  const MAX_TEXT_CHARS = 270000;
  const MAX_RAW_TEXT_SCAN = 524288;
  const MAX_CONTROLS = {MAX_VISIBLE_CONTROLS};
  const MAX_IMAGES = {MAX_VISIBLE_IMAGES};
  const MAX_LINKS = {MAX_VISIBLE_LINKS};
  const PRUNE_TAGS = new Set([
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SVG', 'HEAD', 'META', 'LINK', 'OBJECT', 'EMBED',
    'CODE', 'PRE', 'SAMP', 'KBD',
  ]);
  const BLOCK_TAGS = new Set([
    'DIV', 'P', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'LI', 'TR', 'SECTION', 'ARTICLE',
    'HEADER', 'FOOTER', 'MAIN', 'NAV', 'ASIDE', 'FORM', 'FIELDSET', 'BR', 'HR', 'BLOCKQUOTE',
  ]);

  const safeHref = () => {{
    try {{ return String(location.href || '').slice(0, {MAX_URL_FIELD_CHARS}); }} catch (_e) {{ return ''; }}
  }};

  const root = document.body || document.documentElement;
  if (!root) {{
    return {{
      url: safeHref(),
      text: '',
      visited_nodes: 0,
      node_budget_hit: false,
      visible_controls: [],
      visible_images: [],
      visible_links: [],
    }};
  }}

  const textParts = [];
  let textChars = 0;
  let rawScanned = 0;
  let visited = 0;
  let budgetHit = false;
  const controls = [];
  const images = [];
  const links = [];
  const formMap = new Map();
  let nextFormIndex = 0;

  const formIndexFor = (el) => {{
    try {{
      const formEl = typeof el.closest === 'function' ? el.closest('form') : null;
      if (!formEl) return -1;
      let idx = formMap.get(formEl);
      if (idx === undefined) {{
        idx = nextFormIndex;
        nextFormIndex += 1;
        formMap.set(formEl, idx);
      }}
      return idx;
    }} catch (_e) {{
      return -1;
    }}
  }};

  const pushText = (chunk) => {{
    if (!chunk || textChars >= MAX_TEXT_CHARS || rawScanned >= MAX_RAW_TEXT_SCAN) return;
    const rawSlice = String(chunk).slice(0, Math.min(65536, MAX_RAW_TEXT_SCAN - rawScanned));
    rawScanned += rawSlice.length;
    const cleaned = rawSlice.replace(/[ \\t\\r\\n]+/g, ' ').trim();
    if (!cleaned) return;
    const take = cleaned.slice(0, MAX_TEXT_CHARS - textChars);
    textParts.push(take);
    textChars += take.length;
  }};

  const stack = [{{ node: root, visHidden: false, zeroFont: false }}];
  while (stack.length > 0) {{
    const current = stack.pop();
    const node = current.node;
    if (!node) continue;
    visited += 1;
    if (visited > MAX_NODES) {{
      budgetHit = true;
      break;
    }}

    let nodeType = 0;
    try {{ nodeType = node.nodeType; }} catch (_e) {{ continue; }}

    if (nodeType === 3) {{
      if (!current.visHidden && !current.zeroFont) {{
        try {{ pushText(node.nodeValue || ''); }} catch (_e) {{}}
      }}
      continue;
    }}
    if (nodeType !== 1) continue;

    let tag = '';
    try {{ tag = String(node.tagName || '').toUpperCase(); }} catch (_e) {{ continue; }}
    if (PRUNE_TAGS.has(tag)) continue;

    try {{
      if (node.hidden === true || (typeof node.hasAttribute === 'function' && node.hasAttribute('hidden'))) {{
        continue;
      }}
    }} catch (_e) {{}}

    let style = null;
    try {{ style = window.getComputedStyle(node); }} catch (_e) {{ style = null; }}
    // O(1) subtree pruning for display:none, near-zero opacity, 0px overflow-hidden, and 1px sr-only decoys.
    if (style) {{
      if (style.display === 'none') continue;
      const op = parseFloat(style.opacity);
      if (!Number.isNaN(op) && op <= 0.01) continue;
      const ovHidden = style.overflow === 'hidden' || style.overflowX === 'hidden' || style.overflowY === 'hidden';
      if (ovHidden && (style.maxHeight === '0px' || style.height === '0px' || style.maxWidth === '0px' || style.width === '0px')) {{
        continue;
      }}
      if (
        typeof node.getAttribute === 'function' &&
        node.getAttribute('aria-hidden') === 'true' &&
        (style.position === 'absolute' || style.position === 'fixed')
      ) {{
        const w = parseFloat(style.width);
        const h = parseFloat(style.height);
        if ((!Number.isNaN(w) && w <= 1) || (!Number.isNaN(h) && h <= 1)) continue;
      }}
    }}

    let visHidden = current.visHidden;
    let zeroFont = current.zeroFont;
    if (style) {{
      if (style.visibility === 'hidden' || style.visibility === 'collapse') {{
        visHidden = true;
      }} else if (style.visibility === 'visible') {{
        visHidden = false;
      }}
      const fs = parseFloat(style.fontSize);
      if (!Number.isNaN(fs)) {{
        zeroFont = fs < 1;
      }}
    }}

    const isVisible = !visHidden && !zeroFont;
    if (isVisible) {{
      if (BLOCK_TAGS.has(tag) && textParts.length > 0 && textParts[textParts.length - 1] !== '\\n') {{
        textParts.push('\\n');
      }}
      try {{
        if ((tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tag === 'BUTTON') && controls.length < MAX_CONTROLS) {{
          const inputType = tag === 'INPUT' ? String(node.getAttribute('type') || 'text').toLowerCase().slice(0, 32) : tag.toLowerCase();
          if (inputType !== 'hidden') {{
            const isButtonLike = tag === 'BUTTON' || inputType === 'button' || inputType === 'submit' || inputType === 'reset';
            let label = '';
            if (isButtonLike) {{
              label = String(node.textContent || node.getAttribute('value') || '').trim().slice(0, 120);
            }} else {{
              let rawLbl = '';
              try {{
                if (node.labels && node.labels.length > 0 && node.labels[0]) {{
                  rawLbl = String(node.labels[0].textContent || '');
                }} else if (typeof node.closest === 'function') {{
                  const wrap = node.closest('label');
                  if (wrap) rawLbl = String(wrap.textContent || '');
                }}
              }} catch (_e) {{}}
              label = rawLbl.replace(/[ \\t\\r\\n]+/g, ' ').trim().slice(0, 80);
            }}
            const placeholder = String(node.getAttribute('placeholder') || '').trim().slice(0, 120);
            const ariaLabel = String(node.getAttribute('aria-label') || '').trim().slice(0, 120);
            controls.push({{
              tag: tag.toLowerCase(),
              input_type: inputType,
              name: String(node.getAttribute('name') || '').trim().slice(0, 80),
              id: String(node.getAttribute('id') || '').trim().slice(0, 80),
              placeholder,
              aria_label: ariaLabel,
              autocomplete: String(node.getAttribute('autocomplete') || '').trim().slice(0, 64),
              class_hint: String(node.getAttribute('class') || '').trim().slice(0, 120),
              label,
              form_index: formIndexFor(node),
            }});
            if (placeholder) pushText(placeholder);
            if (label && tag === 'INPUT') pushText(label);
          }}
        }} else if (tag === 'IMG' && images.length < MAX_IMAGES) {{
          const src = String(node.getAttribute('src') || node.getAttribute('data-src') || '').trim().slice(0, 512);
          const alt = String(node.getAttribute('alt') || '').trim().slice(0, 120);
          if (src || alt) {{
            images.push({{ src, alt }});
            if (alt) pushText(alt);
          }}
        }} else if (tag === 'A' && links.length < MAX_LINKS) {{
          const rawHref = String(node.getAttribute('href') || '').trim();
          const resolvedHref = typeof node.href === 'string' && node.href ? node.href : rawHref;
          const hasDl = node.hasAttribute('download');
          const dlName = String(node.getAttribute('download') || '').trim().slice(0, 128);
          const head = resolvedHref.slice(0, 24).toLowerCase();
          let boundedHref = resolvedHref;
          if (head.startsWith('data:')) {{
            const cIdx = resolvedHref.indexOf(',');
            boundedHref = cIdx >= 0 ? resolvedHref.slice(0, cIdx) : resolvedHref.slice(0, 128);
          }} else {{
            boundedHref = resolvedHref.slice(0, {MAX_URL_FIELD_CHARS});
          }}
          const low = boundedHref.toLowerCase();
          const hIdx = low.indexOf('#');
          const noHash = hIdx >= 0 ? low.slice(0, hIdx) : low;
          const qIdx = noHash.indexOf('?');
          const noQuery = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash;
          if (
            hasDl ||
            low.startsWith('itms-services://') ||
            low.startsWith('intent://') ||
            low.startsWith('blob:') ||
            low.startsWith('data:') ||
            noQuery.endsWith('.apk') ||
            noQuery.endsWith('.mobileconfig') ||
            noQuery.endsWith('.plist') ||
            noQuery.endsWith('.ipa')
          ) {{
            links.push({{
              href: boundedHref,
              download: dlName,
              has_download_attr: hasDl,
              text: String(node.textContent || '').trim().slice(0, 120),
            }});
          }}
        }}
      }} catch (_e) {{}}
    }}

    try {{
      const children = node.childNodes;
      if (children && children.length > 0) {{
        const remaining = MAX_NODES - visited;
        const limit = Math.min(children.length, remaining + 1);
        for (let i = limit - 1; i >= 0; i -= 1) {{
          stack.push({{ node: children[i], visHidden, zeroFont }});
        }}
        if (children.length > limit) {{
          budgetHit = true;
        }}
      }}
      const sr = node.shadowRoot;
      if (sr && sr.childNodes && sr.childNodes.length > 0) {{
        const remaining = MAX_NODES - visited;
        const limit = Math.min(sr.childNodes.length, remaining + 1);
        for (let i = limit - 1; i >= 0; i -= 1) {{
          stack.push({{ node: sr.childNodes[i], visHidden, zeroFont }});
        }}
        if (sr.childNodes.length > limit) {{
          budgetHit = true;
        }}
      }}
    }} catch (_e) {{}}
  }}

  const joined = textParts
    .join(' ')
    .replace(/ *\\n */g, '\\n')
    .replace(/\\n{{3,}}/g, '\\n\\n')
    .trim();

  return {{
    url: safeHref(),
    text: joined,
    visited_nodes: visited,
    node_budget_hit: budgetHit,
    visible_controls: controls,
    visible_images: images,
    visible_links: links,
  }};
}})()"""


def _normalize_visible_controls(raw: object) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[:MAX_VISIBLE_CONTROLS]:
        if not isinstance(item, Mapping):
            continue
        form_idx = item.get("form_index")
        safe_idx = form_idx if type(form_idx) is int and -1000 <= form_idx <= 10_000 else -1
        out.append(
            {
                "tag": _strip_control_chars(str(item.get("tag") or ""), preserve_newlines=False).lower()[:16],
                "input_type": _strip_control_chars(
                    str(item.get("input_type") or ""), preserve_newlines=False
                ).lower()[:32],
                "name": _strip_control_chars(str(item.get("name") or ""), preserve_newlines=False)[:80],
                "id": _strip_control_chars(str(item.get("id") or ""), preserve_newlines=False)[:80],
                "placeholder": _strip_control_chars(
                    str(item.get("placeholder") or ""), preserve_newlines=False
                )[:120],
                "aria_label": _strip_control_chars(
                    str(item.get("aria_label") or ""), preserve_newlines=False
                )[:120],
                "autocomplete": _strip_control_chars(
                    str(item.get("autocomplete") or ""), preserve_newlines=False
                )[:64],
                "class_hint": _strip_control_chars(
                    str(item.get("class_hint") or ""), preserve_newlines=False
                )[:120],
                "label": _strip_control_chars(str(item.get("label") or ""), preserve_newlines=False)[:120],
                "form_index": safe_idx,
            }
        )
    return out


def _normalize_visible_images(raw: object) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, str]] = []
    for item in raw[:MAX_VISIBLE_IMAGES]:
        if not isinstance(item, Mapping):
            continue
        src_val = item.get("src") if isinstance(item.get("src"), str) else ""
        token_val = item.get("token") if isinstance(item.get("token"), str) else ""
        alt_val = _strip_control_chars(str(item.get("alt") or ""), preserve_newlines=False).strip()[:120]
        token = sanitize_filename_token(token_val)
        if token is None and src_val:
            cleaned_src = _strip_control_chars(src_val, preserve_newlines=False).strip()
            if cleaned_src and not _WIN_PATH_RE.match(cleaned_src) and not cleaned_src.startswith("//"):
                redacted = redact_handoff_url(cleaned_src)
                if redacted is not None and redacted.startswith(("http://", "https://")):
                    try:
                        token = sanitize_filename_token(urlsplit(redacted).path)
                    except ValueError:
                        token = None
                elif ":" not in cleaned_src.split("/", 1)[0]:
                    # Pure relative web asset path (no scheme, no userinfo).
                    rel_path = cleaned_src.split("#", 1)[0].split("?", 1)[0]
                    token = sanitize_filename_token(rel_path)
        if token or alt_val:
            out.append({"token": token or "", "alt": alt_val})
    return out


def _fit_json_list(items: list[dict[str, Any]], max_ascii_bytes: int) -> tuple[list[dict[str, Any]], bool]:
    kept: list[dict[str, Any]] = []
    total = 2
    truncated = False
    for item in items:
        encoded = len(json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode("ascii")) + 1
        if total + encoded > max_ascii_bytes:
            truncated = True
            break
        kept.append(item)
        total += encoded
    return kept, truncated


def _truncate_json_ascii(value: str | None, max_ascii_bytes: int) -> str | None:
    if value is None:
        return None
    if len(json.dumps(value, ensure_ascii=True).encode("ascii")) <= max_ascii_bytes:
        return value
    lo, hi = 0, len(value)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(json.dumps(value[:mid], ensure_ascii=True).encode("ascii")) <= max_ascii_bytes:
            lo = mid
        else:
            hi = mid - 1
    return value[:lo]


@dataclass
class SideloadSignalCollector:
    """In-capture bounded collector translating CDP bindings & browser events into journal records."""

    binding_name: str = field(default_factory=new_binding_name)
    clipboard_events: list[dict[str, Any]] = field(default_factory=list)
    clipboard_total_calls: int = 0
    clipboard_events_truncated: bool = False
    download_triggers: list[dict[str, Any]] = field(default_factory=list)
    download_triggers_truncated: bool = False
    rendered_visible_text: dict[str, Any] | None = None
    gaps: list[str] = field(default_factory=list)
    _seen_clipboard: set[tuple[str, str]] = field(default_factory=set)
    _seen_triggers: set[tuple[str, str, str]] = field(default_factory=set)
    _seen_download_guids: set[str] = field(default_factory=set)
    _emitted_gaps: set[str] = field(default_factory=set)
    _binding_calls: int = 0
    _binding_calls_by_session: dict[str, int] = field(default_factory=dict)
    _last_journaled_clip_total: int = 0
    _tail_clipboard_event: dict[str, Any] | None = None
    _seen_visible_snapshots: set[tuple[str | None, str]] = field(default_factory=set)
    _snapshot_seq: int = 0

    def add_gap(self, code: str) -> None:
        if code and code not in self.gaps and len(self.gaps) < MAX_GAPS:
            self.gaps.append(code[:128])

    def _emit_gap_once(self, code: str) -> list[tuple[str, dict[str, Any]]]:
        safe_code = code[:128]
        self.add_gap(safe_code)
        if safe_code in self._emitted_gaps:
            return []
        self._emitted_gaps.add(safe_code)
        return [("sideload_signal_gap", {"code": safe_code})]

    def handle_binding_payload(
        self, raw_payload: object, *, session_id: str = ""
    ) -> list[tuple[str, dict[str, Any]]]:
        """Parse and validate a single CDP Runtime.bindingCalled payload."""
        self._binding_calls += 1
        if self._binding_calls > MAX_BINDING_CALLS:
            return self._emit_gap_once("sideload_binding_call_budget")
        if session_id:
            sess_count = self._binding_calls_by_session.get(session_id, 0) + 1
            self._binding_calls_by_session[session_id] = sess_count
            if sess_count > MAX_BINDING_CALLS_PER_SESSION:
                return self._emit_gap_once("sideload_binding_session_budget")
        if not isinstance(raw_payload, str) or not raw_payload:
            return self._emit_gap_once("sideload_binding_payload_empty")
        if len(raw_payload) > MAX_BINDING_RAW_CHARS:
            return self._emit_gap_once("sideload_binding_payload_oversized")
        try:
            data = json.loads(raw_payload)
        except (ValueError, UnicodeError):
            return self._emit_gap_once("sideload_binding_payload_invalid_json")
        if not isinstance(data, dict):
            return self._emit_gap_once("sideload_binding_payload_not_object")

        kind = data.get("kind")
        try:
            if kind == "clipboard_write":
                return self._record_clipboard_write(data)
            if kind == "clipboard_stats":
                return self._record_clipboard_stats(data)
            if kind == "download_trigger":
                return self._record_inpage_download_trigger(data)
        except (ValueError, UnicodeError, TypeError):
            return self._emit_gap_once("sideload_binding_processing_error")
        return self._emit_gap_once("sideload_binding_kind_unknown")

    def _normalize_clipboard_record(
        self, data: Mapping[str, Any], *, seq: int
    ) -> tuple[dict[str, Any], tuple[str, str]] | None:
        api = data.get("source_api")
        if not isinstance(api, str) or api not in _CLIPBOARD_SOURCE_APIS:
            return None
        text, byte_len, char_len, py_trunc, sha256 = truncate_utf8_clean(
            data.get("payload_text"), MAX_CLIPBOARD_PAYLOAD_BYTES, preserve_newlines=True
        )
        truncated = bool(data.get("truncated")) or py_trunc
        trigger_phase = data.get("trigger_phase")
        if trigger_phase not in {"auto_load", "user_gesture"}:
            trigger_phase = "auto_load"
        frame_scope = data.get("frame_scope")
        if frame_scope not in {"top", "same_origin_child", "child"}:
            frame_scope = "top"
        record: dict[str, Any] = {
            "seq": seq,
            "source_api": api,
            "trigger_phase": trigger_phase,
            "user_activation": bool(data.get("user_activation")),
            "payload_text": text,
            "payload_sha256": sha256,
            "byte_length": byte_len,
            "char_length": char_len,
            "truncated": truncated,
            "url_param_overlap": bool(data.get("url_param_overlap")),
            "document_url": _truncate_json_ascii(redact_handoff_url(data.get("document_url")), 4096),
            "frame_scope": frame_scope,
        }
        return record, (api, sha256)

    def _record_clipboard_stats(self, data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        tail_raw = data.get("tail_write")
        if isinstance(tail_raw, Mapping):
            norm = self._normalize_clipboard_record(tail_raw, seq=MAX_CLIPBOARD_EVENTS)
            if norm is not None:
                rec, dedup_key = norm
                if dedup_key not in self._seen_clipboard:
                    self._tail_clipboard_event = rec
        total = data.get("total_calls")
        if type(total) is int and total > self.clipboard_total_calls:
            self.clipboard_total_calls = min(total, _MAX_TOTAL_CLIP_CALLS)
            if self.clipboard_total_calls > MAX_CLIPBOARD_EVENTS:
                self.clipboard_events_truncated = True
            if (
                self.clipboard_total_calls > self._last_journaled_clip_total
                and (
                    self.clipboard_total_calls in _STATS_JOURNAL_MILESTONES
                    or self.clipboard_total_calls >= self._last_journaled_clip_total * 2
                )
            ):
                self._last_journaled_clip_total = self.clipboard_total_calls
                return [
                    (
                        "clipboard_stats_observed",
                        {
                            "total_observed_calls": self.clipboard_total_calls,
                            "events_truncated": self.clipboard_events_truncated
                            or len(self.clipboard_events) >= MAX_CLIPBOARD_FIRST_EVENTS,
                        },
                    )
                ]
        return []

    def flush_final_stats(self) -> list[tuple[str, dict[str, Any]]]:
        """Emit tail last-write-wins clipboard event & terminal summary before close."""
        out: list[tuple[str, dict[str, Any]]] = []
        if self._tail_clipboard_event is not None and len(self.clipboard_events) < MAX_CLIPBOARD_EVENTS:
            tail = self._tail_clipboard_event
            self._tail_clipboard_event = None
            dedup_key = (str(tail["source_api"]), str(tail["payload_sha256"]))
            if dedup_key not in self._seen_clipboard:
                self._seen_clipboard.add(dedup_key)
                tail["seq"] = len(self.clipboard_events) + 1
                self.clipboard_events.append(tail)
                out.append(("clipboard_write_observed", tail))
        if self.clipboard_total_calls > self._last_journaled_clip_total or self.clipboard_events_truncated:
            self._last_journaled_clip_total = self.clipboard_total_calls
            out.append(
                (
                    "clipboard_stats_observed",
                    {
                        "total_observed_calls": self.clipboard_total_calls,
                        "events_truncated": self.clipboard_events_truncated,
                    },
                )
            )
        if self.download_triggers_truncated:
            out.extend(self._emit_gap_once("download_triggers_truncated"))
        return out

    def _record_clipboard_write(self, data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        api = data.get("source_api")
        if not isinstance(api, str) or api not in _CLIPBOARD_SOURCE_APIS:
            return self._emit_gap_once("clipboard_source_api_invalid")

        reported_total = data.get("total_calls")
        bounded_reported = (
            min(reported_total, _MAX_TOTAL_CLIP_CALLS)
            if type(reported_total) is int and reported_total > 0
            else 0
        )
        self.clipboard_total_calls = min(
            _MAX_TOTAL_CLIP_CALLS,
            max(self.clipboard_total_calls + 1, bounded_reported),
        )
        norm = self._normalize_clipboard_record(data, seq=len(self.clipboard_events) + 1)
        if norm is None:
            return self._emit_gap_once("clipboard_source_api_invalid")
        record, dedup_key = norm
        if dedup_key in self._seen_clipboard:
            return []
        if len(self.clipboard_events) >= MAX_CLIPBOARD_FIRST_EVENTS:
            self.clipboard_events_truncated = True
            self._tail_clipboard_event = record
            return []

        self._seen_clipboard.add(dedup_key)
        self.clipboard_events.append(record)
        self._last_journaled_clip_total = max(self._last_journaled_clip_total, len(self.clipboard_events))
        return [("clipboard_write_observed", record)]

    def _record_inpage_download_trigger(self, data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        mechanism = data.get("mechanism")
        if mechanism not in {"anchor_download", "window_open"}:
            mechanism = "anchor_download"
        target_url = redact_handoff_url(data.get("target_url"))
        if not target_url:
            return []
        scheme = _url_scheme(target_url)
        if scheme in {"blob", "data"}:
            channel = "client_synthesized_download"
            mech = "blob_or_data_download"
            unverified = "client_blob_or_data_not_persisted"
        elif scheme in _CUSTOM_SIDELOAD_SCHEMES:
            channel = "browser_custom_scheme"
            mech = "custom_scheme_navigation"
            unverified = "custom_scheme_not_fetched"
        else:
            channel = "dom_download_anchor"
            mech = mechanism
            unverified = "package_bytes_not_captured"
        filename = sanitize_filename_token(data.get("suggested_filename"))
        raw_phase = data.get("trigger_phase")
        trigger_phase: str = (
            raw_phase if isinstance(raw_phase, str) and raw_phase in {"auto_load", "user_gesture"} else "auto_load"
        )
        return self.record_download_trigger(
            channel=channel,
            mechanism=mech,
            trigger_phase=trigger_phase,
            target_url=target_url,
            document_url=redact_handoff_url(data.get("document_url")),
            suggested_filename=filename,
            unverified_reason=unverified,
        )

    def record_download_trigger(
        self,
        *,
        channel: str,
        mechanism: str,
        trigger_phase: str,
        target_url: str | None,
        document_url: str | None = None,
        request_ref: str | None = None,
        content_type: str = "",
        content_disposition: str = "",
        suggested_filename: str | None = None,
        unverified_reason: str | None = None,
        guid: str | None = None,
    ) -> list[tuple[str, dict[str, Any]]]:
        if guid:
            if guid in self._seen_download_guids:
                return []
            self._seen_download_guids.add(guid)
        redacted_target = redact_handoff_url(target_url)
        if not redacted_target:
            return []
        safe_filename = sanitize_filename_token(suggested_filename) or _disposition_filename(
            content_disposition
        )
        dedup_key = (channel, redacted_target, request_ref or "")
        if dedup_key in self._seen_triggers:
            return []
        if len(self.download_triggers) >= MAX_DOWNLOAD_TRIGGER_EVENTS:
            self.download_triggers_truncated = True
            return []
        self._seen_triggers.add(dedup_key)
        scheme = _url_scheme(redacted_target)
        pkg_kind = _infer_package_kind(
            redacted_target,
            content_type=content_type,
            content_disposition=content_disposition,
            suggested_filename=safe_filename,
        )
        record: dict[str, Any] = {
            "seq": len(self.download_triggers) + 1,
            "channel": channel[:64],
            "mechanism": mechanism[:64],
            "trigger_phase": trigger_phase[:32],
            "target_url": _truncate_json_ascii(redacted_target, 4096),
            "target_scheme": scheme[:32],
            "suggested_filename": safe_filename,
            "document_url": _truncate_json_ascii(redact_handoff_url(document_url), 4096),
            "request_ref": request_ref[:256] if isinstance(request_ref, str) and request_ref else None,
            "package_kind": pkg_kind,
            "content_type": _strip_control_chars(content_type, preserve_newlines=False)[:128],
            "content_disposition": _strip_control_chars(content_disposition, preserve_newlines=False)[
                :256
            ],
            "unverified_reason": unverified_reason[:128] if isinstance(unverified_reason, str) else None,
        }
        self.download_triggers.append(record)
        return [("download_trigger_observed", record)]

    def record_visible_surface(
        self,
        *,
        source_url: str | None,
        frame_results: Sequence[Mapping[str, Any]],
        extra_gaps: Sequence[str] = (),
    ) -> list[tuple[str, dict[str, Any]]]:
        """Normalize merged multi-frame visible DOM surface into chunked journal observations."""
        (
            merged_raw,
            controls,
            images,
            links,
            frame_count,
            visited_nodes,
            node_budget_hit,
        ) = _merge_frame_surfaces(frame_results)
        clean_text, byte_len, char_len, truncated, sha256 = truncate_utf8_clean(
            merged_raw, MAX_RENDERED_VISIBLE_TEXT_BYTES, preserve_newlines=True
        )
        local_gaps: list[str] = list(dict.fromkeys(extra_gaps))
        if node_budget_hit and "visible_dom_node_budget_hit" not in local_gaps:
            local_gaps.append("visible_dom_node_budget_hit")
        if truncated and "rendered_visible_text_truncated" not in local_gaps:
            local_gaps.append("rendered_visible_text_truncated")
        controls_fitted, controls_trunc = _fit_json_list(controls, 20_000)
        images_fitted, images_trunc = _fit_json_list(images, 6_000)
        if controls_trunc:
            local_gaps.append("visible_controls_truncated")
        if images_trunc:
            local_gaps.append("visible_images_truncated")

        safe_source = _truncate_json_ascii(redact_handoff_url(source_url), 4096)
        snap_key = (safe_source, sha256)
        if snap_key in self._seen_visible_snapshots or len(self._seen_visible_snapshots) >= MAX_VISIBLE_SNAPSHOTS:
            return self._record_visible_link_triggers(links, safe_source)
        self._seen_visible_snapshots.add(snap_key)

        self._snapshot_seq += 1
        snapshot_id = f"rvt-{self._snapshot_seq:04d}-{sha256[:12]}"
        chunks, chunk_truncated = _split_text_chunks(clean_text)
        truncated = truncated or chunk_truncated
        header_record: dict[str, Any] = {
            "snapshot_id": snapshot_id,
            "status": "captured",
            "reason_code": None,
            "source_url": safe_source,
            "sha256": sha256,
            "byte_length": byte_len,
            "char_length": char_len,
            "truncated": truncated,
            "frame_count": frame_count,
            "visited_nodes": visited_nodes,
            "node_budget_hit": node_budget_hit,
            "chunk_count": len(chunks),
            "visible_controls": controls_fitted,
            "visible_images": images_fitted,
            "gaps": [g[:96] for g in local_gaps[:32]],
        }
        candidate_rvt = {**header_record, "text": clean_text}
        candidate_rvt.pop("snapshot_id", None)
        candidate_rvt.pop("chunk_count", None)
        if self.rendered_visible_text is None or _snapshot_richness(
            candidate_rvt, None, self._snapshot_seq
        ) >= _snapshot_richness(self.rendered_visible_text, None, 0):
            self.rendered_visible_text = candidate_rvt

        events: list[tuple[str, dict[str, Any]]] = [("rendered_visible_text_observed", header_record)]
        for idx, chunk in enumerate(chunks):
            events.append(
                (
                    "rendered_visible_text_chunk",
                    {"snapshot_id": snapshot_id, "chunk_index": idx, "text": chunk},
                )
            )
        events.extend(self._record_visible_link_triggers(links, safe_source))
        return events

    def _record_visible_link_triggers(
        self,
        links: Sequence[Mapping[str, Any]],
        safe_source: str | None,
    ) -> list[tuple[str, dict[str, Any]]]:
        events: list[tuple[str, dict[str, Any]]] = []
        for lnk in links:
            href = lnk.get("href")
            if not isinstance(href, str) or not href:
                continue
            channel, mech, reason = _classify_link_trigger(href)
            events.extend(
                self.record_download_trigger(
                    channel=channel,
                    mechanism=mech,
                    trigger_phase="observed_static",
                    target_url=href,
                    document_url=safe_source,
                    suggested_filename=lnk.get("download") if isinstance(lnk.get("download"), str) else None,
                    unverified_reason=reason,
                )
            )
        return events


def _merge_frame_surfaces(
    frame_results: Sequence[Mapping[str, Any]],
) -> tuple[str, list[dict[str, Any]], list[dict[str, str]], list[dict[str, Any]], int, int, bool]:
    text_blocks: list[str] = []
    controls: list[dict[str, Any]] = []
    images: list[dict[str, str]] = []
    links: list[dict[str, Any]] = []
    visited_nodes = 0
    node_budget_hit = False
    frame_count = 0
    form_offset = 0
    for frame_idx, item in enumerate(frame_results):
        frame_count += 1
        raw_text = item.get("text")
        if isinstance(raw_text, str) and raw_text.strip():
            text_blocks.append(raw_text)
        v = item.get("visited_nodes")
        if type(v) is int and v > 0:
            visited_nodes += v
        if item.get("node_budget_hit") is True:
            node_budget_hit = True
        max_form_in_frame = -1
        for ctrl in _normalize_visible_controls(item.get("visible_controls")):
            if len(controls) >= MAX_VISIBLE_CONTROLS:
                break
            fidx = ctrl["form_index"]
            if fidx >= 0:
                ctrl["form_index"] = fidx + form_offset
                max_form_in_frame = max(max_form_in_frame, fidx)
            else:
                # Isolate implicit (non-<form>) controls per frame so cross-frame inputs never merge.
                ctrl["form_index"] = -1 - frame_idx
            controls.append(ctrl)
        if max_form_in_frame >= 0:
            form_offset += max_form_in_frame + 1
        for img in _normalize_visible_images(item.get("visible_images")):
            if len(images) >= MAX_VISIBLE_IMAGES:
                break
            images.append(img)
        raw_links = item.get("visible_links")
        if isinstance(raw_links, list):
            links.extend(dict(lnk) for lnk in raw_links[:MAX_VISIBLE_LINKS] if isinstance(lnk, Mapping))
    return "\n\n".join(text_blocks), controls, images, links, frame_count, visited_nodes, node_budget_hit


def _split_text_chunks(clean_text: str) -> tuple[list[str], bool]:
    """Split text so every JSON-ASCII chunk stays strictly under 24 KiB (even for 4-byte emojis)."""
    if not clean_text:
        return [], False
    chunks: list[str] = []
    truncated = False
    pos = 0
    total_len = len(clean_text)
    while pos < total_len:
        if len(chunks) >= MAX_TEXT_CHUNKS:
            truncated = True
            break
        # Start with fast conservative slice (~1800 chars, <= 21.6 KiB even if 100% 4-byte emojis).
        step = min(total_len - pos, 3200)
        piece = clean_text[pos : pos + step]
        while len(piece) > 1 and len(json.dumps(piece, ensure_ascii=True).encode("ascii")) > MAX_TEXT_CHUNK_ASCII_BYTES:
            step = max(1, (step * 3) // 4)
            piece = clean_text[pos : pos + step]
        chunks.append(piece)
        pos += len(piece)
    return chunks, truncated


def _classify_link_trigger(href: str) -> tuple[str, str, str]:
    scheme = _url_scheme(redact_handoff_url(href))
    if scheme in {"blob", "data"}:
        return "client_synthesized_download", "blob_or_data_download", "client_blob_or_data_not_persisted"
    if scheme in _CUSTOM_SIDELOAD_SCHEMES:
        return "browser_custom_scheme", "custom_scheme_navigation", "custom_scheme_not_fetched"
    return "dom_download_anchor", "anchor_download", "package_bytes_not_captured"


def _is_browser_archive(manifest: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> bool:
    for row in rows:
        if row.get("collector") == "browser":
            return True
        fields = row.get("fields")
        if isinstance(fields, Mapping) and fields.get("collector_id") == "browser":
            return True
        if row.get("kind") in {
            "target_attached",
            "frame_navigated",
            "terminal_snapshot",
            "rendered_visible_text_observed",
            "clipboard_write_observed",
        }:
            return True
    files = manifest.get("files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, Mapping) and str(item.get("representation", "")).startswith("browser_"):
                return True
    return False


def _verified_package_attachments(
    manifest: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any] | None], list[dict[str, Any]]]:
    """Return strict verified attachment indices (by request_ref and unique source_url)."""
    by_ref: dict[str, dict[str, Any]] = {}
    by_url_candidates: dict[str, list[dict[str, Any]]] = {}
    verified_list: list[dict[str, Any]] = []
    attachments = manifest.get("attachments")
    if not isinstance(attachments, list):
        return by_ref, {}, verified_list
    for item in attachments:
        if not isinstance(item, Mapping):
            continue
        validation = item.get("validation")
        if (
            item.get("kind") != "package"
            or item.get("complete") is not True
            or not isinstance(validation, Mapping)
            or validation.get("status") != "passed"
        ):
            continue
        sha = item.get("sha256")
        path = item.get("path")
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha) or not isinstance(path, str) or not path:
            continue
        entry = dict(item)
        verified_list.append(entry)
        ref = item.get("request_ref")
        if isinstance(ref, str) and ref:
            by_ref[ref] = entry
        redacted_url = redact_handoff_url(item.get("source_url"))
        if redacted_url:
            by_url_candidates.setdefault(redacted_url, []).append(entry)
    by_unique_url: dict[str, dict[str, Any] | None] = {}
    for url, items in by_url_candidates.items():
        distinct = {(it["sha256"], it["path"]) for it in items}
        by_unique_url[url] = items[0] if len(distinct) == 1 else None
    return by_ref, by_unique_url, verified_list


def _failed_package_attachment_urls(manifest: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    failed_refs: set[str] = set()
    failed_urls: set[str] = set()
    attachments = manifest.get("attachments")
    if not isinstance(attachments, list):
        return failed_refs, failed_urls
    for item in attachments:
        if not isinstance(item, Mapping) or item.get("kind") != "package":
            continue
        validation = item.get("validation")
        if not isinstance(validation, Mapping) or validation.get("status") != "passed":
            ref = item.get("request_ref")
            if isinstance(ref, str) and ref:
                failed_refs.add(ref)
            redacted = redact_handoff_url(item.get("source_url"))
            if redacted:
                failed_urls.add(redacted)
    return failed_refs, failed_urls


def project_sideload_handoff_signals(
    manifest: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Project verified manifest + observations.jsonl into the 3 open analysis.json keys."""
    browser_used = _is_browser_archive(manifest, rows)
    signal_gaps: list[str] = []
    for row in rows:
        if row.get("kind") == "sideload_signal_gap":
            fields = row.get("fields")
            if isinstance(fields, Mapping) and isinstance(fields.get("code"), str):
                code = fields["code"][:128]
                if code and code not in signal_gaps and len(signal_gaps) < MAX_GAPS:
                    signal_gaps.append(code)

    rendered_visible_text = _project_rendered_visible_text(manifest, rows, browser_used, signal_gaps)
    clipboard_writes = _project_clipboard_writes(rows, browser_used, signal_gaps)
    download_triggers = _project_download_triggers(manifest, rows, signal_gaps)
    return {
        "rendered_visible_text": rendered_visible_text,
        "clipboard_writes": clipboard_writes,
        "download_triggers": download_triggers,
    }


def _snapshot_richness(
    candidate: Mapping[str, Any], entry_url: str | None, order_index: int
) -> tuple[int, int, int]:
    is_captured = 1 if candidate.get("status") == "captured" else 0
    chars = candidate.get("char_length")
    char_score = chars if type(chars) is int and chars > 0 else 0
    controls = candidate.get("visible_controls")
    ctrl_score = len(controls) * 32 if isinstance(controls, list) else 0
    richness = char_score + ctrl_score
    entry_match = 1 if entry_url and redact_handoff_url(candidate.get("source_url")) == entry_url else 0
    return (is_captured, richness, entry_match * 1000 + order_index)


def _project_rendered_visible_text(
    manifest: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    browser_used: bool,
    signal_gaps: Sequence[str],
) -> dict[str, Any]:
    headers: list[Mapping[str, Any]] = []
    chunks_by_id: dict[str, dict[int, str]] = {}
    for row in rows:
        kind = row.get("kind")
        fields = row.get("fields")
        if not isinstance(fields, Mapping):
            continue
        if kind == "rendered_visible_text_observed":
            headers.append(fields)
        elif kind == "rendered_visible_text_chunk":
            sid = fields.get("snapshot_id")
            idx = fields.get("chunk_index")
            txt = fields.get("text")
            if (
                isinstance(sid, str)
                and type(idx) is int
                and 0 <= idx < MAX_TEXT_CHUNKS
                and isinstance(txt, str)
            ):
                chunks_by_id.setdefault(sid, {})[idx] = txt

    if not headers:
        if not browser_used:
            return {
                "status": "not_rendered_http_only",
                "reason_code": "static_http_collector_no_dom_layout",
                "source_url": None,
                "text": "",
                "sha256": None,
                "byte_length": 0,
                "char_length": 0,
                "truncated": False,
                "frame_count": 0,
                "visited_nodes": 0,
                "node_budget_hit": False,
                "visible_controls": [],
                "visible_images": [],
                "gaps": [],
            }
        rvt_gap = next(
            (g for g in signal_gaps if "visible" in g or "dom" in g or "settle" in g),
            None,
        )
        return {
            "status": "failed" if rvt_gap else "unavailable",
            "reason_code": rvt_gap or "rendered_visible_text_not_recorded",
            "source_url": None,
            "text": "",
            "sha256": None,
            "byte_length": 0,
            "char_length": 0,
            "truncated": False,
            "frame_count": 0,
            "visited_nodes": 0,
            "node_budget_hit": False,
            "visible_controls": [],
            "visible_images": [],
            "gaps": list(signal_gaps)[:MAX_GAPS],
        }

    entry_redacted = redact_handoff_url(manifest.get("entry_url"))
    chosen = max(
        enumerate(headers),
        key=lambda pair: _snapshot_richness(pair[1], entry_redacted, pair[0]),
    )[1]

    status = chosen.get("status")
    if status != "captured":
        reason = chosen.get("reason_code")
        return {
            "status": status if status in {"failed", "unavailable", "not_rendered_http_only"} else "failed",
            "reason_code": str(reason)[:128] if isinstance(reason, str) and reason else "visible_text_capture_failed",
            "source_url": redact_handoff_url(chosen.get("source_url")),
            "text": "",
            "sha256": None,
            "byte_length": 0,
            "char_length": 0,
            "truncated": False,
            "frame_count": 0,
            "visited_nodes": 0,
            "node_budget_hit": False,
            "visible_controls": [],
            "visible_images": [],
            "gaps": [str(g)[:128] for g in chosen.get("gaps", []) if isinstance(g, str)][:MAX_GAPS],
        }

    sid = chosen.get("snapshot_id")
    expected_chunks = chosen.get("chunk_count")
    gaps = [str(g)[:128] for g in chosen.get("gaps", []) if isinstance(g, str)]
    if isinstance(sid, str) and type(expected_chunks) is int and expected_chunks >= 0:
        bounded_chunks = min(expected_chunks, MAX_TEXT_CHUNKS)
        chunk_map = chunks_by_id.get(sid, {})
        parts = [chunk_map[i] for i in range(bounded_chunks) if i in chunk_map]
        if expected_chunks > MAX_TEXT_CHUNKS or len(parts) != expected_chunks:
            gaps.append("rendered_visible_text_chunks_incomplete")
        raw_text = "".join(parts)
    else:
        raw_text = chosen.get("text") if isinstance(chosen.get("text"), str) else ""

    clean_text, byte_len, char_len, re_trunc, sha256 = truncate_utf8_clean(
        raw_text, MAX_RENDERED_VISIBLE_TEXT_BYTES, preserve_newlines=True
    )
    expected_sha = chosen.get("sha256")
    if isinstance(expected_sha, str) and _SHA256_RE.fullmatch(expected_sha) and expected_sha != sha256:
        gaps.append("rendered_visible_text_hash_recomputed")
    frame_count = chosen.get("frame_count")
    visited_nodes = chosen.get("visited_nodes")
    return {
        "status": "captured",
        "reason_code": None,
        "source_url": redact_handoff_url(chosen.get("source_url")),
        "text": clean_text,
        "sha256": sha256,
        "byte_length": byte_len,
        "char_length": char_len,
        "truncated": bool(chosen.get("truncated")) or re_trunc,
        "frame_count": frame_count if type(frame_count) is int and frame_count >= 0 else 1,
        "visited_nodes": visited_nodes if type(visited_nodes) is int and visited_nodes >= 0 else 0,
        "node_budget_hit": bool(chosen.get("node_budget_hit")),
        "visible_controls": _normalize_visible_controls(chosen.get("visible_controls")),
        "visible_images": _normalize_visible_images(chosen.get("visible_images")),
        "gaps": list(dict.fromkeys(gaps))[:MAX_GAPS],
    }


def _project_clipboard_writes(
    rows: Sequence[Mapping[str, Any]],
    browser_used: bool,
    signal_gaps: Sequence[str],
) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    tail_event: dict[str, Any] | None = None
    total_calls = 0
    events_truncated = False
    hook_installed = False
    clip_gaps = [g for g in signal_gaps if "clipboard" in g or "binding" in g]

    for row in rows:
        kind = row.get("kind")
        fields = row.get("fields")
        if not isinstance(fields, Mapping):
            continue
        if kind == "sideload_hooks_installed":
            hook_installed = True
        elif kind == "clipboard_stats_observed":
            hook_installed = True
            t = fields.get("total_observed_calls")
            if type(t) is int and t > total_calls:
                total_calls = min(t, _MAX_TOTAL_CLIP_CALLS)
            if fields.get("events_truncated") is True:
                events_truncated = True
        elif kind == "clipboard_write_observed":
            hook_installed = True
            total_calls = min(_MAX_TOTAL_CLIP_CALLS, total_calls + 1)
            api = fields.get("source_api")
            if not isinstance(api, str) or api not in _CLIPBOARD_SOURCE_APIS:
                continue
            text, byte_len, char_len, py_trunc, sha256 = truncate_utf8_clean(
                fields.get("payload_text"), MAX_CLIPBOARD_PAYLOAD_BYTES, preserve_newlines=True
            )
            key = (api, sha256)
            if key in seen:
                continue
            phase = fields.get("trigger_phase")
            if phase not in {"auto_load", "user_gesture"}:
                phase = "auto_load"
            frame_scope = fields.get("frame_scope")
            if frame_scope not in {"top", "same_origin_child", "child"}:
                frame_scope = "top"
            entry = {
                "seq": len(events) + 1,
                "source_api": api,
                "trigger_phase": phase,
                "user_activation": bool(fields.get("user_activation")),
                "payload_text": text,
                "payload_sha256": sha256,
                "byte_length": byte_len,
                "char_length": char_len,
                "truncated": bool(fields.get("truncated")) or py_trunc,
                "url_param_overlap": bool(fields.get("url_param_overlap")),
                "document_url": redact_handoff_url(fields.get("document_url")),
                "frame_scope": frame_scope,
            }
            if len(events) >= MAX_CLIPBOARD_FIRST_EVENTS:
                if tail_event is not None:
                    events_truncated = True
                tail_event = entry
                continue
            seen.add(key)
            events.append(entry)

    if tail_event is not None:
        tail_event["seq"] = len(events) + 1
        events.append(tail_event)

    if not browser_used:
        return {
            "status": "not_rendered_http_only",
            "reason_code": "static_http_collector_no_dom_layout",
            "total_observed_calls": 0,
            "dropped_calls": 0,
            "events_truncated": False,
            "events": [],
            "gaps": [],
        }
    if not hook_installed and not events and total_calls == 0:
        return {
            "status": "unavailable",
            "reason_code": clip_gaps[0] if clip_gaps else "clipboard_hook_not_recorded",
            "total_observed_calls": 0,
            "dropped_calls": 0,
            "events_truncated": False,
            "events": [],
            "gaps": clip_gaps[:MAX_GAPS],
        }
    total_calls = max(total_calls, len(events))
    dropped = max(0, total_calls - len(events))
    return {
        "status": "captured",
        "reason_code": None,
        "total_observed_calls": total_calls,
        "dropped_calls": dropped,
        "events_truncated": events_truncated or (len(events) >= MAX_CLIPBOARD_EVENTS and dropped > 0),
        "events": events,
        "gaps": clip_gaps[:MAX_GAPS],
    }


def _collect_raw_download_triggers(
    rows: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    raw_triggers: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    events_truncated = False

    def _add_raw(item: dict[str, Any]) -> None:
        nonlocal events_truncated
        target = redact_handoff_url(item.get("target_url"))
        if not target:
            return
        channel = str(item.get("channel") or "http_attachment_response")[:64]
        ref = item.get("request_ref")
        ref_str = ref[:256] if isinstance(ref, str) and ref else ""
        key = (channel, target, ref_str)
        if key in seen_keys:
            return
        if len(raw_triggers) >= MAX_DOWNLOAD_TRIGGER_EVENTS:
            events_truncated = True
            return
        seen_keys.add(key)
        raw_triggers.append({**item, "target_url": target, "request_ref": ref_str or None})

    for row in rows:
        if row.get("kind") == "download_trigger_observed" and isinstance(row.get("fields"), Mapping):
            _add_raw(dict(row["fields"]))

    for row in rows:
        extracted = _transport_row_to_trigger(row)
        if extracted is not None:
            _add_raw(extracted)
    return raw_triggers, events_truncated


def _transport_row_to_trigger(row: Mapping[str, Any]) -> dict[str, Any] | None:
    kind = row.get("kind")
    fields = row.get("fields")
    if not isinstance(fields, Mapping):
        return None
    if kind == "response_observed":
        url = fields.get("url")
        headers = fields.get("headers")
        if not isinstance(url, str) or not isinstance(headers, Mapping):
            return None
        ct = str(headers.get("content-type") or "")
        cd = str(headers.get("content-disposition") or "")
        if _infer_package_kind(url, content_type=ct, content_disposition=cd) is None and "attachment" not in cd.lower():
            return None
        collector_id = str(fields.get("collector_id") or "")
        return {
            "channel": "browser_attachment_stream" if collector_id == "browser" else "http_attachment_response",
            "mechanism": "http_package_response",
            "trigger_phase": "auto_load" if collector_id == "browser" else "http_transport",
            "target_url": url,
            "document_url": fields.get("document_url"),
            "request_ref": fields.get("request_ref"),
            "content_type": ct,
            "content_disposition": cd,
            "suggested_filename": _disposition_filename(cd),
            "unverified_reason": "package_bytes_not_captured",
        }
    if kind == "redirect_observed":
        resolved = fields.get("resolved_target") or fields.get("location_raw")
        if not isinstance(resolved, str):
            return None
        redacted_target = redact_handoff_url(resolved)
        scheme = _url_scheme(redacted_target)
        if _infer_package_kind(redacted_target) is None and scheme not in _CUSTOM_SIDELOAD_SCHEMES:
            return None
        is_custom = scheme in _CUSTOM_SIDELOAD_SCHEMES
        return {
            "channel": "browser_custom_scheme" if is_custom else "http_redirect_target",
            "mechanism": "custom_scheme_navigation" if is_custom else "http_redirect",
            "trigger_phase": "http_transport",
            "target_url": redacted_target,
            "document_url": fields.get("from_url"),
            "request_ref": fields.get("request_ref"),
            "unverified_reason": "custom_scheme_not_fetched" if is_custom else "http_redirect_only",
        }
    if kind == "unsupported_download_response" and isinstance(fields.get("url"), str):
        return {
            "channel": "browser_attachment_stream",
            "mechanism": "http_package_response",
            "trigger_phase": "auto_load",
            "target_url": fields["url"],
            "request_ref": fields.get("request_ref"),
            "unverified_reason": "passive_web_download_not_captured",
        }
    return None


def _finalize_trigger_event(
    item: Mapping[str, Any],
    seq: int,
    by_ref: Mapping[str, dict[str, Any]],
    by_unique_url: Mapping[str, dict[str, Any] | None],
    failed_refs: set[str],
    failed_urls: set[str],
) -> tuple[dict[str, Any], str | None]:
    target_url = str(item["target_url"])
    scheme = _url_scheme(target_url)
    ref = item.get("request_ref")
    channel = str(item.get("channel") or "http_attachment_response")[:64]
    mechanism = str(item.get("mechanism") or "http_package_response")[:64]
    content_type = _strip_control_chars(str(item.get("content_type") or ""), preserve_newlines=False)[:128]
    content_disp = _strip_control_chars(
        str(item.get("content_disposition") or ""), preserve_newlines=False
    )[:256]
    suggested = sanitize_filename_token(item.get("suggested_filename")) or _disposition_filename(content_disp)

    matched_att: dict[str, Any] | None = None
    # Strictly bind verified attachment only on transport streams (never unclicked DOM anchors
    # and never falling back across a failed/unmatched explicit request_ref).
    if scheme in {"http", "https"} and channel in {"browser_attachment_stream", "http_attachment_response"}:
        if isinstance(ref, str) and ref:
            candidate = by_ref.get(ref)
            if candidate is not None and redact_handoff_url(candidate.get("source_url")) == target_url:
                matched_att = candidate
        elif target_url not in failed_urls:
            matched_att = by_unique_url.get(target_url)

    matched_sha: str | None = None
    if matched_att is not None:
        delivery_verified = True
        att_sha: str | None = str(matched_att["sha256"])
        att_path: str | None = str(matched_att["path"])
        unverified_reason: str | None = None
        pkg_kind = str(matched_att.get("package_kind") or "") or _infer_package_kind(
            target_url, content_type, content_disp, suggested
        )
        matched_sha = att_sha
    else:
        delivery_verified = False
        att_sha = None
        att_path = None
        pkg_kind = _infer_package_kind(target_url, content_type, content_disp, suggested)
        if (isinstance(ref, str) and ref in failed_refs) or target_url in failed_urls:
            unverified_reason = "package_validation_failed"
        else:
            raw_reason = item.get("unverified_reason")
            unverified_reason = (
                str(raw_reason)[:128]
                if isinstance(raw_reason, str) and raw_reason
                else "package_bytes_not_captured"
            )

    trigger_phase = str(item.get("trigger_phase") or "http_transport")[:32]
    if trigger_phase not in {"auto_load", "user_gesture", "observed_static", "http_transport"}:
        trigger_phase = "http_transport"

    return (
        {
            "seq": seq,
            "channel": channel,
            "mechanism": mechanism,
            "trigger_phase": trigger_phase,
            "target_url": target_url,
            "target_scheme": scheme[:32],
            "suggested_filename": suggested,
            "document_url": redact_handoff_url(item.get("document_url")),
            "request_ref": ref if isinstance(ref, str) and ref else None,
            "package_kind": pkg_kind,
            "content_type": content_type,
            "content_disposition": content_disp,
            "delivery_verified": delivery_verified,
            "attachment_sha256": att_sha,
            "attachment_path": att_path,
            "unverified_reason": unverified_reason,
        },
        matched_sha,
    )


def _project_download_triggers(
    manifest: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    signal_gaps: Sequence[str],
) -> dict[str, Any]:
    by_ref, by_unique_url, verified_list = _verified_package_attachments(manifest)
    failed_refs, failed_urls = _failed_package_attachment_urls(manifest)
    raw_triggers, events_truncated = _collect_raw_download_triggers(rows)
    if "download_triggers_truncated" in signal_gaps:
        events_truncated = True

    matched_attachment_shas: set[str] = set()
    events: list[dict[str, Any]] = []
    for item in raw_triggers:
        event, matched_sha = _finalize_trigger_event(
            item, len(events) + 1, by_ref, by_unique_url, failed_refs, failed_urls
        )
        events.append(event)
        if matched_sha is not None:
            matched_attachment_shas.add(matched_sha)

    for att in verified_list:
        if att["sha256"] in matched_attachment_shas:
            continue
        if len(events) >= MAX_DOWNLOAD_TRIGGER_EVENTS:
            events_truncated = True
            break
        target = redact_handoff_url(att.get("source_url"))
        if not target:
            continue
        events.append(
            {
                "seq": len(events) + 1,
                "channel": "browser_attachment_stream"
                if isinstance(att.get("request_ref"), str) and att["request_ref"].startswith("browser:")
                else "http_attachment_response",
                "mechanism": "http_package_response",
                "trigger_phase": "http_transport",
                "target_url": target,
                "target_scheme": _url_scheme(target)[:32],
                "suggested_filename": sanitize_filename_token(urlsplit(target).path),
                "document_url": redact_handoff_url(manifest.get("entry_url")),
                "request_ref": att.get("request_ref") if isinstance(att.get("request_ref"), str) else None,
                "package_kind": str(att.get("package_kind") or "") or _infer_package_kind(target),
                "content_type": "",
                "content_disposition": "",
                "delivery_verified": True,
                "attachment_sha256": str(att["sha256"]),
                "attachment_path": str(att["path"]),
                "unverified_reason": None,
            }
        )

    dl_gaps = [g for g in signal_gaps if "download" in g or "trigger" in g]
    return {
        "status": "captured" if events else "empty",
        "reason_code": None,
        "events_truncated": events_truncated,
        "events": events,
        "gaps": dl_gaps[:MAX_GAPS],
    }
