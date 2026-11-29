"""Search a local APK reference catalog by name, signature, package or icon."""

from __future__ import annotations

import io
import re
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image, ImageOps
from pillow_heif import register_heif_opener

from .core.errors import FxfetchError
from .core.limits import Limits
from .core.process_limits import run_limited
from .core.qr import IMAGE_FORMATS
from .sqlite_connections import SQLiteConnections

_HEX64 = re.compile(r"[0-9a-fA-F]{16}")
_FIELDS = "apk_sha256, app_name, package_name, cert_sha256, source_domain, source_url, icon_dhash, is_official, store_source, notes"
_TEXT_FIELDS = ("app_name", "package_name", "cert_sha256", "source_domain", "notes")


def compute_image_dhash(source: bytes | Path, *, max_pixels: int = 16_000_000) -> str:
    """Compute the 64-bit dHash of a single image. Uploads use a disposable worker."""
    register_heif_opener(thumbnails=False)
    stream = io.BytesIO(source) if isinstance(source, bytes) else source
    with Image.open(stream, formats=list(IMAGE_FORMATS)) as raw:
        if raw.width * raw.height > max_pixels or getattr(raw, "n_frames", 1) != 1:
            raise ValueError("invalid image dimensions or frame count")
        pixels = ImageOps.exif_transpose(raw).convert("L").resize((9, 8), Image.Resampling.LANCZOS).tobytes()
    bits = 0
    for row in range(8):
        for column in range(8):
            index = row * 9 + column
            bits = (bits << 1) | (pixels[index] > pixels[index + 1])
    return f"{bits:016x}"


def hash_uploaded_icon(data: bytes, limits: Limits) -> str:
    if len(data) > limits.max_image_bytes:
        raise FxfetchError("image_too_large", "Image exceeds the upload limit")
    with tempfile.TemporaryDirectory(prefix="fxfetch-icon-hash-") as directory:
        source = Path(directory) / "upload"
        source.write_bytes(data)
        execution = run_limited(
            [
                sys.executable,
                "-m",
                "fxfetch.local_catalog",
                str(source),
                str(min(limits.max_image_pixels, 16_000_000)),
            ],
            timeout=limits.image_timeout,
            memory_bytes=limits.image_memory_bytes,
            max_output_bytes=1024,
        )
    if execution.timed_out or not execution.memory_limited or execution.output_truncated:
        raise FxfetchError("icon_decode_failed", "Image decoder exceeded its limits or was unavailable")
    if execution.returncode == 2:
        raise FxfetchError("invalid_image", "Unsupported or invalid image")
    digest = execution.stdout.strip()
    if execution.returncode != 0 or not re.fullmatch(rb"[0-9a-f]{16}", digest):
        raise FxfetchError("icon_decode_failed", "Image decoder failed")
    return digest.decode("ascii")


def dhash_distance(first: str, second: str) -> int:
    if not _HEX64.fullmatch(first) or not _HEX64.fullmatch(second):
        raise ValueError("invalid 64-bit dHash")
    return (int(first, 16) ^ int(second, 16)).bit_count()


@dataclass(frozen=True)
class CatalogRecord:
    apk_sha256: str
    app_name: str
    package_name: str = ""
    cert_sha256: str = ""
    source_domain: str = ""
    source_url: str = ""
    icon_dhash: str = ""
    is_official: bool = False
    store_source: str = ""
    notes: str = ""


class LocalSampleCatalog:
    def __init__(self, root: Path):
        self.root = root.absolute()
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "local-catalog.sqlite3"
        self._db = SQLiteConnections(self.path)
        with closing(sqlite3.connect(self.path)) as setup:
            setup.execute("PRAGMA journal_mode=WAL")
        with self._db.write() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(samples)")}
            legacy = bool(columns and "owner" not in columns)
            if legacy:
                # The original standalone catalog only contained shared reference records.
                for trigger in ("samples_ai", "samples_au", "samples_ad"):
                    db.execute(f"DROP TRIGGER IF EXISTS {trigger}")
                db.execute("DROP TABLE IF EXISTS samples_fts")
                db.execute("ALTER TABLE samples RENAME TO legacy_samples")
            db.execute("""CREATE TABLE IF NOT EXISTS samples (
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL DEFAULT '', expires REAL,
                apk_sha256 TEXT NOT NULL, app_name TEXT NOT NULL, package_name TEXT NOT NULL,
                cert_sha256 TEXT NOT NULL, source_domain TEXT NOT NULL, source_url TEXT NOT NULL,
                icon_dhash TEXT NOT NULL, is_official INTEGER NOT NULL, store_source TEXT NOT NULL,
                notes TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, UNIQUE(owner, apk_sha256)
            )""")
            if legacy:
                db.execute(
                    f"INSERT INTO samples(id,{_FIELDS},created,updated) SELECT id,{_FIELDS},created,updated FROM legacy_samples"
                )
                db.execute("DROP TABLE legacy_samples")
            for field in ("package_name", "cert_sha256", "icon_dhash", "expires"):
                db.execute(f"CREATE INDEX IF NOT EXISTS idx_samples_{field} ON samples({field})")
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_samples_official_name ON samples(app_name COLLATE NOCASE, is_official)"
            )
            self._fts = self._prepare_fts(db)
            db.execute("DELETE FROM samples WHERE expires<=?", (time.time(),))
            db.execute("PRAGMA user_version=2")

    @staticmethod
    def _prepare_fts(db: sqlite3.Connection) -> bool:
        cols = ", ".join(_TEXT_FIELDS)
        try:
            existed = db.execute("SELECT 1 FROM sqlite_master WHERE name='samples_fts'").fetchone()
            db.execute(
                f"CREATE VIRTUAL TABLE IF NOT EXISTS samples_fts USING fts5({cols}, content='samples', content_rowid='id')"
            )
        except sqlite3.OperationalError as error:
            if "no such module: fts5" in str(error):
                return False
            raise
        new = ", ".join("new." + field for field in _TEXT_FIELDS)
        old = ", ".join("old." + field for field in _TEXT_FIELDS)
        insert = f"INSERT INTO samples_fts(rowid,{cols}) VALUES(new.id,{new});"
        delete = f"INSERT INTO samples_fts(samples_fts,rowid,{cols}) VALUES('delete',old.id,{old});"
        for name, event, action in (
            ("ai", "INSERT", insert),
            ("au", "UPDATE", delete + insert),
            ("ad", "DELETE", delete),
        ):
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS samples_{name} AFTER {event} ON samples BEGIN {action} END"
            )
        if not existed:
            db.execute("INSERT INTO samples_fts(samples_fts) VALUES('rebuild')")
        return True

    def close(self) -> None:
        self._db.close()

    def upsert(
        self, record: CatalogRecord, *, owner: str = "", expires: float | None = None
    ) -> dict[str, Any]:
        sha = record.apk_sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or not record.app_name.strip():
            raise ValueError("invalid sample identity")
        if record.icon_dhash and not _HEX64.fullmatch(record.icon_dhash):
            raise ValueError("invalid icon dHash")
        now = time.time()
        with self._db.write() as db:
            db.execute("DELETE FROM samples WHERE expires<=?", (now,))
            row = db.execute(
                f"""
                INSERT INTO samples(owner,expires,{_FIELDS},created,updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(owner,apk_sha256) DO UPDATE SET
                    app_name=excluded.app_name, package_name=excluded.package_name, cert_sha256=excluded.cert_sha256,
                    source_domain=excluded.source_domain, source_url=excluded.source_url,
                    icon_dhash=COALESCE(NULLIF(excluded.icon_dhash,''),samples.icon_dhash),
                    is_official=excluded.is_official, store_source=excluded.store_source, notes=excluded.notes,
                    expires=excluded.expires, updated=excluded.updated RETURNING *
                """,
                (
                    owner,
                    expires,
                    sha,
                    record.app_name.strip(),
                    record.package_name.strip(),
                    record.cert_sha256.strip().lower(),
                    record.source_domain.strip().lower(),
                    record.source_url.strip(),
                    record.icon_dhash.lower(),
                    int(record.is_official),
                    record.store_source.strip(),
                    record.notes.strip(),
                    now,
                    now,
                ),
            ).fetchone()
            return self._serialize(row)

    @staticmethod
    def _serialize(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["is_official"] = bool(item["is_official"])
        item["shared"] = not item.pop("owner")
        item.pop("expires")
        return item

    def _text_search(
        self, db: sqlite3.Connection, query: str, owner: str, limit: int
    ) -> tuple[list[sqlite3.Row], str]:
        if self._fts:
            tokens = " ".join('"' + word.replace('"', '""') + '"*' for word in query.split())
            rows = db.execute(
                """SELECT s.* FROM samples_fts JOIN samples s ON s.id=samples_fts.rowid
                                 WHERE samples_fts MATCH ? AND s.owner IN ('',?)
                                 ORDER BY bm25(samples_fts), s.updated DESC LIMIT ?""",
                (tokens, owner, limit),
            ).fetchall()
            if rows:
                return rows, "text_fts"
        # Literal substring matching also finds Chinese names without word boundaries.
        text_match = " OR ".join(f"instr(lower({field}),lower(:query))>0" for field in _TEXT_FIELDS)
        rows = db.execute(
            f"SELECT * FROM samples WHERE owner IN ('',:owner) AND ({text_match}) ORDER BY updated DESC LIMIT :lim",
            {"owner": owner, "query": query, "lim": limit},
        ).fetchall()
        return rows, "text_substring"

    def _attach_flags(self, db: sqlite3.Connection, items: list[dict[str, Any]], owner: str) -> None:
        for item in items:
            if item["is_official"]:
                continue
            flags: set[str] = set()
            rows = db.execute(
                """SELECT package_name,cert_sha256 FROM samples WHERE is_official=1
                                 AND app_name=? COLLATE NOCASE AND owner IN ('',?)""",
                (item["app_name"], owner),
            )
            for package, cert in rows:
                if package and item["package_name"] and package != item["package_name"]:
                    flags.add(f"package_mismatch_vs_official:{package}")
                if cert and item["cert_sha256"] and cert != item["cert_sha256"]:
                    flags.add("cert_mismatch_vs_official")
            if flags:
                item["impersonation_flags"] = sorted(flags)

    def search(
        self,
        *,
        query: str = "",
        package_name: str = "",
        cert_sha256: str = "",
        icon_dhash: str = "",
        max_dhash_distance: int = 10,
        limit: int = 30,
        owner: str = "",
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 100))
        results: dict[str, dict[str, Any]] = {}

        def add(row: sqlite3.Row, reason: str) -> dict[str, Any]:
            item = self._serialize(row)
            item["match_reason"] = reason
            return results.setdefault(item["apk_sha256"], item)

        with self._db.read() as db:
            for field, value in (("cert_sha256", cert_sha256.lower()), ("package_name", package_name)):
                if value.strip():
                    for row in db.execute(
                        f"SELECT * FROM samples WHERE {field}=? AND owner IN ('',?) ORDER BY updated DESC LIMIT ?",
                        (value.strip(), owner, limit),
                    ):
                        add(row, field)
            if query.strip():
                rows, reason = self._text_search(db, query.strip(), owner, limit)
                for row in rows:
                    add(row, reason)
            if icon_dhash:
                if not _HEX64.fullmatch(icon_dhash):
                    raise ValueError("invalid icon dHash")
                db.create_function("icon_distance", 2, dhash_distance, deterministic=True)
                for row in db.execute(
                    """SELECT *,icon_distance(icon_dhash,?) AS icon_distance FROM samples
                    WHERE owner IN ('',?) AND length(icon_dhash)=16 AND icon_dhash NOT GLOB '*[^0-9a-fA-F]*'
                    AND icon_distance<=? ORDER BY icon_distance, updated DESC LIMIT ?""",
                    (icon_dhash, owner, max_dhash_distance, limit),
                ):
                    add(row, "icon_dhash")["icon_distance"] = row["icon_distance"]
            ordered = sorted(results.values(), key=lambda r: (r.get("icon_distance", 65), -r["updated"]))[
                :limit
            ]
            self._attach_flags(db, ordered, owner)
            return ordered


if __name__ == "__main__":
    try:
        print(compute_image_dhash(Path(sys.argv[1]), max_pixels=int(sys.argv[2])))
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        raise SystemExit(2) from None
