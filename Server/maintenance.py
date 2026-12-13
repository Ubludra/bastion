"""BASTION offline backup, verification, restore and data diagnostics.

Backups include the complete data directory, including credentials and TLS keys.
Keep archives in a protected location. Stop the BASTION server and agents before
running backup or restore for a cross-database consistent recovery point.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import ssl
import stat
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parent
DEFAULT_DATA = ROOT / "data"
DEFAULT_BACKUPS = ROOT / "backups"
MANIFEST_NAME = "manifest.json"
MAX_ARCHIVE_FILES = 10_000
MAX_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 1024 * 1024 * 1024
SQLITE_SUFFIXES = {".sqlite3", ".sqlite", ".db"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_sqlite_file(path: Path) -> bool:
    return path.suffix.lower() in SQLITE_SUFFIXES


def sqlite_integrity(path: Path) -> tuple[bool, str]:
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
            messages = [str(row[0]) for row in rows]
            return messages == ["ok"], "; ".join(messages[:10]) or "no integrity result"
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return False, f"{type(exc).__name__}: {exc}"


def sqlite_snapshot(source: Path, destination: Path) -> None:
    src = sqlite3.connect(source, timeout=15)
    dst = sqlite3.connect(destination, timeout=15)
    try:
        src.execute("PRAGMA busy_timeout=15000")
        src.backup(dst, pages=256, sleep=0.05)
        dst.commit()
    finally:
        dst.close()
        src.close()
    ok, detail = sqlite_integrity(destination)
    if not ok:
        raise RuntimeError(f"SQLite backup integrity check failed for {source.name}: {detail}")


def _safe_relative_path(raw: str) -> Path:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        raise ValueError("Invalid backup path.")
    posix = PurePosixPath(raw)
    if posix.is_absolute() or posix.as_posix() != raw or any(part in ("", ".", "..") for part in posix.parts):
        raise ValueError("Backup contains an unsafe path.")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    for part in posix.parts:
        if ":" in part or part.endswith((".", " ")) or part.split(".", 1)[0].upper() in reserved:
            raise ValueError("Backup contains a Windows-reserved path.")
    return Path(*posix.parts)


def _iter_data_files(data_dir: Path):
    for path in sorted(data_dir.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not supported in data backups: {path}")
        if not path.is_file():
            continue
        if path.name.endswith(("-wal", "-shm")):
            # SQLite backup() includes committed WAL content in the snapshot.
            continue
        yield path


def create_backup(data_dir: Path = DEFAULT_DATA, output_dir: Path = DEFAULT_BACKUPS) -> Path:
    data_dir = Path(data_dir).resolve()
    output_dir = Path(output_dir).resolve()
    if not data_dir.is_dir():
        raise FileNotFoundError(f"BASTION data directory does not exist: {data_dir}")
    if output_dir == data_dir or data_dir in output_dir.parents:
        raise ValueError("Backup output must be outside the data directory.")

    files = list(_iter_data_files(data_dir))
    if not files:
        raise ValueError("The data directory is empty; nothing to back up.")
    if len(files) > MAX_ARCHIVE_FILES:
        raise ValueError("The data directory contains too many files for one backup.")
    oversized = [p.relative_to(data_dir).as_posix() for p in files if p.stat().st_size > MAX_SINGLE_FILE_BYTES]
    if oversized:
        raise ValueError(f"File exceeds backup size limit: {oversized[0]}")

    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    archive = output_dir / f"BASTION-backup-{stamp}.zip"
    counter = 1
    while archive.exists():
        archive = output_dir / f"BASTION-backup-{stamp}-{os.getpid()}-{counter}.zip"
        counter += 1
    partial = archive.with_suffix(".zip.partial")

    with tempfile.TemporaryDirectory(prefix="bastion-backup-") as temp_name:
        snapshot_root = Path(temp_name) / "data"
        snapshot_root.mkdir()
        manifest_files: list[dict[str, Any]] = []

        for source in files:
            relative = source.relative_to(data_dir)
            target = snapshot_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if is_sqlite_file(source):
                sqlite_snapshot(source, target)
                ok, detail = sqlite_integrity(target)
                if not ok:
                    raise RuntimeError(f"SQLite integrity failed: {relative}: {detail}")
                db_status = detail
            else:
                shutil.copy2(source, target)
                db_status = None
            manifest_files.append({
                "path": relative.as_posix(),
                "size": target.stat().st_size,
                "sha256": sha256_file(target),
                "sqlite_integrity": db_status,
            })

        manifest = {
            "format": "BASTION_BACKUP_V1",
            "created_at": utc_now(),
            "application": "BASTION Mini MVP",
            "source_version": _read_source_version(),
            "file_count": len(manifest_files),
            "files": manifest_files,
            "notes": [
                "Contains sensitive company databases, agent credentials and possibly TLS private keys.",
                "Checksums detect accidental corruption but do not authenticate the archive.",
            ],
        }
        (Path(temp_name) / MANIFEST_NAME).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        try:
            with zipfile.ZipFile(partial, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                zf.write(Path(temp_name) / MANIFEST_NAME, MANIFEST_NAME)
                for entry in manifest_files:
                    source = snapshot_root / _safe_relative_path(entry["path"])
                    zf.write(source, f"data/{entry['path']}")
            os.replace(partial, archive)
        finally:
            if partial.exists():
                partial.unlink()

    try:
        os.chmod(archive, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        # On Windows, effective access is governed by the containing folder ACL.
        pass
    return archive


def _read_source_version() -> str:
    try:
        source = (ROOT / "server.py").read_text(encoding="utf-8")
        for line in source.splitlines():
            if line.startswith("VERSION = "):
                return line.split("=", 1)[1].strip().strip("\"'")
    except OSError:
        pass
    return "unknown"


def _validate_archive(archive: Path) -> tuple[dict[str, Any], list[zipfile.ZipInfo]]:
    archive = Path(archive)
    if not archive.is_file():
        raise FileNotFoundError(f"Backup archive not found: {archive}")
    with zipfile.ZipFile(archive, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES + 1:
            raise ValueError("Backup contains too many files.")
        names = [item.filename for item in infos]
        if len(names) != len(set(names)):
            raise ValueError("Backup contains duplicate ZIP entries.")
        if zf.testzip() is not None:
            raise ValueError("ZIP CRC check failed; the archive is damaged.")
        total_size = 0
        for info in infos:
            if info.is_dir():
                continue
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                raise ValueError("Backup contains an oversized file.")
            total_size += info.file_size
            if total_size > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("Backup exceeds the maximum uncompressed size.")
            # Reject Unix symlink entries as well as unsafe paths.
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise ValueError("Backup contains a symbolic link.")
            if info.filename != MANIFEST_NAME:
                if not info.filename.startswith("data/"):
                    raise ValueError("Backup contains an unexpected root entry.")
                _safe_relative_path(info.filename[len("data/"):])
        if MANIFEST_NAME not in names:
            raise ValueError("Backup manifest is missing.")
        try:
            manifest = json.loads(zf.read(MANIFEST_NAME).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Backup manifest is invalid.") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != "BASTION_BACKUP_V1":
            raise ValueError("Unsupported backup format.")
        if zf.getinfo(MANIFEST_NAME).file_size > 4 * 1024 * 1024:
            raise ValueError("Backup manifest is too large.")
        entries = manifest.get("files")
        if not isinstance(entries, list) or not entries or len(entries) > MAX_ARCHIVE_FILES:
            raise ValueError("Backup manifest has an invalid file list.")
        if manifest.get("file_count") != len(entries):
            raise ValueError("Backup manifest file count is inconsistent.")
        expected_names = {MANIFEST_NAME}
        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Backup manifest entry is invalid.")
            relative = _safe_relative_path(entry.get("path"))
            key = relative.as_posix()
            if key in seen:
                raise ValueError("Backup manifest contains duplicate paths.")
            seen.add(key)
            if not isinstance(entry.get("size"), int) or entry["size"] < 0:
                raise ValueError("Backup manifest file size is invalid.")
            digest = entry.get("sha256")
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
                raise ValueError("Backup manifest checksum is invalid.")
            expected_names.add(f"data/{key}")
        if set(names) != expected_names:
            raise ValueError("Archive entries do not match the manifest.")
        return manifest, infos


def verify_backup(archive: Path) -> dict[str, Any]:
    archive = Path(archive)
    manifest, _ = _validate_archive(archive)
    with tempfile.TemporaryDirectory(prefix="bastion-verify-") as temp_name:
        root = Path(temp_name)
        with zipfile.ZipFile(archive, "r") as zf:
            for entry in manifest["files"]:
                relative = _safe_relative_path(entry["path"])
                target = root / "data" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(f"data/{relative.as_posix()}") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                if target.stat().st_size != entry["size"] or sha256_file(target) != entry["sha256"]:
                    raise ValueError(f"Checksum mismatch: {relative}")
                if is_sqlite_file(target):
                    ok, detail = sqlite_integrity(target)
                    if not ok:
                        raise ValueError(f"SQLite integrity failed for {relative}: {detail}")
    return {
        "ok": True,
        "created_at": manifest.get("created_at"),
        "source_version": manifest.get("source_version"),
        "file_count": manifest.get("file_count"),
        "archive": str(archive.resolve()),
    }


def restore_backup(
    archive: Path,
    data_dir: Path = DEFAULT_DATA,
    *,
    confirm: bool = False,
) -> tuple[Path, Path | None]:
    if not confirm:
        raise ValueError("Restore requires explicit confirmation. Use --yes after stopping BASTION.")
    archive = Path(archive).resolve()
    data_dir = Path(data_dir).resolve()
    verify_backup(archive)
    parent = data_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    staging = parent / f".{data_dir.name}.restore-{os.getpid()}"
    previous = parent / f"{data_dir.name}.pre-restore-{stamp}-{os.getpid()}"
    suffix = 1
    while previous.exists():
        previous = parent / f"{data_dir.name}.pre-restore-{stamp}-{os.getpid()}-{suffix}"
        suffix += 1
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    restored_data = staging / "data"
    restored_data.mkdir()

    try:
        manifest, _ = _validate_archive(archive)
        with zipfile.ZipFile(archive, "r") as zf:
            for entry in manifest["files"]:
                relative = _safe_relative_path(entry["path"])
                target = restored_data / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                size = 0
                with zf.open(f"data/{relative.as_posix()}") as src, target.open("wb") as dst:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        size += len(chunk)
                        digest.update(chunk)
                        dst.write(chunk)
                if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
                    raise ValueError(f"Checksum mismatch while restoring: {relative}")
        if data_dir.exists():
            os.replace(data_dir, previous)
        try:
            os.replace(restored_data, data_dir)
        except Exception:
            if previous.exists() and not data_dir.exists():
                os.replace(previous, data_dir)
            raise
        return data_dir, previous if previous.exists() else None
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def check_data(data_dir: Path = DEFAULT_DATA, *, check_lan: bool = False) -> dict[str, Any]:
    data_dir = Path(data_dir).resolve()
    if not data_dir.is_dir():
        return {"ok": False, "data_dir": str(data_dir), "errors": ["Data directory does not exist."], "databases": []}
    databases = []
    errors = []
    for path in sorted(data_dir.rglob("*")):
        if path.is_file() and is_sqlite_file(path):
            ok, detail = sqlite_integrity(path)
            databases.append({"path": path.relative_to(data_dir).as_posix(), "ok": ok, "detail": detail})
            if not ok:
                errors.append(f"SQLite integrity failed: {path.name}: {detail}")
    if not databases:
        errors.append("No SQLite databases found.")

    lan_config = data_dir / "lan-server.json"
    if check_lan and not lan_config.exists():
        errors.append("LAN server configuration is missing.")
    if check_lan and lan_config.exists():
        try:
            config = json.loads(lan_config.read_text(encoding="utf-8"))
            ip = config.get("ip")
            import ipaddress
            from network_transport import private_ipv4
            private_ipv4(ip)
            port = int(config.get("port", 0))
            if not 1024 <= port <= 65535:
                raise ValueError("LAN server port is outside the allowed range.")
            cert = data_dir / "tls" / "server.pem"
            key = data_dir / "tls" / "server-key.pem"
            ca = data_dir / "tls" / "agent-ca.pem"
            if not all(p.is_file() for p in (cert, key, ca)):
                raise ValueError("LAN TLS certificate files are incomplete.")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
            if not ca.read_text(encoding="ascii").startswith("-----BEGIN CERTIFICATE-----"):
                raise ValueError("Public CA certificate does not look like PEM.")
        except Exception as exc:
            errors.append(f"LAN configuration: {type(exc).__name__}: {exc}")

    return {"ok": not errors, "data_dir": str(data_dir), "databases": databases, "errors": errors}


def _print_check(result: dict[str, Any]) -> None:
    print("BASTION DATA DIAGNOSTICS")
    print("Data directory:", result["data_dir"])
    for database in result["databases"]:
        print(f"[{ 'PASS' if database['ok'] else 'FAIL' }] {database['path']}: {database['detail']}")
    for error in result["errors"]:
        print("[FAIL]", error)
    if result["ok"]:
        print("[PASS] Data integrity checks completed.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BASTION offline maintenance tools")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA, help="BASTION data directory")
    sub = parser.add_subparsers(dest="command", required=True)
    backup = sub.add_parser("backup", help="Create a verified full data backup")
    backup.add_argument("--output-dir", type=Path, default=DEFAULT_BACKUPS)
    verify = sub.add_parser("verify", help="Verify archive checksums and SQLite integrity")
    verify.add_argument("archive", type=Path)
    restore = sub.add_parser("restore", help="Restore a backup after stopping BASTION")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--yes", action="store_true", help="Confirm destructive restore")
    check = sub.add_parser("check", help="Check SQLite databases; add --lan to verify LAN TLS configuration")
    check.add_argument("--lan", action="store_true", help="Require and verify the configured LAN TLS certificate/key pair")
    args = parser.parse_args(argv)

    try:
        if args.command == "backup":
            archive = create_backup(args.data_dir, args.output_dir)
            result = verify_backup(archive)
            print("[PASS] Backup created and verified:", archive)
            print(f"Files: {result['file_count']} · Source version: {result['source_version']}")
            print("WARNING: archive contains sensitive credentials and TLS private keys; protect it.")
        elif args.command == "verify":
            result = verify_backup(args.archive)
            print("[PASS] Backup is readable; checksums and SQLite integrity are valid.")
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.command == "restore":
            if not args.yes:
                answer = input("This replaces the current data directory. Type RESTORE to continue: ").strip()
                if answer != "RESTORE":
                    print("Restore cancelled.")
                    return 2
                args.yes = True
            restored, previous = restore_backup(args.archive, args.data_dir, confirm=args.yes)
            print("[PASS] Backup restored to:", restored)
            if previous:
                print("Previous data retained at:", previous)
            print("Run 'maintenance.py check' before starting BASTION.")
        elif args.command == "check":
            result = check_data(args.data_dir, check_lan=args.lan)
            _print_check(result)
            return 0 if result["ok"] else 1
    except (OSError, ValueError, RuntimeError, sqlite3.Error, zipfile.BadZipFile) as exc:
        print(f"[FAIL] {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
