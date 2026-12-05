#!/usr/bin/env python3
"""Refresh the signed manifest from the latest official Antigravity builds.

CI helper.  It downloads the official CLI and Linux desktop archives, extracts
only the binaries that contain the gates, builds manifest entries, validates
patch/restore on temporary copies, merges the entries into the existing
manifest, and signs the result.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.dirname(os.path.abspath(__file__))
for path in (ROOT, TOOLS):
    if path not in sys.path:
        sys.path.insert(0, path)
import manager  # noqa: E402
import signatures as sigtool  # noqa: E402

CLI_MANIFEST_BASE = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests"
APP_DOWNLOAD_PAGE = "https://antigravity.google/download"
CLI_PLATFORMS = (
    ("linux", "x64", "linux_amd64"),
    ("linux", "arm64", "linux_arm64"),
    ("linux-musl", "x64", "linux_amd64_musl"),
    ("linux-musl", "arm64", "linux_arm64_musl"),
    ("macos", "x64", "darwin_amd64"),
    ("macos", "arm64", "darwin_arm64"),
    ("windows", "x64", "windows_amd64"),
    ("windows", "arm64", "windows_arm64"),
)


def _read_url(url, timeout=60):
    request = urllib.request.Request(url, headers={"User-Agent": "agy-manager signatures"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _download(url, dest, sha512=None):
    request = urllib.request.Request(url, headers={"User-Agent": "agy-manager signatures"})
    digest = hashlib.sha512()
    with urllib.request.urlopen(request, timeout=120) as response, open(dest, "wb") as out:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            out.write(chunk)
    if sha512 and digest.hexdigest() != sha512.lower():
        raise ValueError(f"SHA-512 mismatch for {url}")


def _extract_member(archive, predicate, dest):
    if archive.endswith(".tar.gz") or archive.endswith(".tgz") or archive.endswith(".tar"):
        with tarfile.open(archive, "r:*") as tar:
            for member in tar.getmembers():
                if member.isfile() and predicate(member.name):
                    source = tar.extractfile(member)
                    if source is None:
                        continue
                    with source, open(dest, "wb") as out:
                        shutil.copyfileobj(source, out)
                    return dest
    elif archive.endswith(".exe"):
        shutil.copy2(archive, dest)
        return dest
    raise ValueError(f"no supported binary found in {os.path.basename(archive)}")


def _sha256(path):
    return sigtool._sha256_file(path)


def _validate_entry(entry, binary):
    gate = manager._gate_from_signature_entry(entry)
    with tempfile.TemporaryDirectory(prefix="agy-signature-check-") as tmp:
        target = os.path.join(tmp, os.path.basename(binary))
        shutil.copy2(binary, target)
        original = _sha256(target)
        if not manager.gate_patch(target, gate, "Signature check", os.path.basename(target)):
            raise ValueError(f"patch validation failed for {entry['target']} {entry['platform']} {entry['arch']}")
        if manager.gate_status(target, gate)[0] != "patched":
            raise ValueError(f"patched-state validation failed for {entry['target']}")
        if not manager.restore_file(target, lambda path: manager.gate_status(path, gate)):
            raise ValueError(f"restore validation failed for {entry['target']}")
        if _sha256(target) != original:
            raise ValueError(f"restore changed bytes for {entry['target']}")


def _discover(binary, target, platform, version):
    entry = sigtool.discover_binary(binary, target, platform, version)
    _validate_entry(entry, binary)
    return entry


def _manifest_platform(platform):
    # musl and glibc builds share the same verified instruction layout and the
    # runtime cannot reliably tell them apart, so one Linux entry covers both.
    return "linux" if platform == "linux" or platform.startswith("linux-") else platform


def _cli_entries(tmp, platforms=None):
    entries, versions = [], {}
    selected = [item for item in CLI_PLATFORMS if not platforms or item[2] in platforms]
    for platform, arch, manifest_name in selected:
        try:
            manifest = json.loads(_read_url(f"{CLI_MANIFEST_BASE}/{manifest_name}.json"))
        except Exception as exc:
            print(f"skip CLI manifest {manifest_name}: {exc}", file=sys.stderr)
            continue
        version = manifest.get("version")
        url = manifest.get("url")
        if not isinstance(url, str) or not version:
            continue
        versions["cli"] = version
        suffix = ".tar.gz" if url.endswith(".tar.gz") else os.path.splitext(url)[1]
        archive = os.path.join(tmp, f"cli-{manifest_name}{suffix}")
        binary = os.path.join(tmp, f"agy-{manifest_name}")
        try:
            _download(url, archive, manifest.get("sha512"))
            _extract_member(archive, lambda name: os.path.basename(name) in ("agy", "antigravity"), binary)
            if not os.path.exists(binary):
                raise ValueError("agy was not extracted")
            entries.append(_discover(binary, "cli", _manifest_platform(platform), version))
            entries.append(_discover(binary, "extension", _manifest_platform(platform), version))
        except Exception as exc:
            print(f"skip CLI {manifest_name}: {exc}", file=sys.stderr)
        finally:
            for path in (archive, binary):
                try:
                    os.unlink(path)
                except OSError:
                    pass
    return entries, versions


def _app_entries(tmp, arches=None):
    entries, versions = [], {}
    try:
        page = _read_url(APP_DOWNLOAD_PAGE).decode("utf-8", "replace")
    except Exception as exc:
        print(f"skip desktop download page: {exc}", file=sys.stderr)
        return entries, versions
    urls = set(re.findall(
        r"https://storage\.googleapis\.com/antigravity-public/antigravity-hub/"
        r"[^\"\s<>]+/linux-(?:x64|arm)/Antigravity\.tar\.gz", page))
    for url in sorted(urls):
        match = re.search(r"/antigravity-hub/([^/]+)/linux-(x64|arm)/", url)
        if not match:
            continue
        version, arch_name = match.group(1), match.group(2)
        arch = "x64" if arch_name == "x64" else "arm64"
        if arches and arch not in arches:
            continue
        archive = os.path.join(tmp, f"app-{arch}.tar.gz")
        binary = os.path.join(tmp, f"language_server-{arch}")
        try:
            _download(url, archive)
            _extract_member(
                archive,
                lambda name: name.endswith("resources/bin/language_server"),
                binary)
            if not os.path.exists(binary):
                raise ValueError("language_server was not extracted")
            entries.append(_discover(binary, "manager", "linux", version))
            versions["app"] = version
        except Exception as exc:
            print(f"skip desktop linux-{arch}: {exc}", file=sys.stderr)
        finally:
            for path in (archive, binary):
                try:
                    os.unlink(path)
                except OSError:
                    pass
    return entries, versions


def _merge(existing, new_entries, versions):
    def normalize(entry):
        entry = dict(entry)
        entry["platform"] = _manifest_platform(entry.get("platform", "any"))
        return entry

    entries_by_key = {}
    replaced = set()
    if existing:
        for entry in existing.get("entries", []):
            entry = normalize(entry)
            entries_by_key[(entry["target"], entry["platform"], entry["arch"])] = entry
    for entry in new_entries:
        entry = normalize(entry)
        key = (entry["target"], entry["platform"], entry["arch"])
        if key in replaced:
            continue
        entries_by_key[key] = entry
        replaced.add(key)
    entries = list(entries_by_key.values())
    merged_versions = dict(existing.get("versions", {}) if existing else {})
    merged_versions.update(versions)
    return {
        "schema": manager.SIGNATURES_SCHEMA,
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "versions": merged_versions,
        "entries": entries,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Refresh signatures.json from official Antigravity builds")
    ap.add_argument("--key", help="PEM private key used to sign the manifest")
    ap.add_argument("--out", default=os.path.join(ROOT, "signatures.json"))
    ap.add_argument("--unsigned-out", help="also write the unsigned payload for review")
    ap.add_argument("--no-cli", action="store_true", help="skip CLI downloads")
    ap.add_argument("--no-app", action="store_true", help="skip desktop downloads")
    ap.add_argument("--cli-platform", action="append",
                    choices=[item[2] for item in CLI_PLATFORMS],
                    help="limit CLI refresh to one or more platform manifests")
    ap.add_argument("--app-arch", action="append", choices=("x64", "arm64"),
                    help="limit desktop refresh to one or more architectures")
    args = ap.parse_args(argv)

    existing = None
    if os.path.exists(args.out):
        try:
            with open(args.out, "rb") as f:
                existing = manager.decode_signature_manifest(f.read())
        except Exception as exc:
            print(f"existing manifest ignored: {exc}", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="agy-refresh-") as tmp:
        if args.no_cli:
            cli_entries, cli_versions = [], {}
        else:
            cli_entries, cli_versions = _cli_entries(tmp, args.cli_platform)
        if args.no_app:
            app_entries, app_versions = [], {}
        else:
            app_entries, app_versions = _app_entries(tmp, args.app_arch)

    entries = app_entries + cli_entries
    if not entries:
        raise SystemExit("no signatures were generated")
    versions = dict(app_versions)
    versions.update(cli_versions)
    manifest = _merge(existing, entries, versions)
    if args.unsigned_out:
        sigtool._write_json(args.unsigned_out, manifest)
    if not args.key:
        sigtool._write_json(args.out, manifest)
        print(f"wrote {len(entries)} unsigned entries to {args.out}; add --key to sign")
        return 0
    signed = sigtool.sign_manifest(manifest, args.key)
    sigtool._write_json(args.out, signed)
    print(f"wrote signed manifest with {len(signed['entries'])} entries ({len(entries)} refreshed) to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
