#!/usr/bin/env python3
"""Build, sign, and verify agy-manager signature manifests.

This is a development/CI helper, not part of the runtime.  It imports
manager.py so the generator, the signer, and the patcher share one schema and
one canonical JSON encoding.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
import manager  # noqa: E402


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _exact(data):
    return b"".join(b"\\x%02x" % byte for byte in data)


def _regex_with_wildcards(data, spans):
    parts, pos = [], 0
    for start, end in spans:
        if start < pos or end < start or end > len(data):
            raise ValueError("invalid wildcard span")
        parts.append(_exact(data[pos:start]))
        parts.append(b"." * (end - start))
        pos = end
    parts.append(_exact(data[pos:]))
    return b"".join(parts)


def _gate_specs(target, arch):
    gates = {
        "cli": manager.CLI_GATE,
        "manager": manager.MANAGER_GATE,
        "extension": manager.EXTENSION_GATE,
    }[target]
    return [gate for gate in gates.gates if gate.arch == arch]


def _entry_from_gate(gate, target, platform, version=None):
    entry = {
        "target": target,
        "platform": platform,
        "arch": gate.arch,
        "desc": gate.desc,
        "offset": gate.offset,
        "sig": _b64(gate.sig.pattern),
        "patched": _b64(gate.patched.pattern),
        "fix": _b64(gate.fix),
    }
    if gate.accept is manager._cli_arm64_context:
        entry["accept"] = "cli_arm64_context"
    if version:
        entry["version"] = version
    return entry


def _manager_tokens_end(data, pos, end):
    count = 0
    while pos < end:
        if (data[pos:pos + 5] == b"\x48\x8b\x54\x24" and pos + 9 <= end and
                data[pos + 5:pos + 8] == b"\x48\x89\x50"):
            pos += 9
            count += 1
            continue
        if (data[pos:pos + 5] == b"\x48\x8b\x94\x24" and pos + 12 <= end and
                data[pos + 8:pos + 11] == b"\x48\x89\x50"):
            pos += 12
            count += 1
            continue
        break
    return pos if count else None


def _discover_manager_x64(data, ranges):
    core = re.compile(rb"\x80\x78\x08\x00\x74.", re.S)
    candidates = []
    for start, end in ranges:
        pos = start
        while True:
            match = core.search(data, pos, end)
            if not match:
                break
            token_end = _manager_tokens_end(data, match.end(), end)
            if token_end is not None:
                candidates.append((match.start(), token_end))
            pos = match.end()
    if len(candidates) != 1:
        raise ValueError(f"manager x64 discovery found {len(candidates)} candidates")
    start, end = candidates[0]
    fix = b"\xc6\x40\x08\x01\x90\x90"
    sig = _regex_with_wildcards(bytes(data[start:end]), [(5, 6)])
    patched = _regex_with_wildcards(fix + bytes(data[start + 6:end]), [])
    gate = manager.Gate(sig, patched, fix, desc="hasValidAuth=true", arch="x64")
    return gate


def _discover_cli_x64(data, ranges):
    pattern = re.compile(
        rb"\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85...."
        rb"\x48\x89\xc8\x90\xe8...."
        rb"\x48\x89\x84\x24....\x48\x89\x9c\x24....\x48\x89\x8c\x24....", re.S)
    candidates = []
    for start, end in ranges:
        pos = start
        while True:
            match = pattern.search(data, pos, end)
            if not match:
                break
            candidates.append((match.start(), match.end()))
            pos = match.end()
    if len(candidates) != 1:
        raise ValueError(f"CLI x64 discovery found {len(candidates)} candidates")
    start, end = candidates[0]
    fix = b"\x48\x85\xc9\x90"
    exact = bytes(data[start:end])
    spans = [(5, 9), (15, 19), (24, 28)]
    sig = _regex_with_wildcards(exact, spans)
    patched_bytes = exact[:9] + fix + exact[13:]
    patched = _regex_with_wildcards(patched_bytes, spans)
    gate = manager.Gate(sig, patched, fix, offset=9,
                        desc="eligibility screen off (x64)", arch="x64")
    return gate


def _discover_gate(target, arch, data, ranges):
    if target == "manager" and arch == "x64":
        return _discover_manager_x64(data, ranges)
    if target == "cli" and arch == "x64":
        return _discover_cli_x64(data, ranges)
    raise ValueError(f"no structural discovery for {target} {arch}; "
                     "update the built-in gate manually and rerun")


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def discover_binary(path, target, platform, version=None):
    ranges, arch = manager.executable_info(path)
    with manager.mapped(path) as data:
        matches = []
        for gate in _gate_specs(target, arch):
            try:
                kind, _, _ = gate.resolve(data, ranges, arch)
            except (manager.SignatureNotFound, manager.SignatureAmbiguous):
                continue
            matches.append((kind, gate))
        if len(matches) > 1:
            raise ValueError(f"{path}: multiple built-in {target} gates matched")
        if matches:
            kind, gate = matches[0]
            if kind != "unpatched":
                raise ValueError(f"{path}: expected a pristine binary, found {kind}")
        else:
            gate = _discover_gate(target, arch, data, ranges)
            kind, _, _ = gate.resolve(data, ranges, arch)
            if kind != "unpatched":
                raise ValueError(f"{path}: discovered gate matched {kind}, expected unpatched")
        entry = _entry_from_gate(gate, target, platform, version)
    entry["sha256"] = _sha256_file(path)
    return entry


def build_manifest(binaries, versions=None, platform=None):
    platform = platform or ("windows" if os.name == "nt" else
                            "macos" if sys.platform == "darwin" else "linux")
    entries = []
    for target, path, version in binaries:
        entries.append(discover_binary(path, target, platform, version))
    return {
        "schema": manager.SIGNATURES_SCHEMA,
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "versions": versions or {},
        "entries": entries,
    }


def _sign_bytes(payload, key_path):
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf-8", "replace").strip())
        return result.stdout
    with open(key_path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    return key.sign(payload, padding.PKCS1v15(), hashes.SHA256())


def sign_manifest(manifest, key_path):
    unsigned = manager.signature_payload(manifest)
    signature = _sign_bytes(manager._signature_payload_bytes(unsigned), key_path)
    signed = dict(unsigned)
    signed["signature"] = _b64(signature)
    manager.decode_signature_manifest(json.dumps(signed).encode("utf-8"))
    return signed


def _load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _write_json(path, value):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, staged = tempfile.mkstemp(prefix=".signatures-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(staged, path)
    except Exception:
        try:
            os.unlink(staged)
        except OSError:
            pass
        raise


def cmd_build(args):
    binaries = []
    for target in ("cli", "manager", "extension"):
        path = getattr(args, target)
        if path:
            version = getattr(args, f"version_{target}", None)
            binaries.append((target, path, version))
    if not binaries:
        raise SystemExit("build needs at least one of --cli/--manager/--extension")
    versions = {}
    if args.version_app:
        versions["app"] = args.version_app
    if args.version_cli:
        versions["cli"] = args.version_cli
    manifest = build_manifest(binaries, versions, args.platform)
    _write_json(args.out, manifest)
    print(f"wrote {len(manifest['entries'])} unsigned entries to {args.out}")
    return 0


def cmd_sign(args):
    manifest = _load_json(args.input)
    signed = sign_manifest(manifest, args.key)
    _write_json(args.out, signed)
    print(f"wrote signed manifest with {len(signed['entries'])} entries to {args.out}")
    return 0


def cmd_verify(args):
    with open(args.manifest, "rb") as f:
        manifest = manager.decode_signature_manifest(f.read())
    print(f"verified {len(manifest['entries'])} entries "
          f"generated {manifest['generated']}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build, sign, or verify agy-manager signature manifests")
    sub = ap.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="extract gates from pristine binaries")
    build.add_argument("--cli", help="pristine agy binary")
    build.add_argument("--manager", help="pristine language_server binary")
    build.add_argument("--extension", help="pristine agy --hub binary")
    build.add_argument("--platform", choices=("linux", "windows", "macos", "any"))
    build.add_argument("--version-app")
    build.add_argument("--version-cli")
    build.add_argument("--version-manager")
    build.add_argument("--version-extension")
    build.add_argument("--out", required=True)
    build.set_defaults(func=cmd_build)

    sign = sub.add_parser("sign", help="sign an unsigned manifest")
    sign.add_argument("input")
    sign.add_argument("--key", required=True, help="PEM private key")
    sign.add_argument("--out", required=True)
    sign.set_defaults(func=cmd_sign)

    verify = sub.add_parser("verify", help="verify a signed manifest")
    verify.add_argument("manifest")
    verify.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
