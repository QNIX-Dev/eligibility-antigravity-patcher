#!/usr/bin/env python3
"""Patch Antigravity eligibility gates and manage login profiles."""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import errno
import functools
import glob
import hashlib
import json
import math
import mmap
import os
import plistlib
import re
import shlex
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterator, NamedTuple, Sequence
from xml.parsers.expat import ExpatError

try:
    import winreg
except ImportError:
    winreg = None

# =============================================================================
# Constants & Console Output
# =============================================================================

BAK = ".agybak"
MAC_SIGNATURE_BAK = ".agysignbak"
MAC_DISABLE_LIBRARY_VALIDATION = "com.apple.security.cs.disable-library-validation"
HOMEBREW_WRAPPER_STATUS = "Homebrew wrapper"
SHELL_WRAPPER_STATUS = "shell wrapper"
PATCH_STATUS_NOTE = (
    "Patch status reflects local file signatures only; "
    "app startup, account access and quotas are not checked."
)
TARGETS = ("cli", "app", "ide", "extension")

_IO_CHUNK_SIZE = 1024 * 1024
_WIN_ERROR_SHARING_VIOLATION = 32
_WIN_ERROR_LOCK_VIOLATION = 33

# Binary executable format constants (PE, ELF, Mach-O)
_PE_SCN_MEM_EXECUTE = 0x20000000
_ELF_PT_LOAD = 1
_ELF_PF_X = 1
_ELF_SHT_RELA = 4
_ELF_SHT_ANDROID_RELA = 0x60000002
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_S_ATTR_PURE_INSTRUCTIONS = 0x80000000
_MACHO_S_ATTR_SOME_INSTRUCTIONS = 0x00000400

_MACHO_64_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
_MACHO_32_MAGICS = (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce")
_MACHO_FAT_HEADERS: dict[bytes, tuple[str, bool]] = {
    b"\xca\xfe\xba\xbe": (">", False),
    b"\xbe\xba\xfe\xca": ("<", False),
    b"\xca\xfe\xba\xbf": (">", True),
    b"\xbf\xba\xfe\xca": ("<", True),
}
_MACHO_EXECUTABLE_MAGICS = _MACHO_64_MAGICS + tuple(_MACHO_FAT_HEADERS)
_MACHO_ALL_MAGICS = _MACHO_64_MAGICS + _MACHO_32_MAGICS + tuple(_MACHO_FAT_HEADERS)

_MACHINE_ARCH_MAP: dict[int, str] = {
    0x8664: "x64",        # PE IMAGE_FILE_MACHINE_AMD64
    0xAA64: "arm64",      # PE IMAGE_FILE_MACHINE_ARM64
    0x3E: "x64",          # ELF EM_X86_64
    0xB7: "arm64",        # ELF EM_AARCH64
    0x01000007: "x64",    # Mach-O CPU_TYPE_X86_64
    0x0100000C: "arm64",  # Mach-O CPU_TYPE_ARM64
}

RangeList = tuple[tuple[int, int], ...]
StatusFunc = Callable[[str], str]


def _say(tag: str, message: str) -> None:
    print(f"  [{tag}] {message}")


def ok(message: str) -> None:
    _say("ok", message)


def info(message: str) -> None:
    _say("..", message)


def warn(message: str) -> None:
    _say("!!", message)


def _patch_success(app: str, change: str, offset: int) -> None:
    ok(f"{app} patched ({change} @ file 0x{offset:x})")


def _bin(name: str) -> str:
    return name + (".exe" if os.name == "nt" else "")


def _fsync_file(file_obj: Any) -> None:
    file_obj.flush()
    os.fsync(file_obj.fileno())


# =============================================================================
# File Safety, Backups & Atomic Replacement
# =============================================================================

def _mac_write_permission_hint(path: str, error: OSError) -> bool:
    if (
        sys.platform == "darwin"
        and error.errno == errno.EPERM
        and _mac_app_bundle(path)
    ):
        warn("macOS blocked modification of an app bundle; App Management permission may be required")
        info(
            "open System Settings > Privacy & Security > App Management and enable the app running "
            "this command (your terminal app, or your editor when using its integrated terminal)"
        )
        info("quit and reopen that terminal/editor, then retry; sudo does not grant macOS privacy permissions")
        return True
    return False


def is_locked(path: str, app: str | None = None) -> bool:
    """Check write access, optionally reporting why the file cannot be opened."""
    try:
        with open(path, "r+b"):
            return False
    except OSError as exc:
        # macOS can deny opening a signed executable for in-place writes even
        # when its owner can replace it. Probe the directory without touching it.
        if sys.platform == "darwin" and exc.errno == errno.EPERM:
            actual = os.path.realpath(path)
            target_dir = os.path.dirname(actual)
            try:
                fd, probe = tempfile.mkstemp(prefix=".agy-write-", dir=target_dir)
                os.close(fd)
                os.unlink(probe)
                return False
            except OSError as probe_error:
                if app:
                    warn(f"cannot create a temporary replacement in {target_dir}: {probe_error}")
        if app:
            winerror = getattr(exc, "winerror", None)
            if exc.errno == errno.ETXTBSY or winerror in (
                _WIN_ERROR_SHARING_VIOLATION,
                _WIN_ERROR_LOCK_VIOLATION,
            ):
                warn(f"{os.path.basename(path)} is in use — close {app} and its background processes first")
            elif exc.errno in (errno.EACCES, errno.EPERM):
                if not _mac_write_permission_hint(path, exc):
                    warn(f"permission denied writing {path} — use an account with write access to the installation")
                    info("check file permissions and directory permissions for the backup")
            else:
                warn(f"cannot open {path} for writing")
            warn(f"system error: {exc}")
        return True


def _files_equal(first: str, second: str) -> bool:
    """Compare two files byte-for-byte, ignoring mtime/size shortcuts."""
    with open(first, "rb") as file_a, open(second, "rb") as file_b:
        while True:
            chunk = file_a.read(_IO_CHUNK_SIZE)
            if chunk != file_b.read(_IO_CHUNK_SIZE):
                return False
            if not chunk:
                return True


def _unique_binary_gates() -> tuple[MultiGate, ...]:
    seen: set[tuple[Any, ...]] = set()
    unique: list[MultiGate] = []
    for gate in (CLI_GATE, APP_GATE, EXTENSION_GATE, UNIFIED_LOGIN_GATE, CLI_UNIFIED_LOGIN_GATE):
        key = gate.gates
        if key not in seen:
            seen.add(key)
            unique.append(gate)
    return tuple(unique)


def _has_any_binary_patch(path: str) -> bool:
    try:
        if _wrapper_status(path):
            return False
        ranges, arch = executable_info(path)
        with mapped(path) as data:
            pcln_cache: dict[str, _GoPclntab | None] = {}
            for gate in _unique_binary_gates():
                try:
                    if gate.resolve(data, ranges, arch, pcln_cache=pcln_cache)[0] == "patched":
                        return True
                except SignatureNotFound:
                    continue
        return False
    except (LookupError, OSError, ValueError):
        return False


def _same_span(
    first: bytes | mmap.mmap, second: bytes | mmap.mmap, start: int, end: int
) -> bool:
    while start < end:
        stop = min(start + _IO_CHUNK_SIZE, end)
        if first[start:stop] != second[start:stop]:
            return False
        start = stop
    return True


def _mac_matches_resigned_backup(
    path: str, saved: bytes | mmap.mmap, replacements: Sequence[tuple[int, bytes]]
) -> bool:
    """Reproduce the signed result privately, without ignoring any Mach-O bytes."""
    with tempfile.TemporaryDirectory(prefix="agy-verify-") as temp:
        expected = os.path.join(temp, "expected")
        with open(expected, "xb") as output:
            output.write(saved)
        _mac_codesign_verify(expected)
        with open(expected, "r+b") as output:
            for offset, fix in replacements:
                output.seek(offset)
                output.write(fix)
            _fsync_file(output)
        _mac_codesign(expected)
        return _files_equal(expected, path)


def _binary_backup_matches(path: str, bak: str) -> bool:
    """Recognize a pristine backup plus only our known binary replacements."""
    replacements: list[tuple[int, bytes]] = []
    try:
        ranges, arch = executable_info(bak)
        current_ranges, current_arch = executable_info(path)
        if arch != current_arch or ranges != current_ranges:
            return False
        with mapped(bak) as saved, mapped(path) as current:
            can_resign = sys.platform == "darwin" and saved[:4] in _MACHO_EXECUTABLE_MAGICS
            if len(saved) != len(current) and not can_resign:
                return False
            saved_cache: dict[str, _GoPclntab | None] = {}
            current_cache: dict[str, _GoPclntab | None] = {}
            for gate in _unique_binary_gates():
                try:
                    state, offset, matched_gate = gate.resolve(
                        saved, ranges, arch, pcln_cache=saved_cache
                    )
                except SignatureNotFound:
                    continue
                if state != "unpatched":
                    return False
                current_state, current_offset, current_gate = gate.resolve(
                    current, current_ranges, current_arch, pcln_cache=current_cache
                )
                if current_offset != offset or current_gate != matched_gate:
                    return False
                if current_state == "patched":
                    replacements.extend(_spec_edits(offset, matched_gate))
            if not replacements:
                return False
            pos = 0
            identical = len(saved) == len(current)
            for offset, fix in sorted(replacements):
                end = offset + len(fix)
                if offset < pos or end > len(saved) or current[offset:end] != fix:
                    return False
                identical = identical and _same_span(saved, current, pos, offset)
                pos = end
            if identical and _same_span(saved, current, pos, len(saved)):
                return True
            # codesign can resize __LINKEDIT and rewrite the load commands.
            return can_resign and _mac_matches_resigned_backup(path, saved, replacements)
    except (LookupError, OSError, ValueError):
        return False


def make_backup(path: str, binary: bool = False) -> str:
    """Create or refresh a verified clean backup alongside the target file."""
    bak = path + BAK
    bak_name = os.path.basename(bak)
    if os.path.exists(bak):
        if _files_equal(path, bak):
            if not binary or not _has_any_binary_patch(bak):
                info(f"backup ok -> {bak_name}")
                return bak
            raise OSError(
                "backup already contains a binary patch; "
                "restore a pristine original before applying another target"
            )
        if binary and _binary_backup_matches(path, bak):
            info(f"backup ok -> {bak_name}")
            return bak
    if binary and _has_any_binary_patch(path):
        raise OSError(
            "cannot verify a pristine backup for the existing binary patch; "
            "restore the original before applying another target"
        )
    if os.path.exists(bak):
        info(f"backup refreshed -> {bak_name}")
    else:
        info(f"backup -> {bak_name}")
    shutil.copy2(path, bak)
    if not _files_equal(path, bak):
        raise OSError("backup verification failed")
    return bak


@contextlib.contextmanager
def _mac_staged_binary(path: str) -> Iterator[str]:
    """Create a private sibling inode; leave the installed binary untouched."""
    fd, staged = tempfile.mkstemp(prefix=".agy-write-", dir=os.path.dirname(path))
    os.close(fd)
    try:
        yield staged
    finally:
        if os.path.exists(staged):
            os.unlink(staged)


def _copy_binary(src: str, dst: str) -> None:
    if sys.platform != "darwin":
        shutil.copy2(src, dst)
        return
    dst = os.path.realpath(dst)
    with _mac_staged_binary(dst) as staged:
        shutil.copy2(src, staged)
        if not _files_equal(src, staged):
            raise OSError("replacement copy verification failed")
        with open(staged, "r+b") as staged_file:
            _fsync_file(staged_file)
        os.replace(staged, dst)


def restore_file(path: str, status: StatusFunc | None = None) -> bool:
    if sys.platform == "darwin":
        path = os.path.realpath(path)
    backup_path = path + BAK
    if not os.path.exists(backup_path):
        warn(f"no backup for {os.path.basename(path)} (nothing to restore)")
        return False
    if sys.platform == "darwin":
        app = _mac_app_bundle(path)
        if app and os.path.basename(path) == "language_server" and _mac_is_isolated_profile(app):
            try:
                _desktop_namespace_credentials(backup_path, os.path.dirname(app), check_only=True)
            except (OSError, ValueError, LookupError) as exc:
                warn(f"backup would break profile credential isolation — refusing to restore: {exc}")
                return False
    if is_locked(path, "the app"):
        return False
    if status:
        try:
            if status(backup_path) != "unpatched":
                warn("backup is not a recognized clean build — refusing to restore")
                return False
        except Exception as exc:
            warn(f"couldn't validate backup: {exc}")
            return False
    _copy_binary(backup_path, path)
    if status and status(path) != "unpatched":
        warn("restore verification failed")
        return False
    ok(f"restored {os.path.basename(path)}")
    return True


def rmtree_quiet(path: str) -> None:
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


@contextlib.contextmanager
def mapped(path: str) -> Iterator[bytes | mmap.mmap]:
    """Yield scan data without mapping signed file pages on macOS."""
    with open(path, "rb") as file_obj:
        with _scan_data(file_obj) as data:
            yield data


@contextlib.contextmanager
def _scan_data(file_obj: Any) -> Iterator[bytes | mmap.mmap]:
    # Reading a modified signed Mach-O through mmap can cause an uncatchable
    # CODESIGNING SIGKILL on macOS, including during post-write verification.
    if sys.platform == "darwin":
        file_obj.seek(0)
        yield file_obj.read()
        return
    if os.fstat(file_obj.fileno()).st_size == 0:
        yield b""
        return
    mm = mmap.mmap(file_obj.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        yield mm
    finally:
        mm.close()


# =============================================================================
# Executable Format Parsers (PE / ELF / Mach-O)
# =============================================================================

def _read_exact(file_obj: Any, offset: int, size: int) -> bytes:
    file_obj.seek(offset)
    data = file_obj.read(size)
    if len(data) != size:
        raise ValueError("truncated executable header")
    return data


def _normalized_ranges(ranges: Sequence[tuple[int, int]], file_size: int) -> RangeList:
    clamped = [
        (max(0, start), min(file_size, end))
        for start, end in ranges
        if max(0, start) < min(file_size, end)
    ]
    merged: list[tuple[int, int]] = []
    for start, end in sorted(clamped):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _machine_arch(machine: int) -> str | None:
    return _MACHINE_ARCH_MAP.get(machine)


def _pe_executable_info(file_obj: Any, file_size: int) -> tuple[RangeList, str | None]:
    pe_offset = struct.unpack("<I", _read_exact(file_obj, 0x3C, 4))[0]
    if _read_exact(file_obj, pe_offset, 4) != b"PE\0\0":
        raise ValueError("invalid PE signature")
    coff = _read_exact(file_obj, pe_offset + 4, 20)
    arch = _machine_arch(struct.unpack_from("<H", coff, 0)[0])
    section_count = struct.unpack_from("<H", coff, 2)[0]
    optional_size = struct.unpack_from("<H", coff, 16)[0]
    section_table = pe_offset + 24 + optional_size
    ranges: list[tuple[int, int]] = []
    for index in range(section_count):
        section = _read_exact(file_obj, section_table + index * 40, 40)
        raw_size, raw_offset = struct.unpack_from("<II", section, 16)
        characteristics = struct.unpack_from("<I", section, 36)[0]
        if characteristics & _PE_SCN_MEM_EXECUTE:
            ranges.append((raw_offset, raw_offset + raw_size))
    return _normalized_ranges(ranges, file_size), arch


def _elf_executable_info(file_obj: Any, file_size: int) -> tuple[RangeList, str | None]:
    ident = _read_exact(file_obj, 0, 16)
    elf_class, data_order = ident[4], ident[5]
    endian = "<" if data_order == 1 else ">" if data_order == 2 else None
    if endian is None:
        raise ValueError("unknown ELF byte order")
    machine = struct.unpack(endian + "H", _read_exact(file_obj, 18, 2))[0]
    if elf_class == 2:
        header = _read_exact(file_obj, 0, 64)
        phoff = struct.unpack_from(endian + "Q", header, 32)[0]
        phentsize, phnum = struct.unpack_from(endian + "HH", header, 54)
        layout = (0, 4, 8, 32, "I", "I", "Q", "Q")
    elif elf_class == 1:
        header = _read_exact(file_obj, 0, 52)
        phoff = struct.unpack_from(endian + "I", header, 28)[0]
        phentsize, phnum = struct.unpack_from(endian + "HH", header, 42)
        layout = (0, 24, 4, 16, "I", "I", "I", "I")
    else:
        raise ValueError("unknown ELF class")
    type_off, flags_off, file_off, size_off, type_fmt, flags_fmt, off_fmt, size_fmt = layout
    ranges: list[tuple[int, int]] = []
    for index in range(phnum):
        entry = _read_exact(file_obj, phoff + index * phentsize, phentsize)
        p_type = struct.unpack_from(endian + type_fmt, entry, type_off)[0]
        flags = struct.unpack_from(endian + flags_fmt, entry, flags_off)[0]
        offset = struct.unpack_from(endian + off_fmt, entry, file_off)[0]
        size = struct.unpack_from(endian + size_fmt, entry, size_off)[0]
        if p_type == _ELF_PT_LOAD and flags & _ELF_PF_X:
            ranges.append((offset, offset + size))
    return _normalized_ranges(ranges, file_size), _machine_arch(machine)


def _macho_slice_info(
    file_obj: Any, file_size: int, base: int, slice_size: int
) -> tuple[RangeList, str | None]:
    magic = _read_exact(file_obj, base, 4)
    if magic == _MACHO_64_MAGICS[0]:
        endian = "<"
    elif magic == _MACHO_64_MAGICS[1]:
        endian = ">"
    else:
        raise ValueError("unsupported Mach-O slice")
    header = _read_exact(file_obj, base, 32)
    arch = _machine_arch(struct.unpack_from(endian + "I", header, 4)[0])
    command_count = struct.unpack_from(endian + "I", header, 16)[0]
    pos = base + 32
    ranges: list[tuple[int, int]] = []
    for _ in range(command_count):
        command_header = _read_exact(file_obj, pos, 8)
        command, command_size = struct.unpack(endian + "II", command_header)
        if command_size < 8 or pos + command_size > base + slice_size:
            raise ValueError("invalid Mach-O load command")
        if command == _MACHO_LC_SEGMENT_64:
            segment = _read_exact(file_obj, pos, command_size)
            section_count = struct.unpack_from(endian + "I", segment, 64)[0]
            if 72 + section_count * 80 > command_size:
                raise ValueError("invalid Mach-O section table")
            section_pos = 72
            for _ in range(section_count):
                section = segment[section_pos:section_pos + 80]
                section_name = section[:16].split(b"\0", 1)[0]
                segment_name = section[16:32].split(b"\0", 1)[0]
                size = struct.unpack_from(endian + "Q", section, 40)[0]
                offset = struct.unpack_from(endian + "I", section, 48)[0]
                flags = struct.unpack_from(endian + "I", section, 64)[0]
                is_code = (
                    (segment_name, section_name) == (b"__TEXT", b"__text")
                    or bool(flags & (_MACHO_S_ATTR_PURE_INSTRUCTIONS | _MACHO_S_ATTR_SOME_INSTRUCTIONS))
                )
                if is_code:
                    ranges.append((base + offset, base + offset + size))
                section_pos += 80
        pos += command_size
    return _normalized_ranges(ranges, file_size), arch


def _macho_executable_info(file_obj: Any, file_size: int) -> tuple[RangeList, str | None]:
    magic = _read_exact(file_obj, 0, 4)
    if magic in _MACHO_64_MAGICS:
        return _macho_slice_info(file_obj, file_size, 0, file_size)
    fat = _MACHO_FAT_HEADERS.get(magic)
    if not fat:
        raise ValueError("unsupported Mach-O header")
    endian, is_64 = fat
    count = struct.unpack(endian + "I", _read_exact(file_obj, 4, 4))[0]
    entry_size = 32 if is_64 else 20
    ranges: list[tuple[int, int]] = []
    arches: list[str | None] = []
    for index in range(count):
        entry = _read_exact(file_obj, 8 + index * entry_size, entry_size)
        offset_fmt = endian + ("QQ" if is_64 else "II")
        offset, size = struct.unpack_from(offset_fmt, entry, 8)
        slice_ranges, arch = _macho_slice_info(file_obj, file_size, offset, size)
        ranges.extend(slice_ranges)
        arches.append(arch)
    known_arch = (
        arches[0]
        if arches and arches[0] and all(a == arches[0] for a in arches)
        else None
    )
    return _normalized_ranges(ranges, file_size), known_arch


def executable_info(path: str) -> tuple[RangeList, str | None]:
    """Return executable file ranges and architecture for PE, ELF, or Mach-O."""
    with open(path, "rb") as file_obj:
        file_size = os.fstat(file_obj.fileno()).st_size
        magic = _read_exact(file_obj, 0, min(4, file_size))
        if magic[:2] == b"MZ":
            ranges, arch = _pe_executable_info(file_obj, file_size)
        elif magic == b"\x7fELF":
            ranges, arch = _elf_executable_info(file_obj, file_size)
        elif magic in _MACHO_EXECUTABLE_MAGICS:
            ranges, arch = _macho_executable_info(file_obj, file_size)
        elif magic[:2] == b"#!":
            raise ValueError("file is a script wrapper, not a binary executable")
        else:
            raise ValueError("unsupported executable format (expected PE, ELF, or Mach-O)")
    if not ranges:
        raise ValueError("no executable code ranges found")
    return ranges, arch


# =============================================================================
# Installation Discovery
# =============================================================================

@functools.lru_cache(maxsize=1)
def _reg_install_dirs() -> list[str]:
    dirs: list[str] = []
    if not winreg:
        return dirs
    registry_paths = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for hive, subkey_path in registry_paths:
        try:
            with winreg.OpenKey(hive, subkey_path) as key:
                try:
                    count = winreg.QueryInfoKey(key)[0]
                except OSError:
                    count = 0
                for index in range(count):
                    try:
                        with winreg.OpenKey(key, winreg.EnumKey(key, index)) as subkey:
                            display_name = str(winreg.QueryValueEx(subkey, "DisplayName")[0]).lower()
                            if "antigravity" in display_name:
                                install_location = winreg.QueryValueEx(subkey, "InstallLocation")[0]
                                if install_location:
                                    dirs.append(install_location)
                    except OSError:
                        continue
        except OSError:
            continue
    return dirs


@functools.lru_cache(maxsize=1)
def _roots() -> list[str]:
    candidates: list[str] = []
    env_vars = (
        "LOCALAPPDATA",
        "ProgramW6432",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "ProgramData",
        "APPDATA",
    )
    for var in env_vars:
        base = os.environ.get(var)
        if base:
            candidates.extend((base, os.path.join(base, "Programs")))
    userprofile = os.environ.get("USERPROFILE", "")
    candidates.extend((
        os.path.join(userprofile, "scoop", "apps"),
        os.path.join(os.environ.get("SCOOP", ""), "apps"),
    ))
    candidates.extend(_reg_install_dirs())

    seen: set[str] = set()
    roots: list[str] = []
    for candidate in candidates:
        if candidate and os.path.isdir(candidate):
            key = os.path.normcase(os.path.realpath(candidate))
            if key not in seen:
                seen.add(key)
                roots.append(candidate)
    return roots


def _dedup_newest(paths: Sequence[str]) -> list[str]:
    existing = sorted(
        {path for path in paths if os.path.exists(path)},
        key=lambda path: os.path.getmtime(path),
        reverse=True,
    )
    seen: set[str] = set()
    deduped: list[str] = []
    for path in existing:
        key = os.path.normcase(os.path.realpath(path))
        if key not in seen:
            seen.add(key)
            deduped.append(path)
    return deduped


def _find_marker_in_roots(roots: Sequence[str], rel: str) -> list[str]:
    hits: list[str] = []
    for root in roots:
        hits.extend(glob.glob(os.path.join(root, "*ntigravity*", rel)))
        hits.extend(glob.glob(os.path.join(root, "*ntigravity*", "*", rel)))
        direct = os.path.join(root, rel)
        if os.path.isfile(direct):
            hits.append(direct)
    return _dedup_newest(hits)


def find_marker(rel: str) -> list[str]:
    """Find a marker below known Windows install roots."""
    return _find_marker_in_roots(_roots(), rel)


def _posix_install_roots(*launchers: str) -> list[str]:
    home = os.path.expanduser("~")
    roots = [
        "/opt",
        "/usr/share",
        "/usr/lib",
        "/usr/local/share",
        "/usr/local/lib",
        "/Applications",
        os.path.join(home, ".local", "share"),
        os.path.join(home, "Applications"),
        os.path.join(home, "Downloads"),
        home,
    ]
    for launcher in launchers:
        found = shutil.which(launcher)
        if found:
            roots.append(os.path.dirname(os.path.realpath(found)))
    return roots


def _posix_find(rel: str, *launchers: str) -> list[str]:
    """Find a marker below known POSIX install roots."""
    return _find_marker_in_roots(_posix_install_roots(*launchers), rel)

# =============================================================================
# Binary Gates, Shell Wrappers & Patching Engine
# =============================================================================

# Binary gates use re.S so wildcards match every displacement byte, including 0x0a.
class SignatureNotFound(LookupError):
    """Raised when no matching original or patched signature exists."""


class GoSymbolNotFound(SignatureNotFound):
    """Raised when a target Go symbol is absent from gopclntab."""


class OptionalGateAbsent(SignatureNotFound):
    """Raised when an optional secondary gate's target symbol is absent from an older build."""


class SignatureAmbiguous(LookupError):
    """Raised when multiple or mixed signatures prevent safe patching."""


def _unique_match(
    pattern: re.Pattern[bytes],
    data: bytes | mmap.mmap,
    ranges: RangeList,
    label: str,
) -> re.Match[bytes] | None:
    found: re.Match[bytes] | None = None
    for start, end in ranges:
        pos = start
        while pos < end:
            match = pattern.search(data, pos, end)
            if not match:
                break
            next_pos = max(match.end(), match.start() + 1)
            if found is not None:
                raise SignatureAmbiguous(f"{label} signature is not unique — refusing to guess")
            found = match
            pos = next_pos
    return found


class PatchSpec(NamedTuple):
    """Concrete byte replacement(s) resolved for one binary gate match."""

    fix: bytes
    desc: str
    arch: str | None = None
    edits: tuple[tuple[int, bytes], ...] = ()


def _spec_edits(offset: int, spec: Gate | PatchSpec) -> tuple[tuple[int, bytes], ...]:
    edits = getattr(spec, "edits", ())
    return edits if edits else ((offset, spec.fix),)


class _BinaryLayout(NamedTuple):
    """Parsed section/segment layout for Go gopclntab resolution."""

    va_maps: tuple[tuple[int, int, int], ...]
    text_foff: int | None
    pcln_candidates: tuple[tuple[int, int], ...]
    data_ranges: tuple[tuple[int, int], ...]
    rela_ranges: tuple[tuple[int, int], ...]
    android_rela_ranges: tuple[tuple[int, int], ...] = ()

    def va_to_foff(self, va: int) -> int | None:
        for va_start, va_end, file_off in self.va_maps:
            if va_start <= va < va_end:
                return file_off + (va - va_start)
        return None

    def foff_to_va(self, foff: int) -> int | None:
        for va_start, va_end, file_off in self.va_maps:
            size = va_end - va_start
            if file_off <= foff < file_off + size:
                return va_start + (foff - file_off)
        return None


_GO_PCLNTAB_MAGIC: dict[str, bytes] = {
    "x64": b"\xf1\xff\xff\xff\x00\x00\x01\x08",
    "arm64": b"\xf1\xff\xff\xff\x00\x00\x04\x08",
}
_PE_PCLN_SECTIONS = (b".gopclntab", b".lrodata", b".rdata", b".rodata")
_PE_DATA_SECTIONS = (b".go.module", b".noptrdata", b".data")
_ELF_PCLN_SECTIONS = (b".gopclntab", b".lrodata", b".rodata", b".data.rel.ro")
_ELF_DATA_SECTIONS = (b".go.module", b".noptrdata", b".data", b".data.rel.ro")
_MACHO_PCLN_SECTIONS = (b"__gopclntab", b"__lrodata_gopcln", b"__rodata")
_MACHO_DATA_SECTIONS = (b"__go_module", b"__noptrdata", b"__data")


def _prioritize_ranges(
    items: Sequence[tuple[bytes, int, int]], preferred: Sequence[bytes]
) -> tuple[tuple[int, int], ...]:
    order = {name: idx for idx, name in enumerate(preferred)}
    ranked = sorted(
        ((order.get(name, len(preferred)), start, end) for name, start, end in items if start < end),
        key=lambda item: item[0],
    )
    return tuple((start, end) for _, start, end in ranked)


def _pe_binary_layout(data: bytes | mmap.mmap) -> _BinaryLayout | None:
    size = len(data)
    if size < 0x40 or data[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > size or data[pe_off:pe_off + 4] != b"PE\0\0":
        return None
    section_count = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_size + section_count * 40 > size or opt_size < 32:
        return None
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        return None
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    sec_off = opt_off + opt_size
    va_maps: list[tuple[int, int, int]] = []
    text_foff: int | None = None
    pcln_items: list[tuple[bytes, int, int]] = []
    data_items: list[tuple[bytes, int, int]] = []
    for i in range(section_count):
        s = sec_off + i * 40
        name = data[s:s + 8].split(b"\0", 1)[0]
        _, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, s + 8)
        chars = struct.unpack_from("<I", data, s + 36)[0]
        end = min(rptr + rsize, size)
        if rsize and rptr < end:
            va_maps.append((image_base + vaddr, image_base + vaddr + (end - rptr), rptr))
            if name == b".text" or (text_foff is None and (chars & _PE_SCN_MEM_EXECUTE)):
                text_foff = rptr
            if name in _PE_PCLN_SECTIONS:
                pcln_items.append((name, rptr, end))
            if name in _PE_DATA_SECTIONS:
                data_items.append((name, rptr, end))
    return _BinaryLayout(
        tuple(va_maps),
        text_foff,
        _prioritize_ranges(pcln_items, _PE_PCLN_SECTIONS),
        _prioritize_ranges(data_items, _PE_DATA_SECTIONS),
        (),
    )


def _elf_binary_layout(data: bytes | mmap.mmap) -> _BinaryLayout | None:
    size = len(data)
    if size < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
    va_maps: list[tuple[int, int, int]] = []
    text_foff: int | None = None
    exec_loads: list[tuple[int, int]] = []
    nonexec_loads: list[tuple[int, int]] = []
    writable_loads: list[tuple[int, int]] = []
    if e_phoff and e_phentsize >= 56 and e_phoff + e_phnum * e_phentsize <= size:
        for i in range(e_phnum):
            p = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", data, p)
            if p_type != _ELF_PT_LOAD or not p_filesz:
                continue
            end = min(p_offset + p_filesz, size)
            if p_offset < end:
                va_maps.append((p_vaddr, p_vaddr + (end - p_offset), p_offset))
                if p_flags & _ELF_PF_X:
                    exec_loads.append((p_offset, end))
                else:
                    nonexec_loads.append((p_offset, end))
                if p_flags & 2:
                    writable_loads.append((p_offset, end))
    pcln_items: list[tuple[bytes, int, int]] = []
    data_items: list[tuple[bytes, int, int]] = []
    rela_ranges: list[tuple[int, int]] = []
    android_rela_ranges: list[tuple[int, int]] = []
    if (
        e_shoff
        and e_shnum
        and e_shentsize >= 64
        and e_shoff + e_shnum * e_shentsize <= size
        and e_shstrndx < e_shnum
    ):
        shstr_off, shstr_size = struct.unpack_from(
            "<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24
        )
        shstr_end = min(shstr_off + shstr_size, size)
        for i in range(e_shnum):
            sh = e_shoff + i * e_shentsize
            sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, sh)
            if sh_type == 8 or not sh_size:  # SHT_NOBITS
                continue
            end = min(sh_offset + sh_size, size)
            if sh_offset >= end:
                continue
            name = b""
            if shstr_off + sh_name < shstr_end:
                nul = data.find(b"\0", shstr_off + sh_name, shstr_end)
                name = bytes(data[shstr_off + sh_name:shstr_end if nul == -1 else nul])
            if name == b".text":
                text_foff = sh_offset
            if sh_type == _ELF_SHT_RELA:
                rela_ranges.append((sh_offset, end))
            elif sh_type == _ELF_SHT_ANDROID_RELA:
                android_rela_ranges.append((sh_offset, end))
            if name in _ELF_PCLN_SECTIONS:
                pcln_items.append((name, sh_offset, end))
            if name in _ELF_DATA_SECTIONS:
                data_items.append((name, sh_offset, end))
    if text_foff is None and exec_loads:
        text_foff = exec_loads[0][0]
    pcln_candidates = (
        _prioritize_ranges(pcln_items, _ELF_PCLN_SECTIONS)
        if pcln_items
        else tuple(nonexec_loads + exec_loads)
    )
    data_ranges = (
        _prioritize_ranges(data_items, _ELF_DATA_SECTIONS)
        if data_items
        else tuple(writable_loads)
    )
    return _BinaryLayout(
        tuple(va_maps),
        text_foff,
        pcln_candidates,
        data_ranges,
        tuple(rela_ranges),
        tuple(android_rela_ranges),
    )


def _macho_slice_layout(
    data: bytes | mmap.mmap, base: int, slice_size: int
) -> _BinaryLayout | None:
    end_limit = min(base + slice_size, len(data))
    if base + 32 > end_limit or data[base:base + 4] != _MACHO_64_MAGICS[0]:
        return None
    ncmds = struct.unpack_from("<I", data, base + 16)[0]
    pos = base + 32
    va_maps: list[tuple[int, int, int]] = []
    text_foff: int | None = None
    pcln_items: list[tuple[bytes, int, int]] = []
    data_items: list[tuple[bytes, int, int]] = []
    for _ in range(ncmds):
        if pos + 8 > end_limit:
            return None
        cmd, cmd_size = struct.unpack_from("<II", data, pos)
        if cmd_size < 8 or pos + cmd_size > end_limit:
            return None
        if cmd == _MACHO_LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            if 72 + nsects * 80 > cmd_size:
                return None
            spos = pos + 72
            for _ in range(nsects):
                sect = bytes(data[spos:spos + 16].split(b"\0", 1)[0])
                seg = bytes(data[spos + 16:spos + 32].split(b"\0", 1)[0])
                addr, sec_size, sec_off = struct.unpack_from("<QQI", data, spos + 32)
                foff = base + sec_off
                fend = min(foff + sec_size, end_limit)
                if sec_size and foff < fend:
                    va_maps.append((addr, addr + (fend - foff), foff))
                    if (seg, sect) == (b"__TEXT", b"__text"):
                        text_foff = foff
                    if sect in _MACHO_PCLN_SECTIONS or seg in (b"__TEXT", b"__DATA_CONST"):
                        if (seg, sect) != (b"__TEXT", b"__text"):
                            pcln_items.append((sect, foff, fend))
                    if sect in _MACHO_DATA_SECTIONS:
                        data_items.append((sect, foff, fend))
                spos += 80
        pos += cmd_size
    return _BinaryLayout(
        tuple(va_maps),
        text_foff,
        _prioritize_ranges(pcln_items, _MACHO_PCLN_SECTIONS),
        _prioritize_ranges(data_items, _MACHO_DATA_SECTIONS),
        (),
    )


def _macho_binary_layout(
    data: bytes | mmap.mmap, arch: str | None
) -> _BinaryLayout | None:
    size = len(data)
    if size < 32:
        return None
    magic = bytes(data[:4])
    if magic == _MACHO_64_MAGICS[0]:
        slice_arch = _machine_arch(struct.unpack_from("<I", data, 4)[0])
        if arch is not None and slice_arch != arch:
            return None
        return _macho_slice_layout(data, 0, size)
    fat = _MACHO_FAT_HEADERS.get(magic)
    if not fat:
        return None
    endian, is_64 = fat
    count = struct.unpack_from(endian + "I", data, 4)[0]
    entry_size = 32 if is_64 else 20
    if 8 + count * entry_size > size:
        return None
    matched: list[_BinaryLayout] = []
    for i in range(count):
        e = 8 + i * entry_size
        cputype = struct.unpack_from(endian + "I", data, e)[0]
        slice_arch = _machine_arch(cputype)
        if arch is not None and slice_arch != arch:
            continue
        off, sz = struct.unpack_from(endian + ("QQ" if is_64 else "II"), data, e + 8)
        layout = _macho_slice_layout(data, off, sz)
        if layout is not None:
            matched.append(layout)
    if len(matched) > 1:
        raise SignatureAmbiguous("multiple Mach-O slices matched architecture")
    return matched[0] if matched else None


def _binary_layout(data: bytes | mmap.mmap, arch: str | None) -> _BinaryLayout | None:
    if len(data) < 4:
        return None
    magic = bytes(data[:4])
    if magic[:2] == b"MZ":
        return _pe_binary_layout(data)
    if magic == b"\x7fELF":
        return _elf_binary_layout(data)
    if magic in _MACHO_EXECUTABLE_MAGICS:
        return _macho_binary_layout(data, arch)
    return None


class _GoPclntab:
    """Fast stdlib parser for Go 1.20+ gopclntab function lookup."""

    def __init__(
        self,
        data: bytes | mmap.mmap,
        layout: _BinaryLayout,
        pcln_off: int,
        pcln_end: int,
        nfunc: int,
        text_start: int,
        funcname_off: int,
        cu_off: int,
        pcln_table_off: int,
    ) -> None:
        self.data = data
        self.layout = layout
        self.pcln_off = pcln_off
        self.pcln_end = pcln_end
        self.nfunc = nfunc
        self.text_start = text_start
        self.funcname_off = funcname_off
        self.pcln_table_off = pcln_table_off
        self.fn_start = pcln_off + funcname_off
        self.fn_end = pcln_off + cu_off
        self.ftab_off = pcln_off + pcln_table_off
        self.ftab_end = self.ftab_off + (nfunc + 1) * 8
        self.text_base = self._resolve_text_base()
        self._cache: dict[bytes, tuple[tuple[str, int, int], ...]] = {}

    @classmethod
    def _validate_header(
        cls, data: bytes | mmap.mmap, idx: int, limit: int
    ) -> tuple[int, int, int, int, int] | None:
        if idx < 0 or idx + 72 > limit:
            return None
        nfunc, _, text_start, fn_off, cu_off, file_off, pctab_off, pcln_off = struct.unpack_from(
            "<QQQQQQQQ", data, idx + 8
        )
        if not (1 <= nfunc <= 10_000_000):
            return None
        if not (0x48 <= fn_off < cu_off <= file_off <= pctab_off <= pcln_off):
            return None
        ftab_off = idx + pcln_off
        ftab_end = ftab_off + (nfunc + 1) * 8
        if ftab_end > limit:
            return None
        first_entry = struct.unpack_from("<I", data, ftab_off)[0]
        last_entry = struct.unpack_from("<I", data, ftab_off + (nfunc - 1) * 8)[0]
        end_entry = struct.unpack_from("<I", data, ftab_off + nfunc * 8)[0]
        if first_entry > last_entry or last_entry >= end_entry:
            return None
        return nfunc, text_start, fn_off, cu_off, pcln_off

    @classmethod
    def parse(cls, data: bytes | mmap.mmap, arch: str) -> _GoPclntab | None:
        magic = _GO_PCLNTAB_MAGIC.get(arch)
        if not magic:
            return None
        layout = _binary_layout(data, arch)
        if layout is None:
            return None
        # Pass 1: O(1) check at start of each candidate section (ELF .lrodata/.gopclntab, Mach-O).
        for start, end in layout.pcln_candidates:
            if end - start >= 72 and data[start:start + 8] == magic:
                hdr = cls._validate_header(data, start, end)
                if hdr is not None:
                    return cls(data, layout, start, end, *hdr)
        # Pass 2: C-speed scan inside candidate sections (PE .rdata, stripped ELF).
        for start, end in layout.pcln_candidates:
            pos = start
            while pos < end:
                hit = data.find(magic, pos, end)
                if hit == -1:
                    break
                hdr = cls._validate_header(data, hit, end)
                if hdr is not None:
                    return cls(data, layout, hit, end, *hdr)
                pos = hit + 8
        return None

    def _resolve_text_base(self) -> int | None:
        if self.text_start:
            mapped_off = self.layout.va_to_foff(self.text_start)
            if mapped_off is not None:
                return mapped_off
        pcln_va = self.layout.foff_to_va(self.pcln_off)
        if pcln_va is not None:
            needle = struct.pack("<Q", pcln_va)
            expected_fn_va = pcln_va + self.funcname_off
            expected_pcln_va = pcln_va + self.pcln_table_off
            # Direct firstmoduledata in data sections (PE, Linux musl, non-PIE).
            for start, end in self.layout.data_ranges:
                pos = start
                while pos + 192 <= end:
                    hit = self.data.find(needle, pos, end - 184)
                    if hit == -1:
                        break
                    vals = struct.unpack_from("<24Q", self.data, hit)
                    if vals[1] == expected_fn_va and vals[13] == expected_pcln_va:
                        text_off = self.layout.va_to_foff(vals[22])
                        if text_off is not None:
                            return text_off
                    pos = hit + 8
            # PIE ELF .rela.dyn R_*_RELATIVE entries initializing firstmoduledata.
            for start, end in self.layout.rela_ranges:
                pos = start
                while pos < end:
                    hit = self.data.find(needle, pos, end)
                    if hit == -1:
                        break
                    rel_off = hit - start
                    if rel_off % 24 == 16:
                        entry_pos = hit - 16
                        base_ro = struct.unpack_from("<Q", self.data, entry_pos)[0]
                        fn_ok = False
                        text_va: int | None = None
                        for k in range(1, 24):
                            p2 = entry_pos + k * 24
                            if p2 + 24 > end:
                                break
                            ro2, _, ra2 = struct.unpack_from("<QQq", self.data, p2)
                            delta = ro2 - base_ro
                            if delta == 8 and ra2 == expected_fn_va:
                                fn_ok = True
                            elif delta == 176:
                                text_va = ra2
                            elif delta > 184:
                                break
                        if fn_ok and text_va is not None:
                            text_off = self.layout.va_to_foff(text_va)
                            if text_off is not None:
                                return text_off
                    pos = hit + 1
            # Android PIE ELF SHT_ANDROID_RELA (APS2 packed relocations) initializing firstmoduledata.
            for start, end in self.layout.android_rela_ranges:
                text_va = self._resolve_aps2_text_va(start, end, pcln_va, expected_fn_va, expected_pcln_va)
                if text_va is not None:
                    text_off = self.layout.va_to_foff(text_va)
                    if text_off is not None:
                        return text_off
        return self.layout.text_foff

    def _resolve_aps2_text_va(
        self, start: int, end: int, pcln_va: int, expected_fn_va: int, expected_pcln_va: int
    ) -> int | None:
        """Scan an Android APS2 packed RELA section for firstmoduledata.text."""
        if end - start < 6 or self.data[start:start + 4] != b"APS2":
            return None
        buf = bytes(self.data[start:end])
        size = len(buf)
        small_va_ranges: list[tuple[int, int]] = []
        for d_start, d_end in self.layout.data_ranges:
            if d_end - d_start <= 65536:
                d_va = self.layout.foff_to_va(d_start)
                if d_va is not None:
                    small_va_ranges.append((d_va, d_va + (d_end - d_start)))

        def iter_aps2() -> Iterator[tuple[int, int]]:
            pos = 4

            def sleb128() -> int:
                nonlocal pos
                res = 0
                shift = 0
                while True:
                    if pos >= size:
                        raise ValueError("truncated APS2")
                    b = buf[pos]
                    pos += 1
                    res |= (b & 0x7F) << shift
                    shift += 7
                    if (b & 0x80) == 0:
                        if b & 0x40:
                            res -= 1 << shift
                        return res

            num_relocs = sleb128()
            reloc_offset = sleb128()
            if num_relocs <= 0:
                return
            reloc_addend = 0
            count = 0
            while count < num_relocs:
                group_size = sleb128()
                group_flags = sleb128()
                if group_size < 0 or count + group_size > num_relocs:
                    raise ValueError("invalid APS2 group")
                by_info = bool(group_flags & 1)
                by_delta = bool(group_flags & 2)
                by_addend = bool(group_flags & 4)
                has_addend = bool(group_flags & 8)
                group_delta = sleb128() if by_delta else 0
                if by_info:
                    sleb128()
                if has_addend and by_addend:
                    reloc_addend += sleb128()
                elif not has_addend:
                    reloc_addend = 0
                for _ in range(group_size):
                    reloc_offset += group_delta if by_delta else sleb128()
                    if not by_info:
                        sleb128()
                    if has_addend and not by_addend:
                        reloc_addend += sleb128()
                    yield reloc_offset, reloc_addend
                count += group_size

        try:
            # APS2 groups relocations by stride/type, so offsets are not monotonic.
            base_hits: set[int] = set()
            fn_hits: set[int] = set()
            pcln_hits: set[int] = set()
            small_relocs: dict[int, int] = {}
            for ro, ra in iter_aps2():
                if ra == pcln_va:
                    base_hits.add(ro)
                elif ra == expected_fn_va:
                    fn_hits.add(ro)
                elif ra == expected_pcln_va:
                    pcln_hits.add(ro)
                for va_s, va_e in small_va_ranges:
                    if va_s <= ro < va_e:
                        small_relocs[ro] = ra
                        break
            targets = {
                base + 176
                for base in base_hits
                if (base + 8) in fn_hits and (base + 104) in pcln_hits
            }
            for target_ro in targets:
                if target_ro in small_relocs:
                    return small_relocs[target_ro]
            if targets:
                for ro, ra in iter_aps2():
                    if ro in targets:
                        return ra
        except ValueError:
            return None
        return None

    def _lookup_name_offset(self, name_off: int) -> tuple[int, int] | None:
        if self.text_base is None:
            return None
        needle = struct.pack("<I", name_off)
        pos = self.ftab_end
        while pos < self.pcln_end:
            hit = self.data.find(needle, pos, self.pcln_end)
            if hit == -1:
                return None
            if hit >= self.ftab_end + 4:
                fi_pos = hit - 4
                fi_off = fi_pos - self.ftab_off
                entry_off = struct.unpack_from("<I", self.data, fi_pos)[0]
                lo, hi = 0, self.nfunc - 1
                while lo <= hi:
                    mid = (lo + hi) // 2
                    e, fo = struct.unpack_from("<II", self.data, self.ftab_off + mid * 8)
                    if e < entry_off:
                        lo = mid + 1
                    elif e > entry_off:
                        hi = mid - 1
                    else:
                        if fo == fi_off:
                            next_entry = struct.unpack_from(
                                "<I", self.data, self.ftab_off + (mid + 1) * 8
                            )[0]
                            return (
                                self.text_base + entry_off,
                                self.text_base + next_entry,
                            )
                        break
            pos = hit + 1
        return None

    def find_function(self, suffix: bytes, ranges: RangeList) -> tuple[int, int]:
        """Return executable [start, end) file offsets for one unique Go function."""
        cached = self._cache.get(suffix)
        if cached is None:
            hits: list[tuple[str, int, int]] = []
            pos = self.fn_start
            while pos < self.fn_end:
                hit = self.data.find(suffix, pos, self.fn_end)
                if hit == -1:
                    break
                # Require package separator '/' or start of function name before suffix.
                if hit == self.fn_start or self.data[hit - 1] in (0, 47):  # NUL or '/'
                    ns = self.data.rfind(b"\0", self.fn_start, hit)
                    name_start = self.fn_start if ns == -1 else ns + 1
                    bounds = self._lookup_name_offset(name_start - self.fn_start)
                    if bounds is not None:
                        full_name = bytes(
                            self.data[name_start:hit + len(suffix) - 1]
                        ).decode("utf-8", "replace")
                        hits.append((full_name, bounds[0], bounds[1]))
                pos = hit + 1
            cached = tuple(hits)
            self._cache[suffix] = cached
        if not cached:
            raise GoSymbolNotFound("Go target function not found in gopclntab")
        if len(cached) > 1:
            raise SignatureAmbiguous("Go target function is not unique in gopclntab")
        _, func_start, func_end = cached[0]
        if func_start >= func_end or not any(
            r_start <= func_start and func_end <= r_end for r_start, r_end in ranges
        ):
            raise SignatureNotFound("Go target function falls outside executable ranges")
        return func_start, func_end


GoScanFunc = Callable[
    [bytes | mmap.mmap, _GoPclntab, RangeList],
    tuple[str, int, bytes | tuple[tuple[int, bytes], ...]],
]


class GoGate:
    """Go symbol-scoped semantic binary gate."""

    def __init__(self, scanner: GoScanFunc, desc: str = "", arch: str = "") -> None:
        self.scanner = scanner
        self.desc = desc
        self.arch = arch

    def resolve(
        self,
        data: bytes | mmap.mmap,
        ranges: RangeList | None = None,
        arch: str | None = None,
        pcln_cache: dict[str, _GoPclntab | None] | None = None,
    ) -> tuple[str, int, PatchSpec]:
        if arch is not None and self.arch and arch != self.arch:
            raise SignatureNotFound("architecture mismatch")
        effective_arch = arch or self.arch
        if not effective_arch:
            raise SignatureNotFound("architecture required for Go gate")
        if pcln_cache is not None and effective_arch in pcln_cache:
            pcln = pcln_cache[effective_arch]
        else:
            pcln = _GoPclntab.parse(data, effective_arch)
            if pcln_cache is not None:
                pcln_cache[effective_arch] = pcln
        if pcln is None:
            raise SignatureNotFound("gopclntab not found (unsupported binary?)")
        search_ranges = ranges or ((0, len(data)),)
        kind, offset, fix = self.scanner(data, pcln, search_ranges)
        if isinstance(fix, tuple):
            desc = f"{self.desc} ({len(fix)} sites)" if self.desc else f"{len(fix)} sites"
            return kind, offset, PatchSpec(b"", desc, self.arch, edits=fix)
        return kind, offset, PatchSpec(fix, self.desc, self.arch)


class Gate:
    """Single architecture-specific binary signature and byte replacement."""

    def __init__(
        self,
        sig: bytes,
        patched: bytes,
        fix: bytes,
        offset: int = 0,
        desc: str = "",
        arch: str | None = None,
    ) -> None:
        self.sig = re.compile(sig, re.S)
        self.patched = re.compile(patched, re.S)
        self.fix = fix
        self.offset = offset
        self.desc = desc
        self.arch = arch

    def find(
        self, data: bytes | mmap.mmap, ranges: RangeList | None = None
    ) -> tuple[str, int]:
        """Return state and write offset for one unambiguous signature."""
        search_ranges = ranges or ((0, len(data)),)
        original = _unique_match(self.sig, data, search_ranges, "unpatched gate")
        patched = _unique_match(self.patched, data, search_ranges, "patched gate")
        if original and patched:
            raise SignatureAmbiguous("both patched and unpatched gate signatures are present")
        if patched:
            return ("patched", patched.start() + self.offset)
        if original:
            return ("unpatched", original.start() + self.offset)
        raise SignatureNotFound("gate signature not found (unsupported version?)")

    def resolve(
        self,
        data: bytes | mmap.mmap,
        ranges: RangeList | None = None,
        arch: str | None = None,
        pcln_cache: dict[str, _GoPclntab | None] | None = None,
    ) -> tuple[str, int, Gate]:
        del arch, pcln_cache
        kind, offset = self.find(data, ranges)
        return kind, offset, self


class MultiGate:
    """Select one architecture-specific gate."""

    def __init__(self, *gates: Gate | GoGate) -> None:
        self.gates = gates

    def resolve(
        self,
        data: bytes | mmap.mmap,
        ranges: RangeList | None = None,
        arch: str | None = None,
        pcln_cache: dict[str, _GoPclntab | None] | None = None,
    ) -> tuple[str, int, Gate | PatchSpec]:
        matches: list[tuple[str, int, Gate | PatchSpec]] = []
        eligible = [
            gate
            for gate in self.gates
            if arch is None or gate.arch is None or gate.arch == arch
        ]
        saw_absent = False
        saw_other_not_found = False
        for gate in eligible:
            try:
                matches.append(gate.resolve(data, ranges, arch, pcln_cache=pcln_cache))
            except OptionalGateAbsent:
                saw_absent = True
            except SignatureNotFound:
                saw_other_not_found = True
        if len(matches) > 1:
            raise SignatureAmbiguous("multiple architecture gate signatures matched")
        if matches:
            return matches[0]
        if saw_absent and not saw_other_not_found:
            raise OptionalGateAbsent("optional gate target symbol not present")
        raise SignatureNotFound("no architecture gate signature matched (unsupported version?)")


_WRAPPER_MAX_BYTES = 16384
_SHELL_ENV_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_./:-]*")
_LINUX_SHEBANGS = (
    ["/bin/sh"],
    ["/bin/bash"],
    ["/usr/bin/sh"],
    ["/usr/bin/bash"],
    ["/usr/bin/env", "sh"],
    ["/usr/bin/env", "bash"],
)


def _is_homebrew_command_wrapper(resolved_path: str) -> bool:
    return os.path.basename(os.path.dirname(resolved_path)) == ".homebrew-command-wrappers"


def _is_elf_file(path: str) -> bool:
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as file_obj:
            return file_obj.read(4) == b"\x7fELF"
    except OSError:
        return False


def _is_shell_wrapper(resolved_path: str) -> bool:
    try:
        if not os.path.isfile(resolved_path):
            return False
        with open(resolved_path, "rb") as file_obj:
            return file_obj.read(2) == b"#!"
    except OSError:
        return False


def _wrapper_status(path: str) -> str | None:
    real = os.path.realpath(path)
    if sys.platform == "darwin" and _is_homebrew_command_wrapper(real):
        return HOMEBREW_WRAPPER_STATUS
    if sys.platform.startswith("linux") and _is_shell_wrapper(real):
        return SHELL_WRAPPER_STATUS
    return None


def _read_wrapper_lines(wrapper: str) -> list[str] | None:
    with open(wrapper, encoding="utf-8") as file_obj:
        source = file_obj.read(_WRAPPER_MAX_BYTES + 1)
    if len(source) > _WRAPPER_MAX_BYTES:
        return None
    return source.splitlines()


def _extract_exec_target(command: list[str]) -> str | None:
    tokens = list(command)
    while tokens and _SHELL_ENV_RE.fullmatch(tokens[0]):
        tokens.pop(0)
    if len(tokens) != 3 or tokens[0] != "exec" or tokens[2] != "$@":
        return None
    target = tokens[1]
    if not target or not os.path.isabs(target) or any(ch in target for ch in "$`\\\r\n"):
        return None
    return target


def _linux_cli_binary_path(path: str) -> str:
    """Read a static Linux shell launcher's literal ELF exec target without executing it."""
    wrapper = os.path.realpath(path)
    if not _is_shell_wrapper(wrapper):
        return path
    try:
        lines = _read_wrapper_lines(wrapper)
        if not lines or len(lines) < 2 or not lines[0].startswith("#!"):
            return path
        if lines[0][2:].strip().split() not in _LINUX_SHEBANGS:
            return path
        target: str | None = None
        for line in lines[1:]:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if target is not None:
                return path
            command = shlex.split(stripped)
            if (
                command[0] == "export"
                and len(command) >= 2
                and all(_SHELL_ENV_RE.fullmatch(tok) for tok in command[1:])
            ):
                continue
            if len(command) == 1 and _SHELL_ENV_RE.fullmatch(command[0]):
                continue
            target = _extract_exec_target(command)
            if target is None:
                return path
        if target is None:
            return path
        resolved_target = os.path.realpath(target)
        if resolved_target != wrapper and _is_elf_file(resolved_target):
            return resolved_target
    except (OSError, UnicodeError, ValueError):
        pass
    return path


def _cli_binary_path(path: str) -> str:
    """Read a recognized static shell wrapper's literal exec target without executing it."""
    if sys.platform.startswith("linux"):
        return _linux_cli_binary_path(path)
    if sys.platform != "darwin":
        return path
    wrapper = os.path.realpath(path)
    if not _is_homebrew_command_wrapper(wrapper):
        return path
    try:
        lines = _read_wrapper_lines(wrapper)
        if not lines or len(lines) != 2 or lines[0] not in ("#!/bin/bash", "#!/bin/sh"):
            return path
        target = _extract_exec_target(shlex.split(lines[1]))
        if target is None:
            return path
        resolved_target = os.path.realpath(target)
        # The CLI cask installs its binary beside .homebrew-command-wrappers.
        expected_dir = os.path.dirname(os.path.dirname(wrapper))
        if os.path.dirname(resolved_target) == expected_dir and os.path.isfile(resolved_target):
            return resolved_target
    except (OSError, UnicodeError, ValueError):
        pass
    return path


def _resolve_gate_plan(
    data: bytes | mmap.mmap,
    ranges: RangeList,
    arch: str | None,
    gate: Gate | GoGate | MultiGate,
    optional_gates: Sequence[Gate | GoGate | MultiGate] = (),
) -> list[tuple[str, int, Gate | PatchSpec]]:
    """Resolve the primary gate plus any applicable optional gates in one scan."""
    pcln_cache: dict[str, _GoPclntab | None] = {}
    plan = [gate.resolve(data, ranges, arch, pcln_cache=pcln_cache)]
    for opt_gate in optional_gates:
        try:
            plan.append(opt_gate.resolve(data, ranges, arch, pcln_cache=pcln_cache))
        except OptionalGateAbsent:
            continue
    all_edits = sorted(
        (edit_off, edit_off + len(edit_fix))
        for _, off, spec in plan
        for edit_off, edit_fix in _spec_edits(off, spec)
    )
    for (_, end_a), (off_b, _) in zip(all_edits, all_edits[1:]):
        if off_b < end_a:
            raise SignatureAmbiguous("overlapping gate patch ranges")
    return plan


def gate_status(
    path: str,
    gate: Gate | GoGate | MultiGate,
    optional_gates: Sequence[Gate | GoGate | MultiGate] = (),
) -> str:
    try:
        wrapper_status = _wrapper_status(path)
        if wrapper_status:
            return wrapper_status
        ranges, arch = executable_info(path)
        with mapped(path) as data:
            plan = _resolve_gate_plan(data, ranges, arch, gate, optional_gates)
            return "patched" if all(state == "patched" for state, _, _ in plan) else "unpatched"
    except (LookupError, OSError, ValueError):
        return "unknown"


def gate_patch(
    path: str,
    gate: Gate | GoGate | MultiGate,
    app: str,
    optional_gates: Sequence[Gate | GoGate | MultiGate] = (),
) -> bool:
    if sys.platform == "darwin":
        path = os.path.realpath(path)
    wrapper_status = _wrapper_status(path)
    if wrapper_status == HOMEBREW_WRAPPER_STATUS:
        warn(f"{path} is a Homebrew command wrapper. Binary patching stopped.")
        return False
    if wrapper_status == SHELL_WRAPPER_STATUS:
        warn(f"{path} is a shell wrapper script. Binary patching stopped.")
        info("specify the actual binary with --path-cli (or the matching --path-* option)")
        return False
    if is_locked(path, app):
        return False
    try:
        ranges, arch = executable_info(path)
        with mapped(path) as data:
            plan = _resolve_gate_plan(data, ranges, arch, gate, optional_gates)
    except (LookupError, OSError, ValueError) as exc:
        warn(str(exc))
        return False
    if all(state == "patched" for state, _, _ in plan):
        ok(f"{app} already patched")
        return True
    bak = make_backup(path, binary=True)
    try:
        # A CLI and extension can share agy. Preserve the pristine disk backup;
        # use a separate snapshot to rescan and roll back this operation only.
        with tempfile.TemporaryDirectory(prefix="agy-patch-") as temp:
            before = os.path.join(temp, "before")
            shutil.copy2(path, before)
            if not _files_equal(path, before):
                raise OSError("patch snapshot verification failed")
            if not _files_equal(before, bak) and not _binary_backup_matches(before, bak):
                raise OSError("target changed after backup")
            return _gate_write(path, gate, plan, before, app, optional_gates)
    except Exception as exc:
        warn(f"{app} patch failed: {exc}")
        return False


def _gate_write(
    path: str,
    gate: Gate | GoGate | MultiGate,
    plan: list[tuple[str, int, Gate | PatchSpec]],
    before: str,
    app: str,
    optional_gates: Sequence[Gate | GoGate | MultiGate] = (),
) -> bool:
    pending = [(offset, spec) for state, offset, spec in plan if state == "unpatched"]
    expected_final = [("patched", offset, spec) for _, offset, spec in plan]
    write_started = False
    try:
        if not _files_equal(path, before):
            raise OSError("target changed after backup")
        staging = (
            _mac_staged_binary(path)
            if sys.platform == "darwin"
            else contextlib.nullcontext(path)
        )
        with staging as writable:
            if writable != path:
                shutil.copy2(path, writable)
                if not _files_equal(writable, before):
                    raise OSError("target changed while staging patch")
            ranges, arch = executable_info(writable)
            with open(writable, "r+b") as file_obj:
                with _scan_data(file_obj) as data:
                    current_plan = _resolve_gate_plan(data, ranges, arch, gate, optional_gates)
                if current_plan != plan:
                    raise OSError("target changed before patch write")
                if writable == path:
                    write_started = True
                for offset, spec in pending:
                    for edit_offset, edit_fix in _spec_edits(offset, spec):
                        file_obj.seek(edit_offset)
                        file_obj.write(edit_fix)
                _fsync_file(file_obj)
            if writable != path:
                with mapped(writable) as data:
                    if _resolve_gate_plan(data, ranges, arch, gate, optional_gates) != expected_final:
                        raise OSError("staged signature verification failed")
                ranges, arch = executable_info(path)
                with mapped(path) as data:
                    current_plan = _resolve_gate_plan(data, ranges, arch, gate, optional_gates)
                if current_plan != plan or not _files_equal(path, before):
                    raise OSError("target changed before patch replacement")
                os.replace(writable, path)
                write_started = True
        ranges, arch = executable_info(path)
        with mapped(path) as data:
            final_plan = _resolve_gate_plan(data, ranges, arch, gate, optional_gates)
        if final_plan != expected_final:
            raise OSError("post-write signature verification failed")
    except Exception as exc:
        try:
            if write_started:
                _copy_binary(before, path)
            rolled_back = _files_equal(path, before)
        except Exception:
            rolled_back = False
        warn(f"{app} patch failed: {exc}")
        if isinstance(exc, OSError):
            _mac_write_permission_hint(path, exc)
        warn(
            "state before this patch restored"
            if rolled_back
            else f"automatic rollback failed — restore {os.path.basename(path) + BAK} manually"
        )
        return False
    for offset, spec in pending:
        _patch_success(app, spec.desc, offset)
    return True


# =============================================================================
# Target Gate Definitions & Default Discovery
# =============================================================================

_CLI_HANDLE_AUTH_SYMBOL = b"backend.(*ServerBackend).handleAuthResult.func1\0"
_CLI_INELIGIBLE_SYMBOL = b"backend.IneligibilityFromResult\0"
_VALIDATOR_SYMBOL = b"authclient.(*PersonalAuthValidator).Validate\0"
_UNIFIED_LOGIN_SYMBOL = b"authclient.unifiedLoginEnabled\0"
_CLI_ENV_ISON_SYMBOL = b"env.IsOnOrDefault\0"
_OS_GETENV_SYMBOL = b"os.Getenv\0"
_STRINGS_TRIM_SYMBOL = b"strings.TrimSpace\0"
_STRINGS_LOWER_SYMBOL = b"strings.ToLower\0"
_UNIFIED_LOGIN_ENV = b"AGY_UNIFIED_LOGIN"
_ARM64_CLI_DEFAULT_TRUE = (0xB24003E2, 0x320003E2, 0xD2800022, 0x52800022)
_ARM64_CLI_DEFAULT_FALSE = 0xAA1F03E2
_ARM64_CLI_RET_FALSE = 0x52800000  # mov w0, #0

# x64 register numbers usable directly in [reg+disp8] without SIB/disp0 special cases.
_X64_BASE_REGS = (0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 14, 15)
_X64_NOPS = (
    b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x80\x00\x00\x00\x00",
    b"\x66\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x40\x00",
    b"\x0f\x1f\x00",
    b"\x66\x90",
    b"\x90",
)


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _require_unique_scan(
    matches: Sequence[tuple[str, int, bytes]],
) -> tuple[str, int, bytes]:
    if not matches:
        raise SignatureNotFound("gate signature not found (unsupported version?)")
    if len(matches) > 1:
        states = {state for state, _, _ in matches}
        if len(states) > 1:
            raise SignatureAmbiguous("both patched and unpatched gate signatures are present")
        raise SignatureAmbiguous("gate signature is not unique — refusing to guess")
    return matches[0]


def _read_x64_jcc(
    buf: bytes, pos: int, short_op: int, near_op2: int
) -> tuple[int, int] | None:
    """Read x64 jcc (rel8 or rel32), returning (next_pos, target_pos)."""
    if pos + 2 <= len(buf) and buf[pos] == short_op:
        rel = struct.unpack_from("<b", buf, pos + 1)[0]
        return pos + 2, pos + 2 + rel
    if pos + 6 <= len(buf) and buf[pos] == 0x0F and buf[pos + 1] == near_op2:
        rel = struct.unpack_from("<i", buf, pos + 2)[0]
        return pos + 6, pos + 6 + rel
    return None


def _skip_x64_nops(buf: bytes, pos: int, max_bytes: int = 16) -> int:
    limit = min(len(buf), pos + max_bytes)
    while pos < limit:
        for nop in _X64_NOPS:
            if pos + len(nop) <= limit and buf[pos:pos + len(nop)] == nop:
                pos += len(nop)
                break
        else:
            break
    return pos


def _scan_cli_x64_code(
    code: bytes, func_start: int, inelig_off: int
) -> tuple[str, int, bytes]:
    """Locate CLI eligibility gate inside handleAuthResult.func1 (x64).

    Matches: test reg,reg ; [nop*] ; je eligible ; (cmp byte[reg+8],0 | test reg,reg ; nop*) ;
    [nop*] ; jne eligible ; [mov rax,reg] ; [nop*] ; call IneligibilityFromResult.
    Verifies je/jne share the same eligible target and call resolves to IneligibilityFromResult.
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(limit - 12):
        rex = code[pos]
        if rex not in (0x48, 0x4D) or code[pos + 1] != 0x85:
            continue
        modrm = code[pos + 2]
        if (modrm & 0xC0) != 0xC0:
            continue
        low = modrm & 7
        if ((modrm >> 3) & 7) != low:
            continue
        reg = low + (8 if rex == 0x4D else 0)
        if reg not in _X64_BASE_REGS:
            continue
        je = _read_x64_jcc(code, _skip_x64_nops(code, pos + 3), 0x74, 0x84)
        if je is None:
            continue
        cmp_pos, je_target = je
        if reg < 8:
            cmp_bytes = bytes((0x80, 0x78 | reg, 0x08, 0x00))
            fix_bytes = bytes((0x48, 0x85, modrm, 0x90))
            mov_to_rax = b"" if reg == 0 else bytes((0x48, 0x89, 0xC0 | (reg << 3)))
        else:
            cmp_bytes = bytes((0x41, 0x80, 0x78 | low, 0x08, 0x00))
            fix_bytes = bytes((0x4D, 0x85, modrm, 0x90, 0x90))
            mov_to_rax = bytes((0x4C, 0x89, 0xC0 | (low << 3)))
        flag_slice = code[cmp_pos:cmp_pos + len(cmp_bytes)]
        if flag_slice == cmp_bytes:
            state = "unpatched"
        elif flag_slice == fix_bytes:
            state = "patched"
        else:
            continue
        jne = _read_x64_jcc(code, _skip_x64_nops(code, cmp_pos + len(cmp_bytes)), 0x75, 0x85)
        if jne is None:
            continue
        after_jne, jne_target = jne
        if jne_target != je_target or not (after_jne < je_target < limit):
            continue
        p = after_jne
        if mov_to_rax:
            if code[p:p + len(mov_to_rax)] != mov_to_rax:
                continue
            p += len(mov_to_rax)
        p = _skip_x64_nops(code, p)
        if p + 5 > limit or code[p] != 0xE8:
            continue
        call_rel = struct.unpack_from("<i", code, p + 1)[0]
        if func_start + p + 5 + call_rel != inelig_off:
            continue
        matches.append((state, func_start + cmp_pos, fix_bytes))
    return _require_unique_scan(matches)


def _scan_cli_x64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    func_start, func_end = pcln.find_function(_CLI_HANDLE_AUTH_SYMBOL, ranges)
    inelig_off, _ = pcln.find_function(_CLI_INELIGIBLE_SYMBOL, ranges)
    return _scan_cli_x64_code(bytes(data[func_start:func_end]), func_start, inelig_off)


def _scan_cli_arm64_code(
    code: bytes, func_start: int, inelig_off: int
) -> tuple[str, int, bytes]:
    """Locate CLI eligibility gate inside handleAuthResult.func1 (arm64).

    Matches: cbz xB,eligible ; (ldrb wF,[xB,#8] | mov wF,#1) ; tbnz wF,#0,eligible ;
    [mov x0,xB] ; bl IneligibilityFromResult.
    Verifies cbz/tbnz share the same eligible target and bl resolves to IneligibilityFromResult.
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(0, limit - 15, 4):
        ins0, ins1, ins2, ins3 = struct.unpack_from("<IIII", code, pos)
        if (ins0 & 0xFF000000) != 0xB4000000:  # cbz xB, label
            continue
        base_reg = ins0 & 31
        if base_reg == 31:
            continue
        cbz_target = pos + _sign_extend((ins0 >> 5) & 0x7FFFF, 19) * 4
        if (ins1 & 0xFFFFFFE0) == (0x39402000 | (base_reg << 5)):  # ldrb wF,[xB,#8]
            state = "unpatched"
            flag_reg = ins1 & 31
        elif (ins1 & 0xFFFFFFE0) == 0x52800020:  # mov wF,#1
            state = "patched"
            flag_reg = ins1 & 31
        else:
            continue
        if flag_reg == 31:
            continue
        if (ins2 & 0xFFF8001F) != (0x37000000 | flag_reg):  # tbnz wF,#0,label
            continue
        tbnz_target = pos + 8 + _sign_extend((ins2 >> 5) & 0x3FFF, 14) * 4
        if tbnz_target != cbz_target or not (pos + 16 <= cbz_target < limit):
            continue
        bl_pos = pos + 12
        ins_bl = ins3
        if base_reg != 0 and ins3 == (0xAA0003E0 | (base_reg << 16)):  # mov x0,xB
            if pos + 20 > limit:
                continue
            bl_pos = pos + 16
            ins_bl = struct.unpack_from("<I", code, bl_pos)[0]
        if (ins_bl & 0xFC000000) != 0x94000000:  # bl target
            continue
        bl_target = func_start + bl_pos + _sign_extend(ins_bl & 0x03FFFFFF, 26) * 4
        if bl_target != inelig_off:
            continue
        fix = struct.pack("<I", 0x52800020 | flag_reg)
        matches.append((state, func_start + pos + 4, fix))
    return _require_unique_scan(matches)


def _scan_cli_arm64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    func_start, func_end = pcln.find_function(_CLI_HANDLE_AUTH_SYMBOL, ranges)
    inelig_off, _ = pcln.find_function(_CLI_INELIGIBLE_SYMBOL, ranges)
    return _scan_cli_arm64_code(bytes(data[func_start:func_end]), func_start, inelig_off)


CLI_GATE_X64 = GoGate(
    _scan_cli_x64,
    desc="eligibility screen off (x64)",
    arch="x64",
)
CLI_GATE_ARM64 = GoGate(
    _scan_cli_arm64,
    desc="eligibility screen off (arm64)",
    arch="arm64",
)
CLI_GATE = MultiGate(CLI_GATE_X64, CLI_GATE_ARM64)


def cli_default_paths() -> list[str]:
    candidates: list[str] = []
    from_path = shutil.which("agy")
    if from_path:
        base, ext = os.path.splitext(from_path)
        from_path = base + ext.lower()
        candidates.append(from_path)
    if os.name == "nt":
        for root in _roots():
            candidates.extend(glob.glob(os.path.join(root, "agy", "bin", "agy.exe")))
            candidates.extend(glob.glob(os.path.join(root, "agy", "*", "bin", "agy.exe")))
            candidates.extend(glob.glob(os.path.join(root, "agy*", "agy.exe")))
    else:
        home = os.path.expanduser("~")
        dirs = [
            os.path.join(home, ".local", "bin"),
            os.path.join(home, "bin"),
            "/usr/local/bin",
            "/usr/bin",
            "/opt/homebrew/bin",
        ]
        if sys.platform.startswith("linux"):
            dirs.append("/usr/lib/antigravity-cli")
        candidates.extend(os.path.join(directory, "agy") for directory in dirs)
    paths = _dedup_newest(candidates)
    if from_path and os.path.exists(from_path):
        # Match the shell's PATH selection even when another installation is newer.
        key = os.path.normcase(os.path.realpath(from_path))
        paths = [from_path] + [
            path for path in paths if os.path.normcase(os.path.realpath(path)) != key
        ]
    return paths


def _match_x64_token_attach(code: bytes, pos: int, base_reg: int) -> int | None:
    """Match mov tmp,[rsp+disp] ; mov [base_reg+0x60],tmp and return end offset."""
    limit = len(code)
    if pos + 8 > limit:
        return None
    rex = code[pos]
    if rex not in (0x48, 0x4C) or code[pos + 1] != 0x8B:
        return None
    modrm = code[pos + 2]
    mod = modrm >> 6
    if mod == 3 or (modrm & 7) != 4 or code[pos + 3] != 0x24:  # SIB [rsp]
        return None
    disp_len = 0 if mod == 0 else (1 if mod == 1 else 4)
    tmp_reg = ((modrm >> 3) & 7) + (8 if rex == 0x4C else 0)
    store_pos = pos + 4 + disp_len
    if store_pos + 4 > limit:
        return None
    store_rex = 0x48 | (4 if tmp_reg >= 8 else 0) | (1 if base_reg >= 8 else 0)
    store_modrm = 0x40 | ((tmp_reg & 7) << 3) | (base_reg & 7)
    if code[store_pos:store_pos + 4] != bytes((store_rex, 0x89, store_modrm, 0x60)):
        return None
    return store_pos + 4


def _scan_validator_x64_code(code: bytes, func_start: int) -> tuple[str, int, bytes]:
    """Locate PersonalAuthValidator.Validate gate (x64, register & stack-offset agnostic).

    Matches: cmp byte[reg+8],0 ; [nop*] ; je skip ; mov tmp,[rsp+disp] ; mov [reg+0x60],tmp
    -> mov byte[reg+8],1 ; [nop*] ; nop*jump_len (forces hasValidAuth=true and falls through).
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(limit - 12):
        # Detect optional REX.B (0x41) for r8..r15.
        if code[pos] == 0x41 and pos + 5 <= limit and code[pos + 1] in (0x80, 0xC6):
            op = code[pos + 1]
            modrm = code[pos + 2]
            imm_off = pos + 3
            prefix_len = 5
            reg_hi = 8
        elif code[pos] in (0x80, 0xC6) and pos + 4 <= limit:
            op = code[pos]
            modrm = code[pos + 1]
            imm_off = pos + 2
            prefix_len = 4
            reg_hi = 0
        else:
            continue
        low = modrm & 7
        reg = low + reg_hi
        if reg not in _X64_BASE_REGS:
            continue
        if op == 0x80 and (modrm & 0xF8) == 0x78 and code[imm_off:imm_off + 2] == b"\x08\x00":
            jcc_pos = _skip_x64_nops(code, pos + prefix_len)
            je = _read_x64_jcc(code, jcc_pos, 0x74, 0x84)
            if je is None:
                continue
            after_jcc, je_target = je
            after_store = _match_x64_token_attach(code, after_jcc, reg)
            if after_store is None or not (after_store <= je_target < limit):
                continue
            nop_pad = bytes(code[pos + prefix_len:jcc_pos])
            jump_len = after_jcc - jcc_pos
            mov_head = (
                bytes((0x41, 0xC6, 0x40 | low, 0x08, 0x01))
                if reg_hi
                else bytes((0xC6, 0x40 | low, 0x08, 0x01))
            )
            matches.append(("unpatched", func_start + pos, mov_head + nop_pad + b"\x90" * jump_len))
        elif op == 0xC6 and (modrm & 0xF8) == 0x40 and code[imm_off:imm_off + 2] == b"\x08\x01":
            after_nops = _skip_x64_nops(code, pos + prefix_len, max_bytes=22)
            gap = bytes(code[pos + prefix_len:after_nops])
            valid_gap = any(
                len(gap) >= jump_len
                and len(gap) - jump_len <= 16
                and gap.endswith(b"\x90" * jump_len)
                and _skip_x64_nops(gap[:-jump_len], 0, max_bytes=16) == len(gap) - jump_len
                for jump_len in (2, 6)
            )
            if valid_gap and _match_x64_token_attach(code, after_nops, reg) is not None:
                matches.append((
                    "patched",
                    func_start + pos,
                    bytes(code[pos:after_nops]),
                ))
    return _require_unique_scan(matches)


def _scan_validator_x64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    func_start, func_end = pcln.find_function(_VALIDATOR_SYMBOL, ranges)
    return _scan_validator_x64_code(bytes(data[func_start:func_end]), func_start)


def _match_arm64_token_attach(ins2: int, ins3: int, base_reg: int) -> bool:
    """Match ldp/stp or ldr/str copying token from [sp,#imm] to [xB,#0x60]."""
    if (ins2 & 0xFFC003E0) == 0xA94003E0:  # ldp xT1,xT2,[sp,#imm]
        t1 = ins2 & 31
        t2 = (ins2 >> 10) & 31
        if t1 != 31 and t2 != 31 and ins3 == (0xA9060000 | (t2 << 10) | (base_reg << 5) | t1):
            return True
    if (ins2 & 0xFFC003E0) == 0xF94003E0:  # ldr xT1,[sp,#imm]
        t1 = ins2 & 31
        if t1 != 31 and ins3 == (0xF9003000 | (base_reg << 5) | t1):
            return True
    return False


def _scan_validator_arm64_code(code: bytes, func_start: int) -> tuple[str, int, bytes]:
    """Locate PersonalAuthValidator.Validate gate (arm64, register & stack-offset agnostic).

    Matches: ldrb wF,[xB,#8] ; tbz wF,#0,skip ; ldp/ldr [sp,#imm] ; stp/str [xB,#0x60]
    -> mov wF,#1 ; strb wF,[xB,#8] (forces hasValidAuth=true and falls through).
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(0, limit - 15, 4):
        ins0, ins1, ins2, ins3 = struct.unpack_from("<IIII", code, pos)
        if (ins0 & 0xFFFFFC00) == 0x39402000:  # ldrb wF,[xB,#8]
            base_reg = (ins0 >> 5) & 31
            flag_reg = ins0 & 31
            if base_reg == 31 or flag_reg == 31:
                continue
            if (ins1 & 0xFFF8001F) != (0x36000000 | flag_reg):  # tbz wF,#0,skip
                continue
            tbz_target = pos + 4 + _sign_extend((ins1 >> 5) & 0x3FFF, 14) * 4
            if not (pos + 16 <= tbz_target < limit):
                continue
            if not _match_arm64_token_attach(ins2, ins3, base_reg):
                continue
            fix = struct.pack("<II", 0x52800020 | flag_reg, 0x39002000 | (base_reg << 5) | flag_reg)
            matches.append(("unpatched", func_start + pos, fix))
        elif (ins0 & 0xFFFFFFE0) == 0x52800020 and (ins1 & 0xFFFFFC00) == 0x39002000:
            flag_reg = ins0 & 31
            base_reg = (ins1 >> 5) & 31
            if base_reg == 31 or flag_reg == 31 or (ins1 & 31) != flag_reg:
                continue
            if not _match_arm64_token_attach(ins2, ins3, base_reg):
                continue
            fix = struct.pack("<II", ins0, ins1)
            matches.append(("patched", func_start + pos, fix))
    return _require_unique_scan(matches)


def _scan_validator_arm64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    func_start, func_end = pcln.find_function(_VALIDATOR_SYMBOL, ranges)
    return _scan_validator_arm64_code(bytes(data[func_start:func_end]), func_start)


APP_GATE_X64 = GoGate(
    _scan_validator_x64,
    desc="hasValidAuth=true (x64)",
    arch="x64",
)
APP_GATE_ARM64 = GoGate(
    _scan_validator_arm64,
    desc="hasValidAuth=true (arm64)",
    arch="arm64",
)
APP_GATE = MultiGate(APP_GATE_X64, APP_GATE_ARM64)

# Extension shares authclient.(*PersonalAuthValidator).Validate with App.
EXTENSION_GATE = MultiGate(APP_GATE_X64, APP_GATE_ARM64)


def _code_va_targets(code: bytes | memoryview, fva: int, arch: str) -> list[int]:
    """Collect RIP-relative lea (x64) or adrp+add (arm64) target virtual addresses."""
    targets: list[int] = []
    if arch == "x64":
        for pos in range(len(code) - 6):
            if code[pos] in (0x48, 0x4C) and code[pos + 1] == 0x8D and (code[pos + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", code, pos + 3)[0]
                targets.append(fva + pos + 7 + disp)
    elif arch == "arm64":
        adrp_pages: dict[int, int] = {}
        for pos in range(0, len(code) - 3, 4):
            insn = struct.unpack_from("<I", code, pos)[0]
            if (insn & 0x9F000000) == 0x90000000:
                rd = insn & 0x1F
                imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                adrp_pages[rd] = ((fva + pos) & ~0xFFF) + (imm << 12)
            elif (insn & 0xFFC00000) == 0x91000000:
                rn = (insn >> 5) & 0x1F
                if rn in adrp_pages:
                    targets.append(adrp_pages[rn] + ((insn >> 10) & 0xFFF))
    return targets


def _has_env_literal(
    data: bytes | mmap.mmap,
    pcln: _GoPclntab,
    code_prefix: bytes,
    func_start: int,
    arch: str,
    literal: bytes,
) -> bool:
    fva = pcln.layout.foff_to_va(func_start)
    if fva is None:
        return False
    for va in _code_va_targets(code_prefix, fva, arch):
        fo = pcln.layout.va_to_foff(va)
        if fo is not None and data[fo:fo + len(literal)] == literal:
            return True
    return False


def _scan_unified_login_x64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    """Locate authclient.unifiedLoginEnabled (x64) and force it to return false.

    Matches Go's stack-split entry (cmp rsp,[r14+0x10] ; jbe morestack) or our
    patched entry (xor eax,eax ; ret ; nop), while verifying the body loads
    AGY_UNIFIED_LOGIN and calls os.Getenv -> strings.TrimSpace -> strings.ToLower.
    """
    try:
        func_start, func_end = pcln.find_function(_UNIFIED_LOGIN_SYMBOL, ranges)
    except GoSymbolNotFound:
        raise OptionalGateAbsent("authclient.unifiedLoginEnabled not present") from None
    getenv_off, _ = pcln.find_function(_OS_GETENV_SYMBOL, ranges)
    trim_off, _ = pcln.find_function(_STRINGS_TRIM_SYMBOL, ranges)
    lower_off, _ = pcln.find_function(_STRINGS_LOWER_SYMBOL, ranges)
    code = bytes(data[func_start:func_end])
    fix = b"\x31\xc0\xc3\x90"  # xor eax,eax ; ret ; nop
    if len(code) < 24:
        raise SignatureNotFound("unifiedLoginEnabled function too small")
    if code[:4] == b"\x49\x3b\x66\x10":  # cmp rsp, [r14+0x10]
        state = "unpatched"
    elif code[:4] == fix:
        state = "patched"
    else:
        raise SignatureNotFound("unifiedLoginEnabled x64 entry mismatch")
    jbe = _read_x64_jcc(code, 4, 0x76, 0x86)
    if jbe is None or not (jbe[0] < jbe[1] < len(code)):
        raise SignatureNotFound("unifiedLoginEnabled x64 stack-check jump mismatch")
    getenv_pos = trim_pos = lower_pos = None
    for pos in range(jbe[0], len(code) - 4):
        if code[pos] != 0xE8:
            continue
        dst = func_start + pos + 5 + struct.unpack_from("<i", code, pos + 1)[0]
        if dst == getenv_off and getenv_pos is None:
            getenv_pos = pos
        elif dst == trim_off and getenv_pos is not None and trim_pos is None:
            trim_pos = pos
        elif dst == lower_off and trim_pos is not None and lower_pos is None:
            lower_pos = pos
    if getenv_pos is None or trim_pos is None or lower_pos is None:
        raise SignatureNotFound("unifiedLoginEnabled x64 call chain mismatch")
    if not _has_env_literal(data, pcln, code[:getenv_pos], func_start, "x64", _UNIFIED_LOGIN_ENV):
        raise SignatureNotFound("unifiedLoginEnabled x64 env literal mismatch")
    return state, func_start, fix


def _scan_unified_login_arm64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, bytes]:
    """Locate authclient.unifiedLoginEnabled (arm64) and force it to return false.

    Matches Go's stack-split entry (ldr x16,[x28,#16] ; cmp sp,x16 ; b.ls morestack)
    or our patched entry (mov w0,#0 ; ret), while verifying the body loads
    AGY_UNIFIED_LOGIN and calls os.Getenv -> strings.TrimSpace -> strings.ToLower.
    """
    try:
        func_start, func_end = pcln.find_function(_UNIFIED_LOGIN_SYMBOL, ranges)
    except GoSymbolNotFound:
        raise OptionalGateAbsent("authclient.unifiedLoginEnabled not present") from None
    getenv_off, _ = pcln.find_function(_OS_GETENV_SYMBOL, ranges)
    trim_off, _ = pcln.find_function(_STRINGS_TRIM_SYMBOL, ranges)
    lower_off, _ = pcln.find_function(_STRINGS_LOWER_SYMBOL, ranges)
    code = bytes(data[func_start:func_end])
    orig = struct.pack("<II", 0xF9400B90, 0xEB3063FF)  # ldr x16,[x28,#16] ; cmp sp,x16
    fix = struct.pack("<II", 0x52800000, 0xD65F03C0)   # mov w0,#0 ; ret
    if len(code) < 32:
        raise SignatureNotFound("unifiedLoginEnabled function too small")
    if code[:8] == orig:
        state = "unpatched"
    elif code[:8] == fix:
        state = "patched"
    else:
        raise SignatureNotFound("unifiedLoginEnabled arm64 entry mismatch")
    ins2 = struct.unpack_from("<I", code, 8)[0]
    if (ins2 & 0xFF00001F) != 0x54000009:  # b.ls morestack
        raise SignatureNotFound("unifiedLoginEnabled arm64 stack-check branch mismatch")
    bls_target = 8 + _sign_extend((ins2 >> 5) & 0x7FFFF, 19) * 4
    if not (12 <= bls_target < len(code)):
        raise SignatureNotFound("unifiedLoginEnabled arm64 stack-check target out of bounds")
    getenv_pos = trim_pos = lower_pos = None
    for pos in range(12, len(code) - 3, 4):
        ins = struct.unpack_from("<I", code, pos)[0]
        if (ins & 0xFC000000) != 0x94000000:  # bl target
            continue
        dst = func_start + pos + _sign_extend(ins & 0x03FFFFFF, 26) * 4
        if dst == getenv_off and getenv_pos is None:
            getenv_pos = pos
        elif dst == trim_off and getenv_pos is not None and trim_pos is None:
            trim_pos = pos
        elif dst == lower_off and trim_pos is not None and lower_pos is None:
            lower_pos = pos
    if getenv_pos is None or trim_pos is None or lower_pos is None:
        raise SignatureNotFound("unifiedLoginEnabled arm64 call chain mismatch")
    if not _has_env_literal(data, pcln, code[:getenv_pos], func_start, "arm64", _UNIFIED_LOGIN_ENV):
        raise SignatureNotFound("unifiedLoginEnabled arm64 env literal mismatch")
    return state, func_start, fix


UNIFIED_LOGIN_GATE_X64 = GoGate(
    _scan_unified_login_x64,
    desc="unifiedLoginEnabled=false (x64)",
    arch="x64",
)
UNIFIED_LOGIN_GATE_ARM64 = GoGate(
    _scan_unified_login_arm64,
    desc="unifiedLoginEnabled=false (arm64)",
    arch="arm64",
)
UNIFIED_LOGIN_GATE = MultiGate(UNIFIED_LOGIN_GATE_X64, UNIFIED_LOGIN_GATE_ARM64)


def _find_literal_vas(
    data: bytes | mmap.mmap, pcln: _GoPclntab, literal: bytes
) -> set[int]:
    vas: set[int] = set()
    pos = 0
    while True:
        idx = data.find(literal, pos)
        if idx == -1:
            break
        va = pcln.layout.foff_to_va(idx)
        if va is not None:
            vas.add(va)
        pos = idx + 1
    return vas


def _optional_func_bounds(
    pcln: _GoPclntab, symbol: bytes, ranges: RangeList
) -> tuple[int, int] | None:
    try:
        return pcln.find_function(symbol, ranges)
    except GoSymbolNotFound:
        return None


def _finalize_multi_site_scan(
    matches: Sequence[tuple[str, int, bytes]],
    absent_msg: str,
    mixed_msg: str,
) -> tuple[str, int, tuple[tuple[int, bytes], ...]]:
    if not matches:
        raise OptionalGateAbsent(absent_msg)
    states = {state for state, _, _ in matches}
    if len(states) > 1:
        raise SignatureAmbiguous(mixed_msg)
    edits = tuple(sorted((offset, fix) for _, offset, fix in matches))
    return next(iter(states)), edits[0][0], edits


def _scan_cli_unified_login_x64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, tuple[tuple[int, bytes], ...]]:
    """Flip every CLI env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true) default to false (x64).

    Matches: lea rax,[rip+AGY_UNIFIED_LOGIN] ; mov ebx,17 ; mov ecx,(1|0) ;
    [nop*] ; call env.IsOnOrDefault -> rewrites mov ecx,1 to mov ecx,0.
    """
    try:
        ison_off, _ = pcln.find_function(_CLI_ENV_ISON_SYMBOL, ranges)
    except GoSymbolNotFound:
        raise OptionalGateAbsent("cli/env.IsOnOrDefault not present") from None
    agy_vas = _find_literal_vas(data, pcln, _UNIFIED_LOGIN_ENV)
    if not agy_vas:
        raise OptionalGateAbsent("AGY_UNIFIED_LOGIN literal not present")
    ul_bounds = _optional_func_bounds(pcln, _UNIFIED_LOGIN_SYMBOL, ranges)
    needle = struct.pack("<BI", 0xBB, len(_UNIFIED_LOGIN_ENV))
    fix = b"\xb9\x00\x00\x00\x00"  # mov ecx, 0
    matches: list[tuple[str, int, bytes]] = []
    for r_start, r_end in ranges:
        pos = r_start
        while True:
            idx = data.find(needle, pos, r_end)
            if idx == -1:
                break
            pos = idx + 1
            if idx < r_start + 7 or data[idx - 7:idx - 4] != b"\x48\x8d\x05":
                continue
            p0 = idx - 7
            va = pcln.layout.foff_to_va(p0)
            if va is None:
                continue
            target_va = va + 7 + struct.unpack_from("<i", data, p0 + 3)[0]
            if target_va not in agy_vas:
                continue
            if ul_bounds and ul_bounds[0] <= p0 < ul_bounds[1]:
                continue
            snip = bytes(data[p0 + 12:min(r_end, p0 + 40)])
            if len(snip) >= 10 and snip[0] == 0xB9 and snip[1] in (0, 1) and snip[2:5] == b"\x00\x00\x00":
                cpos = _skip_x64_nops(snip, 5)
                if cpos + 5 <= len(snip) and snip[cpos] == 0xE8:
                    dst = p0 + 12 + cpos + 5 + struct.unpack_from("<i", snip, cpos + 1)[0]
                    if dst == ison_off:
                        state = "unpatched" if snip[1] == 1 else "patched"
                        matches.append((state, p0 + 12, fix))
                        continue
            # If this still calls env.IsOnOrDefault with an unrecognized defaultVal load, abort safely.
            for k in range(len(snip) - 4):
                if snip[k] == 0xE8:
                    dst = p0 + 12 + k + 5 + struct.unpack_from("<i", snip, k + 1)[0]
                    if dst == ison_off:
                        raise SignatureNotFound("CLI unified-login x64 defaultVal encoding mismatch")
    return _finalize_multi_site_scan(
        matches,
        "no CLI AGY_UNIFIED_LOGIN call sites found",
        "mixed patched and unpatched CLI AGY_UNIFIED_LOGIN sites",
    )


def _is_arm64_control_flow(ins: int) -> bool:
    return (
        (ins & 0x7C000000) == 0x14000000      # b / bl
        or (ins & 0xFF000010) == 0x54000000   # b.cond
        or (ins & 0x7E000000) in (0x34000000, 0x36000000)  # cbz/cbnz/tbz/tbnz
        or (ins & 0xFE1F0000) == 0xD61F0000   # br / blr / ret
    )


def _arm64_r2_effect(ins: int) -> tuple[bool, bool]:
    """Return (reads_r2, writes_r2) conservatively for a non-branch ARM64 instruction."""
    if ins == 0xD503201F:  # nop
        return False, False
    if (ins & 0x1F000000) == 0x10000000:  # adr / adrp
        return False, (ins & 31) == 2
    if (ins & 0x1F800000) == 0x12800000:  # movz / movn / movk
        is_movk = (ins & 0x60000000) == 0x60000000
        return is_movk and (ins & 31) == 2, (ins & 31) == 2
    if (ins & 0x1F000000) == 0x11000000 or (ins & 0x1F800000) == 0x12000000:  # add/sub/logic imm
        return ((ins >> 5) & 31) == 2, (ins & 31) == 2
    if (ins & 0x3B000000) in (0x38000000, 0x39000000):  # ldr/str (unsigned/unscaled/pre/post)
        is_store = ((ins >> 22) & 3) == 0
        wb = (ins & 0x01000000) == 0 and ((ins >> 10) & 3) in (1, 3)
        rt, rn = ins & 31, (ins >> 5) & 31
        if is_store:
            return rt == 2 or rn == 2, wb and rn == 2
        return rn == 2, rt == 2 or (wb and rn == 2)
    if (ins & 0x3A000000) == 0x28000000:  # ldp / stp
        is_load = bool(ins & 0x00400000)
        wb = ((ins >> 23) & 3) in (1, 3)
        rt, rt2, rn = ins & 31, (ins >> 10) & 31, (ins >> 5) & 31
        if is_load:
            return rn == 2, rt == 2 or rt2 == 2 or (wb and rn == 2)
        return rt == 2 or rt2 == 2 or rn == 2, wb and rn == 2
    return ((ins >> 5) & 31) == 2 or ((ins >> 16) & 31) == 2, (ins & 31) == 2


def _scan_cli_unified_login_arm64(
    data: bytes | mmap.mmap, pcln: _GoPclntab, ranges: RangeList
) -> tuple[str, int, tuple[tuple[int, bytes], ...]]:
    """Flip every CLI env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true) default to false (arm64).

    Matches: adrp/add x0,AGY_UNIFIED_LOGIN ; movz x1/w1,#17 ; (orr/movz x2/w2,#1 | mov x2,xzr) ;
    bl env.IsOnOrDefault -> rewrites a dedicated defaultVal load to mov x2,xzr (0xAA1F03E2).
    When the compiler hoists and reuses x2=1 before the call (e.g. for a defer flag store),
    rewrites bl env.IsOnOrDefault itself to mov w0,#0 (0x52800000) without disturbing x2.
    """
    try:
        ison_off, _ = pcln.find_function(_CLI_ENV_ISON_SYMBOL, ranges)
    except GoSymbolNotFound:
        raise OptionalGateAbsent("cli/env.IsOnOrDefault not present") from None
    agy_vas = _find_literal_vas(data, pcln, _UNIFIED_LOGIN_ENV)
    if not agy_vas:
        raise OptionalGateAbsent("AGY_UNIFIED_LOGIN literal not present")
    ul_bounds = _optional_func_bounds(pcln, _UNIFIED_LOGIN_SYMBOL, ranges)
    len_needles = (
        struct.pack("<I", 0xD2800001 | (len(_UNIFIED_LOGIN_ENV) << 5)),  # movz x1, #17
        struct.pack("<I", 0x52800001 | (len(_UNIFIED_LOGIN_ENV) << 5)),  # movz w1, #17
    )
    fix = struct.pack("<I", _ARM64_CLI_DEFAULT_FALSE)
    fix_ret_false = struct.pack("<I", _ARM64_CLI_RET_FALSE)
    matches: list[tuple[str, int, bytes]] = []
    seen_sites: set[int] = set()
    for r_start, r_end in ranges:
        candidates: list[int] = []
        for needle in len_needles:
            pos = r_start
            while True:
                idx = data.find(needle, pos, r_end)
                if idx == -1:
                    break
                if (idx - r_start) % 4 == 0:
                    candidates.append(idx)
                pos = idx + 1
        for idx in sorted(set(candidates)):
            if ul_bounds and ul_bounds[0] <= idx < ul_bounds[1]:
                continue
            site_kind: str | None = None
            end_pos: int | None = None
            ret0_hits: list[int] = []
            for pos in range(idx + 4, min(r_end - 3, idx + 28), 4):
                ins = struct.unpack_from("<I", data, pos)[0]
                if (ins & 0xFC000000) == 0x94000000:  # bl target
                    dst = pos + _sign_extend(ins & 0x03FFFFFF, 26) * 4
                    if dst == ison_off:
                        site_kind = "call"
                        end_pos = pos
                    ret0_hits.clear()
                    break
                if ins == _ARM64_CLI_RET_FALSE:
                    ret0_hits.append(pos)
                if _is_arm64_control_flow(ins):
                    break
            if site_kind is None and len(ret0_hits) == 1:
                site_kind = "ret0"
                end_pos = ret0_hits[0]
            if end_pos is None or end_pos in seen_sites:
                continue
            bb_start = idx
            for pos in range(idx - 4, max(r_start, idx - 24) - 1, -4):
                if _is_arm64_control_flow(struct.unpack_from("<I", data, pos)[0]):
                    break
                bb_start = pos
            adrp_pages: dict[int, int] = {}
            x0_is_agy = False
            for pos in range(bb_start, end_pos, 4):
                ins = struct.unpack_from("<I", data, pos)[0]
                if (ins & 0x9F000000) == 0x90000000:  # adrp xRd, page
                    va = pcln.layout.foff_to_va(pos)
                    if va is not None:
                        rd = ins & 0x1F
                        imm = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 0x3)
                        if imm & (1 << 20):
                            imm -= 1 << 21
                        adrp_pages[rd] = (va & ~0xFFF) + (imm << 12)
                elif (ins & 0xFFC0001F) == 0x91000000:  # add x0, xRn, #imm12
                    rn = (ins >> 5) & 0x1F
                    if rn in adrp_pages and (adrp_pages[rn] + ((ins >> 10) & 0xFFF)) in agy_vas:
                        x0_is_agy = True
            if not x0_is_agy:
                continue
            r2_read_after = False
            def_pos: int | None = None
            def_ins: int | None = None
            for pos in range(end_pos - 4, max(r_start, end_pos - 96) - 1, -4):
                ins = struct.unpack_from("<I", data, pos)[0]
                if _is_arm64_control_flow(ins):
                    break
                reads_r2, writes_r2 = _arm64_r2_effect(ins)
                if writes_r2:
                    def_pos, def_ins = pos, ins
                    break
                if reads_r2:
                    r2_read_after = True
            if site_kind == "call":
                seen_sites.add(end_pos)
                if def_pos is not None and def_ins in _ARM64_CLI_DEFAULT_TRUE:
                    if r2_read_after:
                        matches.append(("unpatched", end_pos, fix_ret_false))
                    else:
                        matches.append(("unpatched", def_pos, fix))
                elif def_pos is not None and def_ins == _ARM64_CLI_DEFAULT_FALSE and not r2_read_after:
                    matches.append(("patched", def_pos, fix))
                else:
                    raise SignatureNotFound("CLI unified-login arm64 defaultVal encoding mismatch")
            elif def_pos is not None and def_ins in _ARM64_CLI_DEFAULT_TRUE and r2_read_after:
                seen_sites.add(end_pos)
                matches.append(("patched", end_pos, fix_ret_false))
    return _finalize_multi_site_scan(
        matches,
        "no CLI AGY_UNIFIED_LOGIN call sites found",
        "mixed patched and unpatched CLI AGY_UNIFIED_LOGIN sites",
    )


CLI_UNIFIED_LOGIN_GATE_X64 = GoGate(
    _scan_cli_unified_login_x64,
    desc="CLI AGY_UNIFIED_LOGIN=false (x64)",
    arch="x64",
)
CLI_UNIFIED_LOGIN_GATE_ARM64 = GoGate(
    _scan_cli_unified_login_arm64,
    desc="CLI AGY_UNIFIED_LOGIN=false (arm64)",
    arch="arm64",
)
CLI_UNIFIED_LOGIN_GATE = MultiGate(CLI_UNIFIED_LOGIN_GATE_X64, CLI_UNIFIED_LOGIN_GATE_ARM64)


def extension_default_paths() -> list[str]:
    return _dedup_newest([os.path.join(os.path.expanduser("~"), ".gemini", "bin", _bin("agy"))])


_SEMVER_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _remote_server_version_key(
    path: str,
) -> tuple[int, tuple[int, ...], int, tuple[tuple[int, int | str], ...], float]:
    version = os.path.basename(os.path.dirname(path))
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0.0
    match = _SEMVER_RE.fullmatch(version)
    if not match:
        return (0, (), 0, (), mtime)
    nums = tuple(int(part) for part in match.group(1).split("."))
    pre = match.group(2)
    if pre is None:
        return (1, nums, 1, (), mtime)
    pre_parts: tuple[tuple[int, int | str], ...] = tuple(
        (0, int(tok)) if tok.isdigit() else (1, tok)
        for tok in pre.split(".")
    )
    return (1, nums, 0, pre_parts, mtime)


def _antigravity_server_bins() -> list[str]:
    home = glob.escape(os.path.expanduser("~"))
    pattern = os.path.join(home, ".antigravity-server", "bin", "*", "language_server")
    hits = [path for path in glob.glob(pattern) if os.path.isfile(path)]
    hits.sort(key=_remote_server_version_key, reverse=True)
    return hits


def app_default_bins() -> list[str]:
    if os.name == "nt":
        return find_marker(os.path.join("resources", "bin", "language_server.exe"))
    if sys.platform == "darwin":
        return _posix_find(
            os.path.join("Contents", "Resources", "bin", "language_server"), "antigravity"
        )
    native = _posix_find(os.path.join("resources", "bin", "language_server"), "antigravity")
    remote = _antigravity_server_bins()
    if not remote:
        return native
    seen = {os.path.normcase(os.path.realpath(path)) for path in native}
    for path in remote:
        key = os.path.normcase(os.path.realpath(path))
        if key not in seen:
            seen.add(key)
            native.append(path)
    return native


# IDE
# IDE 2.5.5 macOS arm64: gate recognition reported in issue #8; JavaScript is arch-independent.
# Replace this.<minified field>.isGoogleInternal with true after resetIsTierGCPTos().
IDE_RE = re.compile(rb"(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal")
IDE_DONE = b"resetIsTierGCPTos(),true"
IDE_DONE_RE = re.compile(re.escape(IDE_DONE))


def ide_default_mains() -> list[str]:
    if os.name == "nt":
        return find_marker(os.path.join("resources", "app", "out", "main.js"))
    rel = (
        os.path.join("Contents", "Resources", "app", "out", "main.js")
        if sys.platform == "darwin"
        else os.path.join("resources", "app", "out", "main.js")
    )
    return _posix_find(rel, "antigravity-ide", "antigravity")


def _ide_gate_state(data: bytes | mmap.mmap) -> str:
    ranges = ((0, len(data)),)
    original = _unique_match(IDE_RE, data, ranges, "unpatched IDE gate")
    patched = _unique_match(IDE_DONE_RE, data, ranges, "patched IDE gate")
    if original and patched:
        raise SignatureAmbiguous("both patched and unpatched IDE gates are present")
    if original:
        return "unpatched"
    if patched:
        return "patched"
    raise SignatureNotFound("IDE auth-gate pattern not found (unsupported version?)")


def ide_status(path: str) -> str:
    try:
        with mapped(path) as data:
            return _ide_gate_state(data)
    except (LookupError, OSError, ValueError):
        return "unknown"


def _ide_cache_dirs() -> list[str]:
    """Return JavaScript cache directories invalidated by the patch."""
    home = os.path.expanduser("~")
    if os.name == "nt":
        bases = [
            os.path.expandvars(path)
            for path in (
                r"%USERPROFILE%\scoop\persist\antigravity-ide\data\user-data",
                r"%APPDATA%\Antigravity IDE",
            )
        ]
    elif sys.platform == "darwin":
        bases = [os.path.join(home, "Library", "Application Support", "Antigravity IDE")]
    else:
        cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        bases = [os.path.join(cfg, "Antigravity IDE")]
    dirs: list[str] = []
    for base in bases:
        dirs.extend((
            os.path.join(base, "CachedData"),
            os.path.join(base, "Code Cache", "js"),
        ))
    return dirs


def ide_patch(path: str) -> bool:
    if is_locked(path, "Antigravity IDE"):
        return False
    with open(path, "rb") as file_obj:
        data = file_obj.read()
    try:
        kind = _ide_gate_state(data)
    except LookupError as exc:
        warn(str(exc))
        return False
    if kind == "patched":
        ok("IDE already patched")
        return True
    match = IDE_RE.search(data)
    assert match is not None
    offset = match.end(1)
    bak = make_backup(path)
    try:
        with open(path, "rb") as file_obj:
            current = file_obj.read()
        if current != data or _ide_gate_state(current) != "unpatched":
            raise OSError("target changed before patch write")
        patched, count = IDE_RE.subn(rb"\1true", current, count=1)
        if count != 1:
            raise OSError(f"expected one IDE gate replacement, got {count}")
        with open(path, "wb") as file_obj:
            file_obj.write(patched)
            _fsync_file(file_obj)
        with mapped(path) as verified:
            if _ide_gate_state(verified) != "patched":
                raise OSError("post-write IDE signature verification failed")
    except Exception as exc:
        try:
            shutil.copy2(bak, path)
            rolled_back = _files_equal(path, bak)
        except Exception:
            rolled_back = False
        warn(f"IDE patch failed: {exc}")
        warn(
            "original restored from backup"
            if rolled_back
            else f"automatic rollback failed — restore {os.path.basename(bak)} manually"
        )
        return False
    for cache_dir in _ide_cache_dirs():
        rmtree_quiet(cache_dir)
    _patch_success("IDE", "isGoogleInternal=true", offset)
    return True

# =============================================================================
# Windows Accounts & Credential Storage
# =============================================================================

# Live logins remain opaque: CLI + App + Extension use Credential Manager; IDE uses state.vscdb.
ACCT_PREFIX = "agy-manager:account:"
CRED_SERVICE = "gemini"
CRED_TARGET = "gemini:antigravity"
CRED_USER = "antigravity"
CRED_UNIFIED_TARGET = "gemini:antigravity-unified"
CRED_UNIFIED_USER = "antigravity-unified"
_CRED_SLOTS: tuple[tuple[str, str], ...] = (
    (CRED_TARGET, CRED_USER),
    (CRED_UNIFIED_TARGET, CRED_UNIFIED_USER),
)
_CRED_SLOT_USERS: dict[str, str] = dict(_CRED_SLOTS)
IDE_KEYS = (
    "antigravityUnifiedStateSync.oauthToken",
    "antigravityUnifiedStateSync.userStatus",
    "antigravityUnifiedStateSync.profileUrl",
    "antigravityUnifiedStateSync.modelCredits",
)
_IDE_OAUTH_KEY = IDE_KEYS[0]
_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
# Windows Credential Manager blobs are limited to about 2560 bytes.
_CRED_CHUNK_SIZE = 2000


@functools.lru_cache(maxsize=1)
def _advapi() -> tuple[Any, Any, Any, Any, Any]:
    """Bind the Windows Credential Manager API from advapi32."""
    import ctypes
    from ctypes import wintypes

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_char)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    pcred = ctypes.POINTER(CREDENTIAL)
    advapi.CredReadW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(pcred),
    ]
    advapi.CredWriteW.argtypes = [pcred, wintypes.DWORD]
    advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    advapi.CredEnumerateW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.POINTER(pcred)),
    ]
    advapi.CredFree.argtypes = [ctypes.c_void_p]
    advapi.CredFree.restype = None
    for func in (advapi.CredReadW, advapi.CredWriteW, advapi.CredDeleteW, advapi.CredEnumerateW):
        func.restype = wintypes.BOOL
    return ctypes, wintypes, advapi, CREDENTIAL, pcred


def cred_read(target: str) -> bytes | None:
    ctypes, _, advapi, _, pcred = _advapi()
    ptr = pcred()
    if not advapi.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(ptr)):
        return None
    try:
        return ctypes.string_at(ptr.contents.CredentialBlob, ptr.contents.CredentialBlobSize)
    finally:
        advapi.CredFree(ptr)


def cred_write(target: str, blob: bytes, user: str) -> None:
    ctypes, _, advapi, credential_cls, _ = _advapi()
    buf = ctypes.create_string_buffer(blob, len(blob))
    credential = credential_cls()
    credential.Type = _CRED_TYPE_GENERIC
    credential.TargetName = target
    credential.UserName = user
    credential.CredentialBlobSize = len(blob)
    credential.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))
    credential.Persist = _CRED_PERSIST_LOCAL_MACHINE
    if not advapi.CredWriteW(ctypes.byref(credential), 0):
        raise OSError(f"CredWrite failed (err {ctypes.get_last_error()})")


def cred_delete(target: str) -> bool:
    _, _, advapi, _, _ = _advapi()
    return bool(advapi.CredDeleteW(target, _CRED_TYPE_GENERIC, 0))


def cred_enum(prefix: str) -> list[str]:
    ctypes, wintypes, advapi, _, pcred = _advapi()
    count = wintypes.DWORD()
    array = ctypes.POINTER(pcred)()
    if not advapi.CredEnumerateW(prefix + "*", 0, ctypes.byref(count), ctypes.byref(array)):
        return []
    try:
        return [array[i].contents.TargetName for i in range(count.value)]
    finally:
        advapi.CredFree(array)


def _ide_state_db() -> str | None:
    """Return the newest IDE state database."""
    candidates: list[str] = []
    for base in (
        r"%USERPROFILE%\scoop\persist\antigravity-ide\data\user-data",
        r"%APPDATA%\Antigravity IDE",
    ):
        candidate = os.path.join(os.path.expandvars(base), "User", "globalStorage", "state.vscdb")
        if os.path.isfile(candidate):
            candidates.append(candidate)
    return max(candidates, key=os.path.getmtime) if candidates else None


def ide_read(db: str | None = None) -> dict[str, Any]:
    db_path = db or _ide_state_db()
    if not db_path:
        return {}
    with contextlib.closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        placeholders = ",".join("?" for _ in IDE_KEYS)
        rows = conn.execute(
            f"select key,value from ItemTable where key in ({placeholders})",
            IDE_KEYS,
        )
        return dict(rows)


def ide_write(values: dict[str, Any], db: str | None = None) -> None:
    db_path = db or _ide_state_db()
    if not db_path:
        raise OSError("IDE state.vscdb not found")
    with contextlib.closing(sqlite3.connect(db_path, timeout=2)) as conn:
        cursor = conn.cursor()
        for key in IDE_KEYS:
            if key in values:
                cursor.execute(
                    "insert into ItemTable(key,value) values(?,?) "
                    "on conflict(key) do update set value=excluded.value",
                    (key, values[key]),
                )
            else:
                cursor.execute("delete from ItemTable where key=?", (key,))
        conn.commit()


# Preserve SQLite value types in JSON.
def _enc(value: Any) -> dict[str, Any]:
    if isinstance(value, (bytes, bytearray)):
        return {"b": base64.b64encode(value).decode()}
    return {"s": value}


def _dec(encoded: dict[str, Any]) -> Any:
    return base64.b64decode(encoded["b"]) if "b" in encoded else encoded["s"]


def _unified_session_flag_path() -> str:
    """Return Antigravity's slottedTokenStorage unified-session marker path."""
    return os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-unified-session")


def _set_unified_session_flag(enabled: bool) -> None:
    flag = _unified_session_flag_path()
    if enabled:
        os.makedirs(os.path.dirname(flag), exist_ok=True)
        with open(flag, "ab"):
            pass
    else:
        try:
            os.remove(flag)
        except FileNotFoundError:
            pass


def _cli_cred_target(bundle: dict[str, Any]) -> str:
    target = bundle.get("cred_target")
    if isinstance(target, str) and target in _CRED_SLOT_USERS:
        return target
    return CRED_TARGET


def _read_live_cli_cred() -> tuple[str, bytes] | tuple[None, None]:
    """Read the active CLI/App credential, mirroring Antigravity's slottedTokenStorage."""
    unified_active = os.path.exists(_unified_session_flag_path())
    order = (CRED_UNIFIED_TARGET, CRED_TARGET) if unified_active else (CRED_TARGET, CRED_UNIFIED_TARGET)
    for target in order:
        raw = cred_read(target)
        if raw:
            return target, raw
    return None, None


def _snapshot(target_type: str, ide_db: str | None = None) -> dict[str, Any]:
    saved_at = time.strftime("%Y-%m-%d %H:%M:%S")
    if target_type == "cli-app":
        cred_target, cred = _read_live_cli_cred()
        bundle: dict[str, Any] = {
            "version": 1,
            "type": "cli-app",
            "saved_at": saved_at,
            "cred": base64.b64encode(cred).decode() if cred else None,
        }
        if cred_target == CRED_UNIFIED_TARGET:
            bundle["cred_target"] = cred_target
        return bundle
    if target_type == "ide":
        return {
            "version": 1,
            "type": "ide",
            "saved_at": saved_at,
            "ide": {key: _enc(value) for key, value in ide_read(ide_db).items()},
        }
    raise ValueError(f"unknown target type {target_type}")


def _apply(target_type: str, bundle: dict[str, Any]) -> None:
    if target_type == "cli-app":
        if bundle.get("cred"):
            target = _cli_cred_target(bundle)
            user = _CRED_SLOT_USERS[target]
            cred_write(target, base64.b64decode(bundle["cred"]), user)
            _set_unified_session_flag(target == CRED_UNIFIED_TARGET)
            for other, _ in _CRED_SLOTS:
                if other != target:
                    cred_delete(other)
    elif target_type == "ide":
        ide_values = {key: _dec(val) for key, val in (bundle.get("ide") or {}).items()}
        if ide_values:
            db = _ide_state_db()
            if db:
                ide_write(ide_values, db)
            else:
                info("IDE database not found — skipping IDE token restoration")


def _ide_refresh_token(oauth_token_val: str | bytes | None) -> str | None:
    if not oauth_token_val:
        return None
    try:
        decoded = base64.b64decode(oauth_token_val)
    except Exception:
        return None
    tokens: set[bytes] = set()
    for match in re.finditer(rb"(?<![a-zA-Z0-9_-])[a-zA-Z0-9_-]{32,}(?![a-zA-Z0-9_-])", decoded):
        encoded = match.group(0)
        try:
            raw = base64.urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
        except Exception:
            continue
        tokens.update(tok.group(0) for tok in re.finditer(rb"1//[a-zA-Z0-9_-]+", raw))
    if len(tokens) != 1:
        return None
    return next(iter(tokens)).decode("utf-8")


def _normalize_email(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    email = value.strip().lower()
    local, sep, domain = email.partition("@")
    if not sep or not local or not domain or "@" in domain:
        return None
    if any(ch.isspace() or ord(ch) <= 32 or ord(ch) >= 127 for ch in email):
        return None
    return email


def _jwt_email(token: Any) -> str | None:
    """Extract a verified email claim from a JWT payload without exposing secrets."""
    if not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get("email_verified") is False:
        return None
    return _normalize_email(payload.get("email"))


def _cli_cred_object(bundle: dict[str, Any]) -> dict[str, Any] | None:
    encoded = bundle.get("cred")
    if not encoded:
        return None
    try:
        obj = json.loads(base64.b64decode(encoded))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _account_email(target_type: str, bundle: dict[str, Any]) -> str | None:
    """Extract the canonical account email stored in a credential bundle, if any."""
    if target_type == "cli-app":
        obj = _cli_cred_object(bundle)
        if not obj:
            return None
        return (
            _normalize_email(obj.get("id_token_email"))
            or _jwt_email(obj.get("id_token"))
            or _normalize_email(obj.get("email"))
        )
    return None


def _refresh_token(target_type: str, bundle: dict[str, Any]) -> str | None:
    """Extract the refresh token used to identify a saved profile."""
    if target_type == "cli-app":
        obj = _cli_cred_object(bundle)
        token = obj.get("token") if obj else None
        return token.get("refresh_token") if isinstance(token, dict) else None
    if target_type == "ide":
        ide_data = bundle.get("ide") or {}
        token_val = ide_data.get(_IDE_OAUTH_KEY)
        if not token_val:
            return None
        try:
            return _ide_refresh_token(_dec(token_val))
        except Exception:
            return None
    return None


def _acct_prefix(target_type: str) -> str:
    return f"{ACCT_PREFIX}{target_type}:"


def profile_names(target_type: str) -> list[str]:
    prefix = _acct_prefix(target_type)
    return sorted({target[len(prefix):].rsplit("/", 1)[0] for target in cred_enum(prefix)})


def profile_load(target_type: str, name: str) -> dict[str, Any] | None:
    prefix = _acct_prefix(target_type)
    chunks: list[bytes] = []
    index = 0
    while True:
        raw = cred_read(f"{prefix}{name}/{index}")
        if raw is None:
            break
        chunks.append(raw)
        index += 1
    return json.loads(b"".join(chunks)) if chunks else None


def profile_bundles(target_type: str) -> dict[str, dict[str, Any] | None]:
    """Load every saved profile once for one account operation or UI render."""
    return {name: profile_load(target_type, name) for name in profile_names(target_type)}


def _profile_delete(target_type: str, name: str) -> int:
    prefix = _acct_prefix(target_type)
    index = 0
    deleted = 0
    while cred_delete(f"{prefix}{name}/{index}"):
        deleted += 1
        index += 1
    return deleted


def profile_save(target_type: str, name: str, bundle: dict[str, Any]) -> None:
    prefix = _acct_prefix(target_type)
    _profile_delete(target_type, name)
    data = json.dumps(bundle).encode("utf-8")
    parts = [
        data[offset:offset + _CRED_CHUNK_SIZE]
        for offset in range(0, len(data), _CRED_CHUNK_SIZE)
    ] or [b""]
    for index, part in enumerate(parts):
        cred_write(f"{prefix}{name}/{index}", part, name)


def _match_saved_account(
    target_type: str,
    live: dict[str, Any],
    profiles: dict[str, dict[str, Any] | None],
    *,
    match_access: bool = False,
) -> str | None:
    """Match a live login to a saved profile by refresh token, unique email, or access token."""
    live_refresh = _usage_token(_refresh_token(target_type, live))
    if live_refresh:
        for name, bundle in profiles.items():
            if bundle and _refresh_token(target_type, bundle) == live_refresh:
                return name
    live_email = _account_email(target_type, live)
    if live_email:
        email_matches = [
            name
            for name, bundle in profiles.items()
            if bundle and _account_email(target_type, bundle) == live_email
        ]
        if len(email_matches) == 1:
            return email_matches[0]
    if match_access and not live_refresh:
        try:
            live_access = _usage_auth(target_type, live)[0]
        except UsageError:
            live_access = None
        if live_access:
            for name, bundle in profiles.items():
                if not bundle:
                    continue
                try:
                    if _usage_auth(target_type, bundle)[0] == live_access:
                        return name
                except UsageError:
                    pass
    return None


_UNSET: Any = object()


def current_account(
    target_type: str,
    profiles: dict[str, dict[str, Any] | None] | None = None,
    *,
    live: Any = _UNSET,
) -> str | None:
    """Match the live login to a saved profile."""
    if target_type not in ("cli-app", "ide"):
        return None
    live_bundle = _usage_live_bundle(target_type) if live is _UNSET else live
    if live_bundle is None:
        return None
    if not (_usage_token(_refresh_token(target_type, live_bundle)) or _account_email(target_type, live_bundle)):
        return None
    loaded = profile_bundles(target_type) if profiles is None else profiles
    return _match_saved_account(target_type, live_bundle, loaded)


def _is_binary_running(path: str) -> bool:
    """Return True if the executable at path appears to be running."""
    if os.name == "nt":
        return is_locked(path)
    if sys.platform.startswith("linux"):
        target = os.path.realpath(path)
        try:
            entries = os.listdir("/proc")
        except OSError:
            entries = None
        if entries is not None:
            for entry in entries:
                if not entry.isdigit():
                    continue
                try:
                    if os.path.realpath(os.readlink(f"/proc/{entry}/exe")) == target:
                        return True
                except OSError:
                    continue
            return False
        try:
            with open(path, "r+b"):
                return False
        except OSError as exc:
            return exc.errno == errno.ETXTBSY
    if sys.platform == "darwin":
        target = os.path.realpath(path)
        candidates = {path, target}
        try:
            res = subprocess.run(
                ["/bin/ps", "-axo", "pid=,comm="],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        if res.returncode != 0:
            return False
        proc_pidpath: Any = None
        buf: Any = None
        try:
            import ctypes

            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            proc_pidpath = lib.proc_pidpath
            proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            proc_pidpath.restype = ctypes.c_int
            buf = ctypes.create_string_buffer(4096)
        except (OSError, AttributeError):
            proc_pidpath = None
        for line in res.stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split(None, 1)
            pid_str = parts[0]
            comm = parts[1].strip() if len(parts) > 1 else ""
            if comm in candidates or (comm.startswith("/") and os.path.realpath(comm) == target):
                return True
            if proc_pidpath is not None and buf is not None and pid_str.isdigit():
                length = proc_pidpath(int(pid_str), buf, 4096)
                if length > 0:
                    exe = os.fsdecode(buf.value)
                    if exe in candidates or os.path.realpath(exe) == target:
                        return True
        return False
    return is_locked(path)


def _accounts_busy(
    target_type: str, overrides: dict[str, str | None] | None = None
) -> list[str]:
    """Return apps that may cache or lock the active login."""
    busy: list[str] = []
    if target_type == "cli-app":
        checked: dict[str, bool] = {}
        for target, label in (("app", "App"), ("cli", "CLI"), ("extension", "Extension")):
            path = resolve(target, (overrides or {}).get(target))
            if not path:
                continue
            key = os.path.normcase(os.path.realpath(path))
            if key not in checked:
                checked[key] = _is_binary_running(path)
            if checked[key]:
                busy.append(label)
    elif target_type == "ide":
        db = _ide_state_db()
        if db:
            try:
                with contextlib.closing(sqlite3.connect(db, timeout=0.3)) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.rollback()
            except sqlite3.OperationalError:
                busy.append("IDE")
    return busy


def _sync_current_profile(target_type: str, current: str | None, note: str) -> None:
    if not current:
        return
    try:
        profile_save(target_type, current, _snapshot(target_type))
        info(f"synced '{current}' {note}")
    except Exception as exc:
        warn(f"couldn't sync '{current}': {exc}")


def acct_list(target_type: str) -> int:
    profiles = profile_bundles(target_type)
    if not profiles:
        info(f"no saved accounts yet - use 'accounts {target_type} save <name>'")
        return 0
    current = current_account(target_type, profiles)
    for name, bundle in profiles.items():
        saved_at = (bundle or {}).get("saved_at", "?")
        marker = "* " if name == current else "  "
        ok(f"{marker}{name}   (saved {saved_at})")
    if current is None:
        info("the current live login is not saved as any profile")
    return 0


def acct_current(target_type: str) -> int:
    current = current_account(target_type)
    if current:
        ok(f"active account: {current}")
    else:
        info("current login is not saved as a profile")
    return 0


def acct_save(target_type: str, name: str) -> int:
    if "/" in name:
        warn("account name can't contain '/'")
        return 1
    if target_type == "cli-app":
        snap = _snapshot(target_type)
        if not snap["cred"]:
            warn("no active login found to save - log in to Antigravity first")
            return 1
    elif target_type == "ide":
        db = _ide_state_db()
        if not db:
            warn("IDE database not found")
            return 1
        snap = _snapshot(target_type, db)
        if not any(snap["ide"].values()):
            warn("no active login found to save - log in to Antigravity IDE first")
            return 1
    else:
        raise ValueError(f"unknown target type {target_type}")
    profile_save(target_type, name, snap)
    ok(f"saved current login as '{name}'")
    return 0


def acct_use(target_type: str, name: str) -> int:
    profiles = profile_bundles(target_type)
    target = profiles.get(name)
    if target is None:
        warn(f"no saved account '{name}' (see 'accounts {target_type} list')")
        return 1
    busy = _accounts_busy(target_type)
    if busy:
        warn(f"close {', '.join(busy)} first - the token is cached in memory while running")
        return 1
    current = current_account(target_type, profiles)
    if current and current != name:
        _sync_current_profile(target_type, current, "before switching")
    try:
        _apply(target_type, target)
    except sqlite3.OperationalError:
        warn("IDE database is locked - close Antigravity IDE and retry")
        return 1
    ok(f"switched to '{name}' - (re)start Antigravity to use it")
    return 0


def acct_rm(target_type: str, name: str) -> int:
    if _profile_delete(target_type, name):
        ok(f"removed account '{name}'")
        return 0
    warn(f"no saved account '{name}'")
    return 1


def acct_rename(target_type: str, old_name: str, new_name: str) -> int:
    if "/" in new_name:
        warn("new name can't contain '/'")
        return 1
    profiles = profile_bundles(target_type)
    target = profiles.get(old_name)
    if target is None:
        warn(f"no saved account '{old_name}'")
        return 1
    if new_name in profiles:
        warn(f"account '{new_name}' already exists")
        return 1
    profile_save(target_type, new_name, target)
    _profile_delete(target_type, old_name)
    ok(f"renamed account '{old_name}' to '{new_name}'")
    return 0


def acct_logout(target_type: str) -> int:
    """Clear the live login locally without revoking its refresh token."""
    busy = _accounts_busy(target_type)
    if busy:
        warn(f"close {', '.join(busy)} first - the token is cached in memory while running")
        return 1
    _sync_current_profile(target_type, current_account(target_type), "first")

    if target_type == "cli-app":
        for target, _ in _CRED_SLOTS:
            cred_delete(target)
        _set_unified_session_flag(False)
        ok(
            "live CLI + App + Extension login cleared locally (NOT revoked) - "
            "launch Antigravity, sign into the next account, then `accounts cli-app save <name>`"
        )
    elif target_type == "ide":
        try:
            db = _ide_state_db()
            if db:
                ide_write({}, db)
        except sqlite3.OperationalError:
            warn("IDE database is locked - close Antigravity IDE and retry")
            return 1
        ok(
            "live IDE login cleared locally (NOT revoked) - "
            "launch Antigravity IDE, sign into the next account, then `accounts ide save <name>`"
        )
    return 0


# =============================================================================
# Quota & Usage Client
# =============================================================================

# CLI 1.5.28 and App 2.39.0: CodeAssistClient.fetchRetrieveUserQuotaSummary
# marshals RetrieveUserQuotaSummaryRequest as JSON and POSTs to daily-cloudcode-pa.
# The backend gates the Gemini Models summary group on the aidev_client + cl User-Agent tokens.
# Public installed-app OAuth configuration also used by IDE getOAuth2Config;
# these identify Google's shipped client, not private account credentials.
_USAGE_URL = "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
_USAGE_USER_AGENT = "antigravity (aidev_client; cl=999999999)"
_USAGE_OAUTH_URL = "https://oauth2.googleapis.com/token"
_USAGE_OAUTH_ID = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
_USAGE_OAUTH_SECRET = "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"
_USAGE_UNIFIED_OAUTH_FUNC = b"codeassistclient.UnifiedOAuthConfig"
_USAGE_UNIFIED_CID_RE = re.compile(rb"^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com")
_USAGE_UNIFIED_SECRET_RE = re.compile(rb"^GOCSPX-[A-Za-z0-9_-]{28}")
_USAGE_AICODE_SCOPE = "https://www.googleapis.com/auth/aicode"
_USAGE_TIMEOUT = 15
_USAGE_MAX_RESPONSE = 1024 * 1024


class UsageError(Exception):
    """Only fixed, credential-free messages may cross the usage boundary."""


class _UsageHTTPError(UsageError):
    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__(f"usage service returned HTTP {status}")


class _UsageNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        # Do not forward OAuth credentials or bearer headers to a redirected host.
        del req, fp, code, msg, headers, newurl
        return None


def _usage_post(
    url: str, data: dict[str, Any] | bytes, token: str | None = None
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json", "User-Agent": _USAGE_USER_AGENT}
    if isinstance(data, dict):
        payload = json.dumps(data).encode("utf-8")
    else:
        payload = data
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        request = urllib.request.Request(url, data=payload, headers=headers)
        opener = urllib.request.build_opener(_UsageNoRedirect())
        with opener.open(request, timeout=_USAGE_TIMEOUT) as response:
            raw = response.read(_USAGE_MAX_RESPONSE + 1)
        if len(raw) > _USAGE_MAX_RESPONSE:
            raise UsageError("usage response is too large")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise UsageError("unsupported usage response")
        return result
    except urllib.error.HTTPError as exc:
        status = exc.code
        exc.close()
        raise _UsageHTTPError(status) from None
    except (OSError, ValueError, urllib.error.URLError):
        # Exception text and response bodies can contain tokens; never expose them.
        raise UsageError("could not read usage service (network or response error)") from None


def _usage_timestamp(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.timestamp() if dt.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _usage_token(value: Any) -> str | None:
    if isinstance(value, str) and value and all(32 < ord(ch) < 127 for ch in value):
        return value
    return None


def _unified_oauth_from_data(
    data: bytes | mmap.mmap, ranges: RangeList, arch: str
) -> tuple[str, str] | None:
    """Extract Antigravity's installed-app UnifiedOAuthConfig client ID and secret."""
    pcln = _GoPclntab.parse(data, arch)
    if pcln is None:
        return None
    fn = pcln.find_function(_USAGE_UNIFIED_OAUTH_FUNC, ranges)
    if fn is None:
        return None
    fstart, fend = fn
    fva = pcln.layout.foff_to_va(fstart)
    if fva is None:
        return None
    code = data[fstart:fend]
    va_targets = _code_va_targets(code, fva, arch)
    if not va_targets:
        return None

    cids: set[str] = set()
    secrets: set[str] = set()
    for va in va_targets:
        fo = pcln.layout.va_to_foff(va)
        if fo is None:
            continue
        snip = data[fo:fo + 128]
        cid_match = _USAGE_UNIFIED_CID_RE.match(snip)
        if cid_match:
            cids.add(cid_match.group(0).decode("ascii"))
            continue
        secret_match = _USAGE_UNIFIED_SECRET_RE.match(snip)
        if secret_match:
            secrets.add(secret_match.group(0).decode("ascii"))
    if len(cids) == 1 and len(secrets) == 1:
        return next(iter(cids)), next(iter(secrets))
    return None


@functools.lru_cache(maxsize=8)
def _unified_oauth_from_file(path: str, mtime_ns: int, size: int) -> tuple[str, str] | None:
    del mtime_ns, size
    try:
        ranges, arch = executable_info(path)
        if arch not in ("x64", "arm64"):
            return None
        with open(path, "rb") as file_obj, mmap.mmap(file_obj.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return _unified_oauth_from_data(mm, ranges, arch)
    except (OSError, ValueError):
        return None


def _unified_oauth_client() -> tuple[str, str] | None:
    seen: set[str] = set()
    for target in ("app", "cli", "extension"):
        path = resolve(target, None)
        if not path or not os.path.isfile(path):
            continue
        key = os.path.normcase(os.path.realpath(path))
        if key in seen:
            continue
        seen.add(key)
        try:
            st = os.stat(path)
        except OSError:
            continue
        result = _unified_oauth_from_file(path, st.st_mtime_ns, st.st_size)
        if result is not None:
            return result
    return None


def _usage_refresh(refresh_token: str | None, *, unified: bool = False) -> str:
    if not refresh_token:
        raise UsageError("no usable OAuth token; sign in and save this profile again")
    if unified:
        client = _unified_oauth_client()
        if client is None:
            raise UsageError("unified OAuth client unavailable; ensure Antigravity 2.41+ is installed")
        client_id, client_secret = client
    else:
        client_id, client_secret = _USAGE_OAUTH_ID, _USAGE_OAUTH_SECRET
    form = {
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    if unified:
        form["scope"] = _USAGE_AICODE_SCOPE
    payload = urllib.parse.urlencode(form).encode("ascii")
    try:
        result = _usage_post(_USAGE_OAUTH_URL, payload)
    except _UsageHTTPError as exc:
        if exc.status in (400, 401, 403):
            raise UsageError("OAuth refresh rejected; sign in and save this profile again") from None
        raise UsageError(f"OAuth service returned HTTP {exc.status}") from None
    access = _usage_token(result.get("access_token"))
    if not access:
        raise UsageError("OAuth service did not return a usable access token")
    return access


def _usage_auth(target_type: str, bundle: dict[str, Any]) -> tuple[str | None, str | None, float | None]:
    """Read saved credentials in memory; never install or rewrite the live login."""
    access: str | None = None
    refresh: str | None = None
    expiry: float | None = None
    try:
        if target_type == "cli-app":
            credentials = json.loads(base64.b64decode(bundle.get("cred") or "", validate=True))
            token = credentials.get("token", {})
            access = _usage_token(token.get("access_token"))
            refresh = _usage_token(token.get("refresh_token"))
            expiry = _usage_timestamp(token.get("expiry"))
        elif target_type == "ide":
            refresh = _usage_token(_refresh_token(target_type, bundle))
        else:
            raise UsageError("unsupported account type")
    except (ValueError, TypeError, AttributeError):
        raise UsageError(
            "saved OAuth data is unreadable; sign in and save this profile again"
        ) from None
    return access, refresh, expiry


def _parse_usage(response: Any) -> list[dict[str, Any]]:
    """Parse QuotaSummary groups from aicode quota_status.proto or legacy quota_summary.proto."""
    if not isinstance(response, dict):
        raise UsageError("unsupported quota summary response")
    body = (
        response["quotaSummary"]
        if isinstance(response.get("quotaSummary"), dict)
        else response.get("response", response)
    )
    if not isinstance(body, dict) or not isinstance(body.get("groups"), list):
        raise UsageError("quota summary unavailable in this response")
    groups: list[dict[str, Any]] = []
    for index, group in enumerate(body["groups"], 1):
        if not isinstance(group, dict) or not isinstance(group.get("buckets", []), list):
            continue
        raw_label = group.get("displayName")
        label = raw_label if isinstance(raw_label, str) and raw_label.strip() else f"Quota group {index}"
        label = "".join(ch if ch.isprintable() else " " for ch in label)[:80]
        windows: dict[str, dict[str, Any] | None] = {"5h": None, "weekly": None}
        seen: set[str] = set()
        for bucket in group.get("buckets", []):
            if not isinstance(bucket, dict):
                continue
            window = bucket.get("refreshWindowLabel")
            if window is None:
                window = bucket.get("window")
            if not isinstance(window, str) or window not in windows:
                continue
            if window in seen:
                windows[window] = None  # Ambiguous: don't silently pick one bucket.
                continue
            seen.add(window)
            fraction = bucket.get("remainingFraction")
            if (
                isinstance(fraction, bool)
                or not isinstance(fraction, (int, float))
                or not 0 <= fraction <= 1
                or not math.isfinite(fraction)
            ):
                fraction = None
            windows[window] = {
                "fraction": fraction,
                "reset": _usage_timestamp(bucket.get("resetTime")),
                "disabled": bucket.get("disabled") is True,
            }
        groups.append({"name": label, "windows": windows})
    return groups


def _profile_usage(target_type: str, bundle: dict[str, Any]) -> list[dict[str, Any]]:
    access, refresh, expiry = _usage_auth(target_type, bundle)
    unified = target_type == "cli-app" and _cli_cred_target(bundle) == CRED_UNIFIED_TARGET
    refreshed = False
    if not access or (expiry is not None and expiry <= time.time() + 30):
        access = _usage_refresh(refresh, unified=unified)
        refreshed = True
    try:
        response = _usage_post(_USAGE_URL, {}, access)
    except _UsageHTTPError as exc:
        retryable = exc.status == 401 or (unified and exc.status == 403)
        if not retryable or refreshed or not refresh:
            raise
        response = _usage_post(_USAGE_URL, {}, _usage_refresh(refresh, unified=unified))
    return _parse_usage(response)


def _usage_fingerprint(bundle: dict[str, Any]) -> bytes:
    data = {key: value for key, value in bundle.items() if key != "saved_at"}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).digest()


def _usage_live_bundle(target_type: str) -> dict[str, Any] | None:
    if target_type == "ide":
        db = _ide_state_db()
        if not db:
            return None
        bundle = _snapshot(target_type, db)
        oauth = bundle["ide"].get(_IDE_OAUTH_KEY)
        return bundle if oauth and _dec(oauth) else None
    bundle = _snapshot(target_type)
    return bundle if bundle.get("cred") else None


def _usage_profiles(
    target_type: str,
    profiles: dict[str, dict[str, Any] | None] | None = None,
) -> tuple[dict[str | None, dict[str, Any] | None], str | None]:
    """Read the live login once; None is a collision-free key for an unsaved login."""
    loaded = profile_bundles(target_type) if profiles is None else profiles
    resolved: dict[str | None, dict[str, Any] | None] = dict(loaded)
    live = _usage_live_bundle(target_type)
    if live is None:
        return resolved, None
    matched = _match_saved_account(target_type, live, loaded, match_access=True)
    if matched is not None:
        resolved[matched] = live
        return resolved, matched
    return {None: live, **resolved}, None


def _check_usage(
    target_type: str,
    profiles: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str | None, dict[str, Any]]:
    resolved, current = _usage_profiles(target_type, profiles)
    results = _collect_usage(target_type, resolved)
    for name, result in results.items():
        result["active"] = name == current
    return results


def _usage_account_label(name: str | None) -> str:
    return "Current · unsaved" if name is None else name


def _collect_usage(
    target_type: str, profiles: dict[str | None, dict[str, Any] | None]
) -> dict[str | None, dict[str, Any]]:
    def fetch(item: tuple[str | None, dict[str, Any] | None]) -> tuple[str | None, dict[str, Any]]:
        name, bundle = item
        safe_bundle = bundle or {}
        result: dict[str, Any] = {
            "groups": [],
            "error": None,
            "fingerprint": _usage_fingerprint(safe_bundle),
        }
        try:
            result["groups"] = _profile_usage(target_type, safe_bundle)
        except UsageError as exc:
            result["error"] = str(exc)
        except Exception:
            result["error"] = "could not check this profile"
        result["checked_at"] = time.time()
        return name, result

    # Only in-memory results for this check; no credential or quota cache on disk.
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(fetch, profiles.items()))


def _usage_quota_label(bucket: dict[str, Any] | None, compact: bool = False) -> str:
    if bucket is None:
        return "no data"
    fraction = bucket["fraction"]
    if bucket["disabled"]:
        return "unavailable"
    if fraction is None:
        return "no data"
    if fraction == 0:
        return "0% (limited)" if compact else "0% [RATE-LIMITED]"
    return f"{fraction * 100:.1f}%"


def _usage_cells(bucket: dict[str, Any] | None, now: float) -> tuple[str, str]:
    quota = _usage_quota_label(bucket)
    if bucket is None:
        return quota, "not reported"
    reset = bucket["reset"]
    if reset is None:
        return quota, "not reported"
    seconds = max(0, math.ceil(reset - now))
    minutes = math.ceil(seconds / 60)
    days, hours = divmod(minutes // 60, 24)
    if days:
        timer = f"{days}d {hours}h"
    elif hours:
        timer = f"{hours}h {minutes % 60}m"
    elif minutes:
        timer = f"{minutes}m"
    else:
        timer = "reset due; refresh to confirm"
    try:
        dt = datetime.datetime.fromtimestamp(reset, datetime.timezone.utc).astimezone()
    except (ValueError, OverflowError, OSError):
        return quota, "not reported"
    local = dt.strftime("%Y-%m-%d %H:%M %z")
    return quota, f"{timer} ({local})"


def acct_usage(target_type: str, name: str | None = None) -> int:
    # A named check reads only that profile; an all-account check loads each once.
    if name is None:
        profiles, current = _usage_profiles(target_type)
    else:
        loaded = profile_load(target_type, name)
        if loaded is None:
            warn(f"no saved account '{name}' (see 'accounts {target_type} list')")
            return 1
        profiles = {name: loaded}
        live = _usage_live_bundle(target_type)
        current = (
            _match_saved_account(target_type, live, {name: loaded}, match_access=True)
            if live is not None
            else None
        )
        if current == name and live is not None:
            profiles[name] = live
    if not profiles:
        info("no active login or saved accounts - log in to Antigravity first")
        return 0
    results = _collect_usage(target_type, profiles)
    now = time.time()
    for account, result in results.items():
        marker = "* " if account == current else "  "
        info(f"{marker}{_usage_account_label(account)}")
        if result["error"]:
            warn(result["error"])
            continue
        if not result["groups"]:
            info("no quota data returned")
        for group in result["groups"]:
            info(group["name"])
            for window, label in (("5h", "5-Hour"), ("weekly", "Weekly")):
                quota, reset = _usage_cells(group["windows"][window], now)
                info(f"  {label}: {quota} remaining; reset: {reset}")
    return int(any(result["error"] for result in results.values()))


def _startup_usage() -> dict[str, Any]:
    if os.name != "nt":
        return {}
    results: dict[str, Any] = {"_errors": []}
    for target_type in ("cli-app", "ide"):
        try:
            results[target_type] = _check_usage(target_type)
        except Exception:
            # Credential Manager failure must not prevent patching or reveal a blob.
            results[target_type] = {}
            results["_errors"].append(
                f"could not read {target_type} accounts for startup quota check"
            )
    return results


# =============================================================================
# macOS Isolated Desktop Profiles (ASAR & Credential Namespacing)
# =============================================================================

_DESKTOP_PROFILE_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
_DESKTOP_PROFILE_ID_PREFIX = "com.parsa.agy-profile."
_DESKTOP_SUPPORTED_VERSION = "2.19.1"
_DESKTOP_TOKEN_FALLBACK = b"jetski-standalone-oauth-token"
_ASAR_MAX_HEADER_SIZE = 32 * 1024 * 1024
_ASAR_BLOCK_SIZE = 4 * 1024 * 1024


def _desktop_profiles_root() -> str:
    return os.path.expanduser("~/Library/Application Support/agy-manager/profiles")


# App 2.19.1 macOS arm64: adrp/add x3 load the fallback filename;
# mov x4,#29 supplies its length before filepath.Join. Use a 28-byte private
# filename instead. The ADRP displacement varies with the executable layout.
DESKTOP_TOKEN_GATE_ARM64 = Gate(
    rb"[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..[\x90\xb0\xd0\xf0]\x63\xc8\x3d\x91"
    rb"\xa4\x03\x80\xd2\xe3\x93\x06\xa9\xe0\x23\x01\x91\xe1\x07\x40\xb2"
    rb"\xe2\x03\x01\xaa...[\x94-\x97]\xe1\x83\x03\xa9",
    rb"[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..[\x90\xb0\xd0\xf0]\x63\xc8\x3d\x91"
    rb"\x84\x03\x80\xd2\xe3\x93\x06\xa9\xe0\x23\x01\x91\xe1\x07\x40\xb2"
    rb"\xe2\x03\x01\xaa...[\x94-\x97]\xe1\x83\x03\xa9",
    b"\x84\x03\x80\xd2",
    offset=8,
    desc="private fallback credential filename",
    arch="arm64",
)


def _desktop_token_name(profile: str) -> bytes:
    digest = hashlib.sha256(os.path.realpath(profile).encode()).hexdigest()[:16]
    return f"agy-profile-{digest}".encode("ascii")


def _desktop_token_location(
    data: bytes | mmap.mmap, ranges: RangeList, arch: str | None
) -> tuple[str, int, int]:
    if arch != "arm64" or data[:4] != _MACHO_64_MAGICS[0]:
        raise ValueError(
            f"credential-isolated profiles currently require verified macOS ARM64 {_DESKTOP_SUPPORTED_VERSION}"
        )
    state, write_offset, _ = DESKTOP_TOKEN_GATE_ARM64.resolve(data, ranges, arch)
    instruction_offset = write_offset - 8
    segments: list[tuple[int, int, int]] = []
    pos = 32
    command_count = struct.unpack_from("<I", data, 16)[0]
    for _ in range(command_count):
        command, size = struct.unpack_from("<II", data, pos)
        if command == _MACHO_LC_SEGMENT_64:
            vm, _, file_offset, file_size = struct.unpack_from("<QQQQ", data, pos + 24)
            segments.append((vm, file_offset, file_size))
        pos += size
    instruction_addresses = [
        vm + instruction_offset - off
        for vm, off, size in segments
        if off <= instruction_offset < off + size
    ]
    if len(instruction_addresses) != 1:
        raise ValueError("ambiguous credential constructor address")
    adrp, add = struct.unpack_from("<II", data, instruction_offset)
    displacement = ((adrp >> 5) & 0x7FFFF) << 2 | ((adrp >> 29) & 3)
    if displacement & (1 << 20):
        displacement -= 1 << 21
    address = (instruction_addresses[0] & ~0xFFF) + (displacement << 12) + ((add >> 10) & 0xFFF)
    token_len = len(_DESKTOP_TOKEN_FALLBACK)
    locations = [
        off + address - vm
        for vm, off, size in segments
        if vm <= address and address + token_len <= vm + size
    ]
    if len(locations) != 1:
        raise ValueError("ambiguous credential filename address")
    return state, write_offset, locations[0]


def _desktop_namespace_credentials(path: str, profile: str, check_only: bool = False) -> None:
    ranges, arch = executable_info(path)
    token_len = len(_DESKTOP_TOKEN_FALLBACK)
    with mapped(path) as data:
        state, write_offset, name_offset = _desktop_token_location(data, ranges, arch)
        current = data[name_offset:name_offset + token_len]
    private = _desktop_token_name(profile) + b"\0"
    if state == "patched":
        if current != private:
            raise ValueError("credential namespace belongs to a different profile")
        return
    if current != _DESKTOP_TOKEN_FALLBACK:
        raise ValueError("unsupported credential fallback filename")
    if check_only:
        raise ValueError(
            "profile needs credential isolation repair — close its window, "
            "then run accounts app repair <name>"
        )
    with _mac_staged_binary(path) as backup, _mac_staged_binary(path) as staged:
        shutil.copy2(path, backup)
        if not _files_equal(path, backup):
            raise OSError("credential isolation backup verification failed")
        shutil.copy2(backup, staged)
        with open(staged, "r+b") as file_obj:
            data = file_obj.read()
            if (
                _desktop_token_location(data, ranges, arch) != (state, write_offset, name_offset)
                or data[name_offset:name_offset + token_len] != current
            ):
                raise OSError("credential constructor changed before write")
            file_obj.seek(name_offset)
            file_obj.write(private)
            file_obj.seek(write_offset)
            file_obj.write(DESKTOP_TOKEN_GATE_ARM64.fix)
            _fsync_file(file_obj)
        _desktop_namespace_credentials(staged, profile, check_only=True)
        # Rescan the installed copy before replacing it; the source is read-only.
        with mapped(path) as data:
            if (
                _desktop_token_location(data, ranges, arch) != (state, write_offset, name_offset)
                or data[name_offset:name_offset + token_len] != current
                or not _files_equal(path, backup)
            ):
                raise OSError("credential constructor changed before replacement")
        os.replace(staged, path)
        try:
            _desktop_namespace_credentials(path, profile, check_only=True)
        except Exception:
            _copy_binary(backup, path)
            if not _files_equal(backup, path):
                raise OSError("credential namespace rollback verification failed")
            raise


def _desktop_profile_path(name: str) -> str:
    if not _DESKTOP_PROFILE_NAME_RE.fullmatch(name):
        raise ValueError("profile names must use 1–48 lowercase letters, digits, underscores or hyphens")
    root = _desktop_profiles_root()
    path = os.path.join(root, name)
    if os.path.realpath(path) != os.path.join(os.path.realpath(root), name):
        raise ValueError("profile directory must not be a symlink")
    return path


def _desktop_profile_namespace_credentials(app: str, profile: str) -> None:
    server = os.path.join(app, "Contents", "Resources", "bin", "language_server")
    for path in (server, server + BAK):
        if path == server or os.path.lexists(path):
            if os.path.islink(path):
                raise ValueError("profile backend and backup must not be symlinks")
            _desktop_namespace_credentials(path, profile)


def _asar_read(path: str) -> tuple[dict[str, Any], bytes]:
    with open(path, "rb") as file_obj:
        prefix = file_obj.read(16)
        if len(prefix) != 16:
            raise ValueError("truncated ASAR header")
        size, header_size, payload_size, json_size = struct.unpack("<4I", prefix)
        if (
            size != 4
            or header_size != payload_size + 4
            or not 0 < json_size <= payload_size - 4 <= _ASAR_MAX_HEADER_SIZE
        ):
            raise ValueError("unsupported ASAR header")
        header = json.loads(file_obj.read(json_size))
        file_obj.seek(8 + header_size)
        return header, file_obj.read()


def _asar_entry(header: dict[str, Any], name: str) -> dict[str, Any]:
    item = header
    for part in name.split("/"):
        item = item["files"][part]
    if "offset" not in item or item.get("unpacked") or "link" in item:
        raise ValueError(f"unsupported ASAR entry: {name}")
    return item


def _asar_content(header: dict[str, Any], payload: bytes, name: str) -> str:
    item = _asar_entry(header, name)
    offset, size = int(item["offset"]), item["size"]
    if offset < 0 or size < 0 or offset + size > len(payload):
        raise ValueError("ASAR entry outside payload")
    data = payload[offset:offset + size]
    integrity = item.get("integrity")
    if integrity and (
        integrity.get("algorithm") != "SHA256"
        or hashlib.sha256(data).hexdigest() != integrity.get("hash")
    ):
        raise ValueError(f"ASAR integrity verification failed: {name}")
    return data.decode("utf-8")


def _asar_write(
    path: str, header: dict[str, Any], payload: bytes, replacements: dict[str, str]
) -> str:
    for name, content in replacements.items():
        item = _asar_entry(header, name)
        data = content.encode("utf-8")
        item.update(offset=str(len(payload)), size=len(data))
        item["integrity"] = {
            "algorithm": "SHA256",
            "hash": hashlib.sha256(data).hexdigest(),
            "blockSize": _ASAR_BLOCK_SIZE,
            "blocks": [
                hashlib.sha256(data[i:i + _ASAR_BLOCK_SIZE]).hexdigest()
                for i in range(0, len(data), _ASAR_BLOCK_SIZE)
            ],
        }
        payload += data
    raw = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    padded = raw + b"\0" * (-len(raw) % 4)
    pickle = struct.pack("<II", len(padded) + 4, len(raw)) + padded
    with open(path, "wb") as file_obj:
        file_obj.write(struct.pack("<II", 4, len(pickle)) + pickle + payload)
        _fsync_file(file_obj)
    return hashlib.sha256(raw).hexdigest()


def _desktop_profile_scripts(
    archive: str, name: str
) -> tuple[dict[str, Any], bytes, dict[str, str]]:
    header, payload = _asar_read(archive)
    target_scripts = ("dist/main.js", "dist/paths.js", "dist/languageServer.js", "dist/updater.js")
    scripts = {entry: _asar_content(header, payload, entry) for entry in target_scripts}

    if scripts["dist/main.js"].count("electron_1.app.requestSingleInstanceLock()") != 1:
        raise ValueError("unsupported desktop instance-lock layout")
    bootstrap = (
        '"use strict";\n'
        'const agyProfileRoot = require("path").resolve(process.resourcesPath, "../../..");\n'
        "process.umask(0o077);\n"
        'const agyProfileApp = require("electron").app;\n'
        f"agyProfileApp.setName({json.dumps('Antigravity Profile ' + name)});\n"
        'for (const [key, dir] of [["userData", "user-data"], ["logs", "logs"]]) {\n'
        '  const target = require("path").join(agyProfileRoot, dir);\n'
        '  require("fs").mkdirSync(target, {recursive: true, mode: 0o700});\n'
        "  agyProfileApp.setPath(key, target);\n"
        "}\n"
    )
    scripts["dist/main.js"] = bootstrap + scripts["dist/main.js"]

    paths_src = scripts["dist/paths.js"]
    homedir_anchor = "path_1.default.join(os_1.default.homedir(), '.gemini',"
    if paths_src.count(homedir_anchor) != 5:
        raise ValueError("unsupported desktop storage layout")
    scripts["dist/paths.js"] = (
        'const agyGeminiRoot = require("path").resolve(process.resourcesPath, "../../../gemini");\n'
        + paths_src.replace(homedir_anchor, "path_1.default.join(agyGeminiRoot,")
    )

    server_src = scripts["dist/languageServer.js"]
    bridge_anchor = "        // Point the LS at the main process' host bridge server."
    env_anchor = "        env['AGY_BROWSER_ACTIVE_PORT_FILE'] = (0, paths_1.getActivePortFilePath)();"
    if server_src.count(bridge_anchor) != 1 or server_src.count(env_anchor) != 1:
        raise ValueError("unsupported desktop language-server launch layout")
    server_src = server_src.replace(
        bridge_anchor,
        '        const agyRoot = require("path").resolve(process.resourcesPath, "../../..");\n'
        '        args.push("--gemini_dir", require("path").join(agyRoot, "gemini"),\n'
        '                  "--local_chrome_user_data_dir", require("path").join(agyRoot, "browser"));\n'
        + bridge_anchor,
    )
    # Set this after shellEnvSync: an inherited shell environment must never
    # restore shared Keychain access. The backend's SSH detector uses file tokens.
    env_injection = (
        env_anchor
        + '\n        for (const key of ["JETSKI_OAUTH_TOKEN", "JETSKI_TEST_GAIA_TOKEN", '
        '"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"]) delete env[key];'
        + '\n        env["SSH_CONNECTION"] = "127.0.0.1 1234 127.0.0.1 22";'
    )
    scripts["dist/languageServer.js"] = server_src.replace(env_anchor, env_injection)

    updater_src = scripts["dist/updater.js"]
    disabled_functions = (
        "initAutoUpdater",
        "checkForUpdates",
        "quitAndInstall",
        "applyHostUpdate",
        "setAutoUpdateChecking",
    )
    for func_name in disabled_functions:
        pattern = rf"(\bfunction {func_name}\([^)]*\)\s*\{{)"
        if len(re.findall(pattern, updater_src)) != 1:
            raise ValueError("unsupported desktop updater layout")
        updater_src = re.sub(
            pattern,
            r"\1\n    return; // Profile copies must retain isolation changes.\n",
            updater_src,
        )
    scripts["dist/updater.js"] = updater_src
    return header, payload, scripts


def _desktop_profile_sign(app: str) -> None:
    # Profile copies are self-contained. Re-sign nested code inside out as the
    # installed source may already have modified framework signatures.
    bundles: list[str] = []
    for base, dirs, _ in os.walk(app, followlinks=False):
        for name in dirs:
            path = os.path.join(base, name)
            if not os.path.islink(path) and name.endswith((".app", ".framework")):
                bundles.append(path)

    mains = {os.path.realpath(_mac_bundle_main(app))}
    for bundle in bundles:
        main_bin = (
            _mac_bundle_main(bundle)
            if bundle.endswith(".app")
            else os.path.join(bundle, os.path.basename(bundle)[:-len(".framework")])
        )
        mains.add(os.path.realpath(main_bin))

    backend_backup = os.path.join(app, "Contents", "Resources", "bin", "language_server") + BAK
    for base, dirs, files in os.walk(app, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(base, name)
            if (
                os.path.islink(path)
                or (name.endswith(BAK) and path != backend_backup)
                or os.path.realpath(path) in mains
            ):
                continue
            with open(path, "rb") as file_obj:
                magic = file_obj.read(4)
            if magic in _MACHO_ALL_MAGICS:
                _mac_codesign(path)

    for bundle in sorted(bundles, key=lambda path: path.count(os.sep), reverse=True):
        if bundle.endswith(".app"):
            with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as file_obj:
                identifier = plistlib.load(file_obj)["CFBundleIdentifier"]
            # Ad-hoc helper signatures have no Team ID and must be able to
            # load the copied Electron framework and execute Chromium's JIT.
            entitlements = {
                **_mac_entitlements(bundle),
                MAC_DISABLE_LIBRARY_VALIDATION: True,
                "com.apple.security.cs.allow-jit": True,
            }
            _mac_codesign(bundle, bundle=True, identifier=identifier, entitlements=entitlements)
        else:
            _mac_codesign(bundle, bundle=True)

    entitlements = _mac_library_validation_entitlements(app, True)
    with open(os.path.join(app, "Contents", "Info.plist"), "rb") as file_obj:
        identifier = plistlib.load(file_obj)["CFBundleIdentifier"]
    _mac_codesign(app, bundle=True, entitlements=entitlements, identifier=identifier)


def _desktop_rewrite_bundle_plists(
    copied_app: str, plist: dict[str, Any], name: str, asar_digest: str
) -> None:
    identity = _DESKTOP_PROFILE_ID_PREFIX + name
    original_identity = plist["CFBundleIdentifier"]
    # Electron resolves bundled helper executables using CFBundleName.
    # Keep that vendor name; only the displayed name identifies the profile.
    plist.update(
        CFBundleIdentifier=identity,
        CFBundleDisplayName="Antigravity Profile " + name,
        CFBundleURLTypes=[
            {"CFBundleURLName": identity, "CFBundleURLSchemes": ["antigravity-profile-" + name]}
        ],
    )
    plist["ElectronAsarIntegrity"] = {
        "Resources/app.asar": {"algorithm": "SHA256", "hash": asar_digest}
    }
    plist.pop("ElectronTeamID", None)
    with open(os.path.join(copied_app, "Contents", "Info.plist"), "wb") as file_obj:
        plistlib.dump(plist, file_obj)

    for base, dirs, _ in os.walk(copied_app, followlinks=False):
        for entry in dirs:
            helper = os.path.join(base, entry)
            if not entry.endswith(".app") or os.path.islink(helper):
                continue
            helper_info = os.path.join(helper, "Contents", "Info.plist")
            with open(helper_info, "rb") as file_obj:
                helper_plist = plistlib.load(file_obj)
            old_id = helper_plist["CFBundleIdentifier"]
            if not old_id.startswith(original_identity + "."):
                raise ValueError("unsupported desktop helper bundle identifier")
            helper_plist["CFBundleIdentifier"] = identity + old_id[len(original_identity):]
            helper_plist.pop("ElectronTeamID", None)
            with open(helper_info, "wb") as file_obj:
                plistlib.dump(helper_plist, file_obj)


def desktop_profile_create(name: str, overrides: dict[str, str | None] | None = None) -> int:
    profile = _desktop_profile_path(name)
    if os.path.lexists(profile):
        raise ValueError("profile already exists; use open to launch it")
    source = resolve("app", (overrides or {}).get("app"))
    app = _mac_app_bundle(source) if source else None
    if not app:
        raise ValueError("Antigravity desktop app not found (use --path-app)")
    with open(os.path.join(app, "Contents", "Info.plist"), "rb") as file_obj:
        plist = plistlib.load(file_obj)
    if plist.get("CFBundleShortVersionString") != _DESKTOP_SUPPORTED_VERSION:
        raise ValueError(
            f"isolated desktop profiles currently support verified Antigravity {_DESKTOP_SUPPORTED_VERSION} only"
        )
    archive = os.path.join(app, "Contents", "Resources", "app.asar")
    header, payload, scripts = _desktop_profile_scripts(archive, name)
    root = _desktop_profiles_root()
    os.makedirs(root, mode=0o700, exist_ok=True)
    temp = tempfile.mkdtemp(prefix=".creating-", dir=root)
    try:
        copied = os.path.join(temp, "Antigravity.app")
        info("creating isolated app copy (about 650 MB per profile)")
        shutil.copytree(app, copied, symlinks=True)
        _desktop_profile_namespace_credentials(copied, profile)
        digest = _asar_write(
            os.path.join(copied, "Contents", "Resources", "app.asar"),
            header,
            payload,
            scripts,
        )
        _desktop_rewrite_bundle_plists(copied, plist, name, digest)
        _desktop_profile_sign(copied)
        for directory in ("gemini", "user-data", "logs", "browser"):
            os.mkdir(os.path.join(temp, directory), 0o700)
        # Exclusive publication protects a concurrently created profile.
        os.mkdir(profile, 0o700)
        try:
            for entry in sorted(os.listdir(temp), key=lambda item: item == "Antigravity.app"):
                os.rename(os.path.join(temp, entry), os.path.join(profile, entry))
        except Exception:
            shutil.rmtree(profile)
            raise
        ok(f"created desktop profile '{name}' — open it and sign in separately")
        return 0
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def desktop_profile_open(name: str) -> int:
    profile = _desktop_profile_path(name)
    app = os.path.join(profile, "Antigravity.app")
    if not os.path.isdir(app):
        raise ValueError("profile not found; create it first")
    _desktop_namespace_credentials(
        os.path.join(app, "Contents", "Resources", "bin", "language_server"),
        profile,
        check_only=True,
    )
    executable = _mac_bundle_main(app)
    # Direct execution preserves launch environment and lets each profile's
    # own Electron lock focus only its existing window on repeated launches.
    env = os.environ.copy()
    for key in ("DEV_URL", "ELECTRON_RUN_AS_NODE", "ELECTRON_OZONE_PLATFORM_HINT"):
        env.pop(key, None)
    child = subprocess.Popen(
        [executable],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        umask=0o077,
    )
    try:
        code = child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        code = 0
    if code:
        warn(f"desktop profile failed to start (exit {code}); check its private logs")
        return 1
    ok(f"opened desktop profile '{name}'")
    return 0


def desktop_profile_repair(name: str) -> int:
    profile = _desktop_profile_path(name)
    app = os.path.join(profile, "Antigravity.app")
    if os.path.realpath(app) != os.path.join(os.path.realpath(profile), "Antigravity.app"):
        raise ValueError("profile app must not be a symlink")
    _mac_bundle_main(app)  # Validate the bundle executable before mutating.
    result = subprocess.run(["/bin/ps", "-axo", "command="], capture_output=True, text=True, check=True)
    if any(line.strip().startswith(app + os.sep) for line in result.stdout.splitlines()):
        raise ValueError(
            "close this extra profile by quitting its app (⌘Q); it is still running in the "
            "background — closing windows is not enough; keep your main app open"
        )
    with tempfile.TemporaryDirectory(prefix=".repair-", dir=profile) as temp:
        copied = os.path.join(temp, "Antigravity.app")
        shutil.copytree(app, copied, symlinks=True)
        _desktop_profile_namespace_credentials(copied, profile)
        _desktop_profile_sign(copied)
        # Keep the original outside automatic cleanup until rollback succeeds.
        recovery = tempfile.mkdtemp(prefix=".recovery-", dir=profile)
        saved = os.path.join(recovery, "Antigravity.app")
        try:
            os.rename(app, saved)
        except Exception:
            shutil.rmtree(recovery)
            raise
        try:
            os.rename(copied, app)
            _desktop_namespace_credentials(
                os.path.join(app, "Contents", "Resources", "bin", "language_server"),
                profile,
                check_only=True,
            )
        except Exception as failure:
            try:
                if os.path.exists(app):
                    shutil.rmtree(app)
                os.rename(saved, app)
            except Exception as rollback:
                raise OSError(
                    f"repair failed ({failure}); rollback failed ({rollback}); "
                    f"original app retained at {saved}"
                ) from rollback
            shutil.rmtree(recovery)
            raise
        shutil.rmtree(recovery)
    ok(f"repaired credential isolation for '{name}' — reopen it and sign into the other account")
    return 0


def run_desktop_accounts(
    argv: list[str], overrides: dict[str, str | None] | None = None
) -> int:
    if os.geteuid() == 0:
        warn("run desktop profiles without sudo, from your normal macOS account")
        return 2
    try:
        if argv == ["list"]:
            root = _desktop_profiles_root()
            names = (
                sorted(
                    name
                    for name in os.listdir(root)
                    if _DESKTOP_PROFILE_NAME_RE.fullmatch(name)
                    and os.path.isdir(os.path.join(_desktop_profile_path(name), "Antigravity.app"))
                )
                if os.path.isdir(root)
                else []
            )
            for name in names:
                info(name)
            if not names:
                info("no desktop profiles yet — use accounts app create <name>")
            return 0
        if len(argv) == 2 and argv[0] in ("create", "open", "repair"):
            action, profile_name = argv
            if action == "create":
                return desktop_profile_create(profile_name, overrides)
            if action == "repair":
                return desktop_profile_repair(profile_name)
            return desktop_profile_open(profile_name)
        warn("usage: accounts app <list|create <name>|open <name>|repair <name>> (macOS)")
        return 2
    except (OSError, ValueError, LookupError, subprocess.SubprocessError) as exc:
        warn(f"desktop profile error: {exc}")
        return 1


def _warn_usage(usage_line: str) -> int:
    warn(f"usage: {usage_line}")
    return 1


# =============================================================================
# Google Sign-In
# =============================================================================

# language_server's classic personal sign-in (auth_client.BrowserTokenAcquirer):
# the public installed-app client above, its scope set, PKCE and a loopback
# redirect. Antigravity 2.40+ signs in through its unified-session flow instead,
# whose plan lookup refuses the accounts the location gate blocks, so a stored
# classic credential is the only login the patched validator gets to judge.
_LOGIN_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_LOGIN_CALLBACK_PATH = "/auth/callback"
# aicode is mandatory: SignOutMissingAICodeScope signs a stored token out without it.
_LOGIN_SCOPES = (
    "openid",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/cclog",
    "https://www.googleapis.com/auth/experimentsandconfigs",
    _USAGE_AICODE_SCOPE,
)
_LOGIN_TIMEOUT = 300
# fileTokenStorage: used in SSH sessions, without a keyring, with
# AGY_CLI_FORCE_FILE_TOKEN_STORAGE, or after a keyring failure. App/Extension
# (codeassistclient.DefaultTokenFilePath) and CLI 1.6+ (auth.NewCLITokenStorage)
# read separate classic token files; unified slots live in suffixed siblings.
_LOGIN_TOKEN_FILE = "jetski-standalone-oauth-token"
_LOGIN_CLI_DIR = "antigravity-cli"
_LOGIN_CLI_TOKEN_FILE = "antigravity-oauth-token"
# zalando/go-keyring on macOS stores secrets via `/usr/bin/security -i` with this
# base64 prefix and enforces a 4095-byte line cap so `security -i` reads it whole.
_MAC_SECURITY = "/usr/bin/security"
_MAC_KEYRING_B64_PREFIX = "go-keyring-base64:"
_MAC_SECURITY_LINE_MAX = 4095
_MAC_SECURITY_ERR_NOT_FOUND = 44


def _login_storage() -> str:
    """Return the classic credential store this machine can be signed into."""
    if os.name == "nt":
        return "credman"
    if sys.platform == "darwin":
        force_file = os.environ.get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "").strip().lower()
        return "file" if force_file in ("1", "true", "yes") else "keychain"
    return "file" if sys.platform.startswith("linux") else ""


def _login_file_slot(base: str) -> dict[str, str]:
    return {"token": base, "unified": base + "-unified", "flag": base + "-unified-session"}


def _login_paths() -> tuple[dict[str, str], ...]:
    gemini_dir = os.path.join(os.path.expanduser("~"), ".gemini")
    return (
        _login_file_slot(os.path.join(gemini_dir, _LOGIN_TOKEN_FILE)),
        _login_file_slot(os.path.join(gemini_dir, _LOGIN_CLI_DIR, _LOGIN_CLI_TOKEN_FILE)),
    )


def _login_auth_url(redirect_uri: str, state: str, challenge: str) -> str:
    return _LOGIN_AUTH_URL + "?" + urllib.parse.urlencode({
        "client_id": _USAGE_OAUTH_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(_LOGIN_SCOPES),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })


def _login_pkce() -> tuple[str, str]:
    import secrets

    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class _LoginCallback:
    """One-shot loopback listener for the OAuth redirect (RFC 8252 7.3)."""

    def __init__(self, port: int, state: str) -> None:
        import http.server
        import secrets
        import threading

        self._done = threading.Event()
        self._lock = threading.Lock()
        self._result: tuple[str | None, str | None] = (None, None)

        def finish(code: str | None, error: str | None) -> None:
            with self._lock:
                if not self._done.is_set():
                    self._result = (code, error)
                    self._done.set()

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = 10

            def do_GET(self) -> None:
                url = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(url.query)
                if url.path != _LOGIN_CALLBACK_PATH:
                    status, text = 404, "Not found."
                elif not secrets.compare_digest(
                    (query.get("state") or [""])[0].encode("utf-8"),
                    state.encode("ascii"),
                ):
                    status, text = 400, "Sign-in cancelled: unknown state."
                else:
                    error = (query.get("error") or [None])[0]
                    code = None if error else (query.get("code") or [None])[0]
                    if code is None and error is None:
                        status, text = 400, "Sign-in callback is missing code."
                    else:
                        finish(code, error)
                        status, text = (
                            200,
                            "Signed in. You can close this tab."
                            if code
                            else "Sign-in was not completed. You can close this tab.",
                        )
                body = f"<html><body><p>{text}</p></body></html>".encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Pragma", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                del format, args  # the request line carries the code: never log it

        class Server(http.server.ThreadingHTTPServer):
            # On Windows SO_REUSEADDR lets another process bind the same port;
            # on POSIX it only permits reusing a TIME_WAIT socket after retries.
            allow_reuse_address = os.name != "nt"
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                del request, client_address  # never print tracebacks or request data to stderr

        self._server = Server(("127.0.0.1", port), Handler)
        self.redirect_uri = f"http://127.0.0.1:{self._server.server_port}{_LOGIN_CALLBACK_PATH}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._started = False

    def start(self) -> None:
        self._started = True
        self._thread.start()

    def wait(self, timeout: float, cancel: Any = None) -> tuple[str | None, str | None]:
        if cancel is None or timeout <= 0:
            if not (cancel is not None and cancel.is_set()):
                self._done.wait(max(0.0, timeout))
        else:
            deadline = time.monotonic() + timeout
            while not self._done.is_set() and not cancel.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._done.wait(min(0.1, remaining))
        with self._lock:
            return self._result

    def close(self) -> None:
        if self._started:
            self._server.shutdown()
        self._server.server_close()


def _login_paste(text: str, state: str) -> tuple[str | None, str | None]:
    """Read (code, error) from a pasted callback URL, query string or bare code."""
    import secrets

    text = text.strip().strip("\"'")
    if not text:
        return None, None
    query_str: str | None = None
    if "?" in text:
        url = text if "://" in text else "http://loopback/" + text.lstrip("/")
        query_str = urllib.parse.urlsplit(url).query
    elif "=" in text and any(key in text for key in ("code=", "state=", "error=")):
        query_str = text.lstrip("?&")
    if query_str is not None:
        query = urllib.parse.parse_qs(query_str)
        if not secrets.compare_digest(
            (query.get("state") or [""])[0].encode("utf-8"),
            state.encode("ascii"),
        ):
            return None, "state_mismatch"
        error = (query.get("error") or [None])[0]
        code = None if error else (query.get("code") or [None])[0]
        return code, error
    if "://" in text or text.startswith("/") or any(ch.isspace() for ch in text):
        return None, None
    code = urllib.parse.unquote(text)
    if not code or any(ch.isspace() for ch in code):
        return None, None
    return code, None


def _login_exchange(code: str, redirect_uri: str, verifier: str) -> dict[str, Any]:
    payload = urllib.parse.urlencode({
        "client_id": _USAGE_OAUTH_ID,
        "client_secret": _USAGE_OAUTH_SECRET,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }).encode("ascii")
    try:
        return _usage_post(_USAGE_OAUTH_URL, payload)
    except _UsageHTTPError as exc:
        raise UsageError(f"Google rejected the sign-in (HTTP {exc.status}); run login again") from None
    except UsageError:
        raise UsageError("could not reach Google's OAuth service (network or response error)") from None


def _login_credential(grant: dict[str, Any]) -> tuple[bytes, str | None]:
    """Build the classic credential JSON of a token grant, plus the account email."""
    access = _usage_token(grant.get("access_token"))
    refresh = _usage_token(grant.get("refresh_token"))
    if not access or not refresh:
        raise UsageError("Google returned no refresh token; run login again and allow offline access")
    raw_scope = grant.get("scope")
    if isinstance(raw_scope, str) and _USAGE_AICODE_SCOPE not in raw_scope.split():
        raise UsageError(
            "Google did not grant the required aicode permission; "
            "run login again and allow all requested permissions"
        )
    raw_expires = grant.get("expires_in")
    expires_in = 3599
    if not isinstance(raw_expires, bool) and raw_expires is not None:
        try:
            parsed = int(raw_expires)
            if 0 < parsed <= 86400 * 30:
                expires_in = parsed
        except (TypeError, ValueError, OverflowError):
            pass
    expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=expires_in)
    credential = {
        "token": {
            "access_token": access,
            "token_type": _usage_token(grant.get("token_type")) or "Bearer",
            "refresh_token": refresh,
            "expiry": expiry.isoformat(),
            "expires_in": expires_in,
        },
        "auth_method": "consumer",
    }
    email = _jwt_email(grant.get("id_token"))
    if email:
        credential["id_token_email"] = email
    return json.dumps(credential).encode("utf-8"), email


def _login_mask(email: str | None) -> str:
    local, _, domain = (email or "").partition("@")
    return f"{local[:2]}***@{domain}" if local and domain else "an unknown account"


def _unique_backup_path(path: str, stamp: str) -> str:
    candidate = f"{path}{BAK}-{stamp}"
    index = 1
    while os.path.lexists(candidate):
        candidate = f"{path}{BAK}-{stamp}-{index}"
        index += 1
    return candidate


def _login_store_file(blob: bytes) -> str:
    """Replace file-based classic tokens for App/Extension and CLI; keep .agybak copies."""
    slots = _login_paths()
    staged: list[tuple[dict[str, str], str]] = []
    # Map each changed path to its backup, or None for a newly installed token.
    originals: dict[str, str | None] = {}
    try:
        for paths in slots:
            folder = os.path.dirname(paths["token"])
            os.makedirs(folder, mode=0o700, exist_ok=True)
            prefix = f".{os.path.basename(paths['token'])}-"
            fd, tmp = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=folder)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(blob)
                    handle.flush()
                    os.fsync(handle.fileno())
                if os.name != "nt":
                    os.chmod(tmp, 0o600)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            staged.append((paths, tmp))
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for paths, tmp in staged:
            for path in paths.values():
                if os.path.lexists(path):
                    backup = _unique_backup_path(path, stamp)
                    os.replace(path, backup)
                    originals[path] = backup
            os.replace(tmp, paths["token"])
            originals.setdefault(paths["token"], None)
        _set_unified_session_flag(False)
    except BaseException as exc:
        failed = []
        for path, backup in reversed(originals.items()):
            try:
                if backup is None:
                    os.unlink(path)
                else:
                    os.replace(backup, path)
            except OSError as error:
                failed.append(f"{backup or path}: {error}")
        for _, tmp in staged:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            except OSError as error:
                failed.append(f"{tmp}: {error}")
        if failed:
            raise OSError(f"{exc} (login rollback incomplete: {', '.join(failed)})") from exc
        raise
    return " and ".join(paths["token"] for paths in slots)


def _login_store_keychain(blob: bytes) -> str:
    """Store the classic token in macOS Keychain using zalando/go-keyring's format."""
    encoded = _MAC_KEYRING_B64_PREFIX + base64.b64encode(blob).decode("ascii")
    command = (
        f"add-generic-password -U -s {shlex.quote(CRED_SERVICE)} "
        f"-a {shlex.quote(CRED_USER)} -w {shlex.quote(encoded)}\n"
    )
    if len(command.encode("utf-8")) > _MAC_SECURITY_LINE_MAX:
        raise UsageError("credential is too large for macOS Keychain")
    try:
        result = subprocess.run(
            [_MAC_SECURITY, "-i"],
            input=command,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise UsageError(
            "timed out writing to macOS Keychain; unlock your login keychain and retry"
        ) from None
    except OSError:
        raise UsageError("could not run /usr/bin/security to write macOS Keychain") from None
    if result.returncode != 0:
        raise UsageError(
            f"macOS Keychain rejected the credential (security exit {result.returncode}); "
            "unlock your login keychain and retry"
        )
    try:
        del_res = subprocess.run(
            [_MAC_SECURITY, "delete-generic-password", "-s", CRED_SERVICE, "-a", CRED_UNIFIED_USER],
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise UsageError("timed out clearing unified credential from macOS Keychain") from None
    except OSError:
        raise UsageError("could not run /usr/bin/security to clear unified credential") from None
    if del_res.returncode != 0:
        combined = (del_res.stdout or "") + (del_res.stderr or "")
        if del_res.returncode != _MAC_SECURITY_ERR_NOT_FOUND and "could not be found" not in combined.lower():
            raise UsageError(
                f"could not clear unified credential from macOS Keychain (security exit {del_res.returncode})"
            )
    _set_unified_session_flag(False)
    return f"macOS Keychain ({CRED_SERVICE}/{CRED_USER}, shared by CLI + App + Extension)"


def acct_login(
    target_type: str,
    *,
    open_browser: bool = True,
    port: int = 0,
    timeout: int = _LOGIN_TIMEOUT,
    prompt: bool = True,
    overrides: dict[str, str | None] | None = None,
    cancel: Any = None,
) -> int:
    """Sign in with Google outside the app and store the classic credential."""
    storage = _login_storage()
    if target_type != "cli-app" or not storage:
        warn("login supports the CLI + App + Extension scope on Windows, Linux and macOS only")
        return 2
    if not (0 <= port <= 65535):
        warn("port must be between 0 and 65535")
        return 2
    if timeout <= 0:
        warn("timeout must be a positive number of seconds")
        return 2
    busy = _accounts_busy(target_type, overrides)
    if busy:
        warn(f"close {', '.join(busy)} first - the token is cached in memory while running")
        return 1
    if storage == "credman":
        live = _usage_live_bundle(target_type)
        if live is not None:
            current = current_account(target_type, live=live)
            if current:
                info(f"the active account '{current}' will be replaced (it is kept as a profile)")
            elif prompt:
                info(
                    "the current login is not saved as a profile and will be replaced - "
                    "press Ctrl+C and run `accounts cli-app save <name>` first to keep it"
                )
            else:
                info(
                    "the current login is not saved as a profile and will be replaced - "
                    "press Ctrl+C to cancel and save it first if you want to keep it"
                )

    import secrets
    import webbrowser

    state = secrets.token_urlsafe(32)
    verifier, challenge = _login_pkce()
    try:
        callback = _LoginCallback(port, state)
    except (OSError, OverflowError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or exc
        warn(f"could not listen on 127.0.0.1:{port or 'a free port'} ({detail})")
        return 1
    url = _login_auth_url(callback.redirect_uri, state, challenge)
    interactive = prompt and sys.stdin.isatty()
    # Headless: the browser may not reach this machine, so offer paste right away.
    headless = not open_browser and interactive
    cancelled = False
    invalid_paste = False
    try:
        callback.start()
        info("opening the browser for Google sign-in; if it does not open, visit:" if open_browser
             else "open this URL in a browser to sign in with Google:")
        print(url)
        if open_browser and not webbrowser.open(url):
            info("no browser could be opened - open the URL above yourself")
        if not headless:
            info(f"waiting up to {timeout}s for the sign-in callback on {callback.redirect_uri}...")
        code, error = callback.wait(0 if headless else timeout, cancel=cancel)
        if cancel is not None and cancel.is_set() and code is None and error is None:
            cancelled = True
        elif code is None and error is None and interactive:
            if headless:
                info(
                    f"after signing in, the browser redirects to {callback.redirect_uri}?... "
                    "(a 'cannot connect' error page in the browser is normal on a remote machine)"
                )
                info(
                    "paste the FULL redirected URL from your browser's address bar "
                    "(or just the code), then press Enter"
                )
                info(
                    "if the callback already reached this machine directly or via SSH forwarding, "
                    "just press Enter; press Ctrl+C (or Enter with no callback) to cancel:"
                )
            else:
                info(f"sign-in callback address: {callback.redirect_uri}")
                info(
                    "paste the FULL redirected URL from your browser's address bar "
                    "(or just the code), or press Enter to cancel:"
                )
            try:
                raw_paste: str | None = input("> ")
            except EOFError:
                raw_paste = None
            if raw_paste is None:
                code, error = callback.wait(0)
                if headless and code is None and error is None:
                    cancelled = True
            elif raw_paste.strip():
                pasted = _login_paste(raw_paste, state)
                if any(pasted):
                    code, error = pasted
                else:
                    invalid_paste = True
            else:
                code, error = callback.wait(0)
                if code is None and error is None:
                    cancelled = True
    except KeyboardInterrupt:
        warn("login cancelled")
        return 1
    finally:
        callback.close()
    if cancelled:
        warn("login cancelled")
        return 1
    if invalid_paste:
        warn("could not read a sign-in callback URL or code from pasted input")
        return 1
    if error:
        detail = error if re.fullmatch(r"[a-z_]{1,40}", error) else "error"
        warn(f"Google sign-in was not completed ({detail})")
        return 1
    if not code:
        warn("no sign-in callback arrived in time")
        return 1
    busy = _accounts_busy(target_type, overrides)
    if busy:
        warn(f"close {', '.join(busy)} first - the token is cached in memory while running")
        return 1
    try:
        blob, email = _login_credential(_login_exchange(code, callback.redirect_uri, verifier))
        if storage == "credman":
            _sync_current_profile(target_type, current_account(target_type), "before login")
            _apply(target_type, {"cred": base64.b64encode(blob).decode()})
            where = "Windows Credential Manager (shared by CLI + App + Extension)"
        elif storage == "keychain":
            where = _login_store_keychain(blob)
        else:
            where = _login_store_file(blob)
    except (UsageError, OSError) as exc:
        warn(str(exc))
        return 1
    ok(f"signed in as {_login_mask(email)} - saved to {where}")
    if storage == "credman":
        info("keep this login with `accounts cli-app save <name>`")
    elif storage == "file":
        info("CLI/App read these files in SSH sessions, without a keyring, or with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1")
    info("(re)start Antigravity to use it")
    return 0


def run_accounts(
    argv: list[str],
    overrides: dict[str, str | None] | None = None,
    login: dict[str, Any] | None = None,
) -> int:
    if sys.platform == "darwin" and argv and argv[0] == "app":
        return run_desktop_accounts(argv[1:], overrides)
    # 'login' also serves macOS Keychain and the file-based slot of a Linux SSH remote; the rest is Windows-only.
    if os.name != "nt" and not (
        len(argv) > 1 and argv[0].lower() == "cli-app" and argv[1].lower() in ("login", "signin")
    ):
        if sys.platform == "darwin":
            warn(
                "account management is Windows-only "
                "(use 'accounts app ...' for macOS desktop profiles, or 'accounts cli-app login' to sign in)"
            )
        else:
            warn("account management is Windows-only (except 'accounts cli-app login')")
        return 2
    usage_summary = (
        "accounts <cli-app|ide> <list|save|use|rename|current|logout|rm|usage|login> [name1] [name2]"
    )
    if not argv:
        return _warn_usage(usage_summary)

    target_type = argv[0].lower()
    if target_type not in ("cli-app", "ide"):
        warn(f"unknown account target '{target_type}' (choose: cli-app | ide)")
        return _warn_usage(usage_summary)

    sub = (argv[1] if len(argv) > 1 else "list").lower()
    arg = argv[2] if len(argv) > 2 else None
    try:
        if sub in ("login", "signin"):
            if len(argv) > 2:
                return _warn_usage(
                    "accounts cli-app login [--no-browser] [--port <port>] [--timeout <seconds>]"
                )
            return acct_login(target_type, overrides=overrides, **(login or {}))
        if sub == "usage":
            if len(argv) > 3:
                return _warn_usage(f"accounts {target_type} usage [name]")
            return acct_usage(target_type, arg)
        if sub in ("list", "ls"):
            return acct_list(target_type)
        if sub in ("current", "who"):
            return acct_current(target_type)
        if sub == "save":
            return acct_save(target_type, arg) if arg else _warn_usage(f"accounts {target_type} {sub} <name>")
        if sub in ("use", "switch"):
            return acct_use(target_type, arg) if arg else _warn_usage(f"accounts {target_type} {sub} <name>")
        if sub in ("rm", "remove", "del"):
            return acct_rm(target_type, arg) if arg else _warn_usage(f"accounts {target_type} {sub} <name>")
        if sub in ("rename", "mv"):
            arg2 = argv[3] if len(argv) > 3 else None
            if not (arg and arg2):
                return _warn_usage(f"accounts {target_type} {sub} <old_name> <new_name>")
            return acct_rename(target_type, arg, arg2)
        if sub in ("logout", "signout", "clear"):
            return acct_logout(target_type)
    except Exception as exc:
        warn("could not check account usage" if sub == "usage" else f"accounts error: {exc}")
        return 1
    warn(f"unknown accounts subcommand '{sub}' (list | current | save | use | rename | logout | rm | usage | login)")
    return 2

# =============================================================================
# Target Registry & macOS Code Signing
# =============================================================================

SPEC: dict[str, dict[str, Any]] = {
    "cli": {
        "name": "Antigravity CLI",
        "find": cli_default_paths,
        "status": functools.partial(
            gate_status, gate=CLI_GATE, optional_gates=(UNIFIED_LOGIN_GATE, CLI_UNIFIED_LOGIN_GATE)
        ),
        "patch": functools.partial(
            gate_patch, gate=CLI_GATE, app="CLI", optional_gates=(UNIFIED_LOGIN_GATE, CLI_UNIFIED_LOGIN_GATE)
        ),
    },
    "app": {
        "name": "Antigravity App",
        "find": app_default_bins,
        "status": functools.partial(
            gate_status, gate=APP_GATE, optional_gates=(UNIFIED_LOGIN_GATE,)
        ),
        "patch": functools.partial(
            gate_patch, gate=APP_GATE, app="App", optional_gates=(UNIFIED_LOGIN_GATE,)
        ),
    },
    "ide": {
        "name": "Antigravity IDE",
        "find": ide_default_mains,
        "status": ide_status,
        "patch": ide_patch,
    },
    "extension": {
        "name": "Antigravity IDE Extension",
        "find": extension_default_paths,
        "status": functools.partial(
            gate_status, gate=EXTENSION_GATE, optional_gates=(UNIFIED_LOGIN_GATE,)
        ),
        "patch": functools.partial(
            gate_patch, gate=EXTENSION_GATE, app="IDE Extension", optional_gates=(UNIFIED_LOGIN_GATE,)
        ),
    },
}

_CS_RUNTIME = 0x10000
_CS_REQUIRE_LV = 0x2000
_MAC_QUARANTINE_ATTR = "com.apple.quarantine"


def _mac_app_bundle(path: str) -> str | None:
    """Return the enclosing .app bundle, if path is inside one."""
    current = os.path.realpath(path)
    if not os.path.isdir(current):
        current = os.path.dirname(current)
    while True:
        if current.endswith(".app") and os.path.isdir(os.path.join(current, "Contents")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _mac_bundle_main(app: str) -> str:
    info_path = os.path.join(app, "Contents", "Info.plist")
    with open(info_path, "rb") as file_obj:
        executable = plistlib.load(file_obj).get("CFBundleExecutable")
    if not isinstance(executable, str) or not executable or os.path.basename(executable) != executable:
        raise ValueError("invalid CFBundleExecutable in macOS app bundle")
    path = os.path.join(app, "Contents", "MacOS", executable)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"app bundle executable not found: {path}")
    return path


def _mac_entry_kind(path: str) -> str:
    if os.path.islink(path):
        return "symlink"
    if os.path.isdir(path):
        return "dir"
    if os.path.isfile(path):
        return "file"
    return "missing"


def _mac_entry_digest(path: str) -> str:
    digest = hashlib.sha256()

    def add(current: str, rel: str) -> None:
        kind = _mac_entry_kind(current)
        digest.update(kind.encode() + b"\0" + rel.encode("utf-8", "surrogateescape") + b"\0")
        if kind == "symlink":
            digest.update(os.readlink(current).encode("utf-8", "surrogateescape"))
        elif kind == "file":
            digest.update(str(os.stat(current, follow_symlinks=False).st_mode & 0o7777).encode())
            with open(current, "rb") as file_obj:
                for chunk in iter(lambda: file_obj.read(_IO_CHUNK_SIZE), b""):
                    digest.update(chunk)
        elif kind == "dir":
            for name in sorted(os.listdir(current)):
                child_rel = f"{rel}/{name}" if rel else name
                add(os.path.join(current, name), child_rel)

    add(path, "")
    return digest.hexdigest()


def _mac_remove_entry(path: str) -> None:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def _mac_copy_entry(src: str, dst: str) -> None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    kind = _mac_entry_kind(src)
    if kind == "symlink":
        os.symlink(os.readlink(src), dst)
    elif kind == "dir":
        shutil.copytree(src, dst, symlinks=True, copy_function=shutil.copy2)
    elif kind == "file":
        shutil.copy2(src, dst)


def _mac_signature_relpaths(app: str) -> tuple[str, str, str]:
    main_rel = os.path.relpath(_mac_bundle_main(app), app)
    return (
        main_rel,
        os.path.join("Contents", "_CodeSignature"),
        os.path.join("Contents", "CodeResources"),
    )


def _mac_write_signature_snapshot(app: str, snapshot: str) -> None:
    app = os.path.abspath(app)
    payload = os.path.join(snapshot, "payload")
    os.makedirs(payload, exist_ok=True)
    items: list[dict[str, str]] = []
    for rel in _mac_signature_relpaths(app):
        src = os.path.join(app, rel)
        kind = _mac_entry_kind(src)
        if kind != "missing":
            _mac_copy_entry(src, os.path.join(payload, rel))
        items.append({
            "path": rel.replace(os.sep, "/"),
            "kind": kind,
            "digest": _mac_entry_digest(src),
        })
    manifest = {"version": 1, "app": app, "items": items}
    with open(os.path.join(snapshot, "manifest.json"), "w", encoding="utf-8") as file_obj:
        json.dump(manifest, file_obj, sort_keys=True)
        _fsync_file(file_obj)
    _mac_validate_signature_snapshot(snapshot, app)


def _mac_load_signature_snapshot(snapshot: str, app: str) -> dict[str, Any]:
    with open(os.path.join(snapshot, "manifest.json"), encoding="utf-8") as file_obj:
        manifest = json.load(file_obj)
    app = os.path.abspath(app)
    if manifest.get("version") != 1 or os.path.abspath(manifest.get("app", "")) != app:
        raise OSError("macOS signature backup belongs to a different app bundle")
    items = manifest.get("items")
    if not isinstance(items, list) or not items:
        raise OSError("invalid macOS signature backup manifest")
    for item in items:
        rel = item.get("path", "").replace("/", os.sep)
        dst = os.path.abspath(os.path.join(app, rel))
        if (
            not rel
            or os.path.isabs(rel)
            or os.path.normcase(os.path.commonpath((app, dst))) != os.path.normcase(app)
        ):
            raise OSError("unsafe path in macOS signature backup")
    return manifest


def _mac_validate_signature_snapshot(snapshot: str, app: str) -> dict[str, Any]:
    manifest = _mac_load_signature_snapshot(snapshot, app)
    for item in manifest["items"]:
        rel = item["path"].replace("/", os.sep)
        saved = os.path.join(snapshot, "payload", rel)
        if _mac_entry_kind(saved) != item["kind"]:
            raise OSError("macOS signature backup type verification failed")
        if _mac_entry_digest(saved) != item["digest"]:
            raise OSError("macOS signature backup content verification failed")
    return manifest


def _mac_restore_signature_snapshot(snapshot: str, app: str) -> None:
    manifest = _mac_validate_signature_snapshot(snapshot, app)
    app = os.path.abspath(app)
    for item in manifest["items"]:
        rel = item["path"].replace("/", os.sep)
        dst = os.path.join(app, rel)
        _mac_remove_entry(dst)
        if item["kind"] != "missing":
            _mac_copy_entry(os.path.join(snapshot, "payload", rel), dst)
            if _mac_entry_digest(dst) != item["digest"]:
                raise OSError("restored macOS signature state failed verification")


def _mac_bundle_patch_states(app: str) -> dict[str, tuple[str, str]]:
    candidates = {
        "app": os.path.join(app, "Contents", "Resources", "bin", "language_server"),
        "ide": os.path.join(app, "Contents", "Resources", "app", "out", "main.js"),
    }
    states: dict[str, tuple[str, str]] = {}
    for target, path in candidates.items():
        if os.path.isfile(path):
            try:
                states[target] = (SPEC[target]["status"](path), path)
            except Exception:
                states[target] = ("unknown", path)
    return states


def _mac_prepare_signature_backup(app: str) -> str:
    backup = app + MAC_SIGNATURE_BAK
    if sys.platform == "darwin":
        verify = _mac_command(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", app],
            check=False,
        )
        display = _mac_command(["/usr/bin/codesign", "-d", "--verbose=2", app], check=False)
        details = (display.stdout + display.stderr).lower()
        clean = verify.returncode == 0 and "signature=adhoc" not in details
    else:
        states = _mac_bundle_patch_states(app)
        clean = bool(states) and all(state == "unpatched" for state, _ in states.values())
    if os.path.isdir(backup) and not clean:
        _mac_validate_signature_snapshot(backup, app)
        return backup

    parent = os.path.dirname(app)
    temp: str | None = tempfile.mkdtemp(prefix=os.path.basename(app) + MAC_SIGNATURE_BAK + ".", dir=parent)
    old: str | None = None
    try:
        _mac_write_signature_snapshot(app, temp)
        if os.path.lexists(backup):
            old = backup + f".old-{os.getpid()}-{time.time_ns()}"
            os.replace(backup, old)
        try:
            os.replace(temp, backup)
            temp = None
        except Exception:
            if old is not None:
                os.replace(old, backup)
                old = None
            raise
        if old is not None:
            _mac_remove_entry(old)
            info(f"macOS signature backup refreshed -> {os.path.basename(backup)}")
        else:
            info(f"macOS signature backup -> {os.path.basename(backup)}")
        return backup
    finally:
        if temp and os.path.isdir(temp):
            shutil.rmtree(temp, ignore_errors=True)


def _mac_command(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise OSError(detail[-1] if detail else f"command failed ({result.returncode}): {args[0]}")
    return result


def _mac_entitlements(path: str) -> dict[str, Any]:
    result = _mac_command(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path])
    if not result.stdout.strip():
        return {}
    try:
        entitlements = plistlib.loads(result.stdout.encode("utf-8"))
    except (ValueError, ExpatError):
        raise OSError("cannot parse macOS signing entitlements") from None
    if not isinstance(entitlements, dict):
        raise OSError("macOS signing entitlements must be a dictionary")
    return entitlements


def _mac_library_validation_entitlements(
    app: str, allow_disable: bool = False
) -> dict[str, Any] | None:
    """Plan an explicit Electron signing exception before any patch writes."""
    framework = os.path.join(app, "Contents", "Frameworks", "Electron Framework.framework")
    if not os.path.isdir(framework):
        return None
    _mac_bundle_main(app)  # Validate the executable covered by the bundle signature.
    display = _mac_command(["/usr/bin/codesign", "-d", "--verbose=4", app])
    details = display.stdout + display.stderr
    flags = re.search(r"\bflags=0x([0-9a-fA-F]+)\b", details)
    if not flags:
        raise OSError("cannot determine Electron code-signing flags before patching")
    # CS_RUNTIME enables Library Validation; CS_REQUIRE_LV requests it explicitly.
    if not int(flags[1], 16) & (_CS_RUNTIME | _CS_REQUIRE_LV):
        return None
    entitlements = _mac_entitlements(app)
    exception = entitlements.get(MAC_DISABLE_LIBRARY_VALIDATION, False)
    if not isinstance(exception, bool):
        raise OSError("invalid Electron disable-library-validation entitlement")
    if exception:
        return None
    framework_display = _mac_command(["/usr/bin/codesign", "-d", "--verbose=4", framework])
    framework_details = framework_display.stdout + framework_display.stderr
    team = re.search(r"^TeamIdentifier=(.*)$", framework_details, re.M)
    if not team:
        raise OSError("cannot determine Electron Framework Team ID before patching")
    if not allow_disable:
        raise OSError(
            "Electron Library Validation would reject bundled frameworks after ad-hoc signing "
            f"(Electron Framework Team ID: {team[1].strip()}; ad-hoc Team ID: none). "
            "No patch was applied. To permit other/unsigned libraries in this app's main executable, "
            "rerun patch with --macos-disable-library-validation"
        )
    return {**entitlements, MAC_DISABLE_LIBRARY_VALIDATION: True}


def _mac_codesign(
    path: str,
    bundle: bool = False,
    entitlements: dict[str, Any] | None = None,
    identifier: str | None = None,
) -> None:
    display = _mac_command(["/usr/bin/codesign", "-d", "--verbose=2", path], check=False)
    if entitlements is not None and display.returncode:
        raise OSError(
            "cannot preserve Electron signing metadata before applying the Library Validation exception"
        )
    args = ["/usr/bin/codesign", "--force", "--sign", "-"]
    if identifier is not None:
        args.extend(("--identifier", identifier))
    if display.returncode == 0:
        metadata = (
            "identifier,flags,runtime"
            if entitlements is not None
            else "identifier,entitlements,flags,runtime"
        )
        if identifier is not None:
            metadata = metadata.replace("identifier,", "")
        args.append("--preserve-metadata=" + metadata)
    with tempfile.TemporaryDirectory(prefix="agy-macos-entitlements-") as temp:
        if entitlements is not None:
            if not bundle:
                raise ValueError(
                    "Library Validation exceptions are limited to the app bundle's main executable"
                )
            plist_path = os.path.join(temp, "entitlements.plist")
            with open(plist_path, "wb") as file_obj:
                plistlib.dump(entitlements, file_obj)
            args.extend(("--entitlements", plist_path))
            warn(
                f"disabling Library Validation for {os.path.basename(path)} main executable only; "
                "this permits libraries with other or no signatures"
            )
        _mac_command(args + [path])
        _mac_codesign_verify(path, bundle=bundle)
        if entitlements is not None and _mac_entitlements(path) != entitlements:
            raise OSError("signed macOS entitlements do not match the requested entitlements")


def _mac_sign_transaction(
    entries: dict[str, str], bundle_entitlements: dict[str, dict[str, Any]] | None = None
) -> None:
    binaries: list[str] = []
    bundles: list[str] = []
    for target, path in entries.items():
        actual = os.path.realpath(path)
        if target in ("cli", "app", "extension") and actual not in binaries:
            binaries.append(actual)
        app = _mac_app_bundle(path)
        if app and app not in bundles:
            bundles.append(app)
    if not binaries and not bundles:
        return

    with tempfile.TemporaryDirectory(prefix="agy-macos-sign-") as temp:
        binary_copies: list[tuple[str, str]] = []
        bundle_copies: list[tuple[str, str]] = []
        for index, path in enumerate(binaries):
            saved = os.path.join(temp, f"binary-{index}")
            shutil.copy2(path, saved)
            if not _files_equal(path, saved):
                raise OSError("temporary macOS signing backup verification failed")
            binary_copies.append((path, saved))
        for index, app in enumerate(bundles):
            saved = os.path.join(temp, f"bundle-{index}")
            os.makedirs(saved)
            _mac_write_signature_snapshot(app, saved)
            bundle_copies.append((app, saved))
        try:
            for path in binaries:
                _mac_codesign(path)
            for app in bundles:
                entitlements = (bundle_entitlements or {}).get(app)
                if entitlements is None:
                    _mac_codesign(app, bundle=True)
                else:
                    _mac_codesign(app, bundle=True, entitlements=entitlements)
            for path in binaries:
                ok(f"ad-hoc signed {os.path.basename(path)}")
            for app in bundles:
                ok(f"ad-hoc signed {os.path.basename(app)}")
        except Exception:
            restore_errors: list[str] = []
            for path, saved in binary_copies:
                try:
                    _copy_binary(saved, path)
                except Exception as exc:
                    restore_errors.append(str(exc))
            for app, saved in bundle_copies:
                try:
                    _mac_restore_signature_snapshot(saved, app)
                except Exception as exc:
                    restore_errors.append(str(exc))
            if restore_errors:
                raise OSError(
                    "macOS signing failed and its temporary state could not be restored: "
                    + "; ".join(restore_errors)
                )
            raise


def _mac_restore_bundle_signature(app: str) -> None:
    backup = app + MAC_SIGNATURE_BAK
    if not os.path.isdir(backup):
        raise OSError(f"macOS signature backup not found: {backup}")
    with tempfile.TemporaryDirectory(prefix="agy-macos-restore-") as temp:
        _mac_write_signature_snapshot(app, temp)
        try:
            _mac_restore_signature_snapshot(backup, app)
            _mac_codesign_verify(app, bundle=True)
        except Exception:
            _mac_restore_signature_snapshot(temp, app)
            raise


def _mac_codesign_verify(path: str, bundle: bool = False) -> None:
    args = ["/usr/bin/codesign", "--verify"]
    if bundle:
        args.append("--deep")
    args.extend(("--strict", "--verbose=2", path))
    _mac_command(args)


def _mac_xattr(
    action: str,
    path: str,
    attribute: str | None = None,
    value: bytes | None = None,
) -> Any:
    """Use Python xattr APIs when available, otherwise fall back to /usr/bin/xattr."""
    native = getattr(os, action + "xattr", None)
    if native is not None:
        args: list[Any] = [path]
        if attribute is not None:
            args.append(attribute)
        if value is not None:
            args.append(value)
        return native(*args, follow_symlinks=False)
    # Hex transport preserves arbitrary bytes for rollback; -s never follows links.
    cmd = ["/usr/bin/xattr", "-s"]
    if action == "get":
        assert attribute is not None
        cmd.extend(("-p", "-x", attribute))
    elif action == "remove":
        assert attribute is not None
        cmd.extend(("-d", attribute))
    elif action == "set":
        assert attribute is not None and value is not None
        cmd.extend(("-w", "-x", attribute, value.hex()))
    elif action != "list":
        raise ValueError("unsupported xattr operation")
    result = _mac_command(cmd + [os.path.abspath(path)])
    if action == "list":
        return result.stdout.splitlines()
    if action == "get":
        return bytes.fromhex(result.stdout)
    return None


def _mac_remove_quarantine(entries: dict[str, str]) -> None:
    roots: list[str] = []
    for path in entries.values():
        root = _mac_app_bundle(path) or os.path.realpath(path)
        if root not in roots:
            roots.append(root)
    found: list[tuple[str, str, bytes]] = []
    counts = {root: 0 for root in roots}

    def walk_error(error: OSError) -> None:
        raise error

    for root in roots:
        candidates = [root]
        if root.endswith(".app"):
            for base, dirs, files in os.walk(root, onerror=walk_error, followlinks=False):
                candidates.extend(
                    os.path.join(base, name)
                    for name in dirs + files
                    if not os.path.islink(os.path.join(base, name))
                )
        for path in candidates:
            attrs = _mac_xattr("list", path)
            if _MAC_QUARANTINE_ATTR in attrs:
                found.append((root, path, _mac_xattr("get", path, _MAC_QUARANTINE_ATTR)))

    removed: list[tuple[str, bytes]] = []
    try:
        for root, path, value in found:
            _mac_xattr("remove", path, _MAC_QUARANTINE_ATTR)
            removed.append((path, value))
            counts[root] += 1
    except Exception:
        restore_errors: list[str] = []
        for path, value in reversed(removed):
            try:
                _mac_xattr("set", path, _MAC_QUARANTINE_ATTR, value)
            except Exception as exc:
                restore_errors.append(str(exc))
        if restore_errors:
            raise OSError(
                "quarantine removal failed and could not be rolled back: "
                + "; ".join(restore_errors)
            )
        raise
    for root, count in counts.items():
        if count:
            ok(f"quarantine removed from {os.path.basename(root)} ({count} item(s))")

# =============================================================================
# Target Driver & Concurrent Scanning
# =============================================================================

def resolve(target: str, override: str | None) -> str | None:
    candidates = [override] if override else SPEC[target]["find"]()
    for path in candidates:
        if path and os.path.exists(path):
            return _cli_binary_path(path) if target == "cli" else path
    return None


def _mac_prepare_apps(
    paths: dict[str, str | None],
    signing_entitlements: dict[str, dict[str, Any]] | None = None,
    disable_library_validation: bool = False,
) -> dict[str, str]:
    failures: dict[str, str] = {}
    seen: set[str] = set()
    for path in paths.values():
        if not path:
            continue
        app = _mac_app_bundle(path)
        if not app or app in seen:
            continue
        seen.add(app)
        try:
            entitlements = None
            if signing_entitlements is not None:
                entitlements = _mac_library_validation_entitlements(app, disable_library_validation)
            _mac_prepare_signature_backup(app)
            if entitlements is not None:
                signing_entitlements[app] = entitlements
        except Exception as exc:
            failures[app] = str(exc)
    return failures


def _mac_run_patch(
    targets: Sequence[str],
    overrides: dict[str, str | None],
    disable_library_validation: bool = False,
) -> int:
    rc = 0
    paths = {target: resolve(target, overrides.get(target)) for target in targets}
    signing_entitlements: dict[str, dict[str, Any]] = {}
    app_failures = _mac_prepare_apps(paths, signing_entitlements, disable_library_validation)
    successful: dict[str, str] = {}
    changed: list[tuple[str, str]] = []

    for target in targets:
        spec = SPEC[target]
        path = paths[target]
        print(f"\n=== {spec['name']} ({target}) ===")
        if not path:
            warn(f"not found (use --path-{target} to point at it)")
            continue
        print(f"  target: {path}")
        app = _mac_app_bundle(path)
        if app in app_failures:
            warn(f"macOS signing preparation failed: {app_failures[app]}")
            rc = 1
            continue
        try:
            before = spec["status"](path)
            if not spec["patch"](path):
                rc = 1
                continue
            successful[target] = path
            if before == "unpatched" and spec["status"](path) == "patched":
                changed.append((target, path))
        except Exception as exc:
            warn(f"error: {exc}")
            rc = 1

    if successful:
        try:
            if signing_entitlements:
                _mac_sign_transaction(successful, bundle_entitlements=signing_entitlements)
            else:
                _mac_sign_transaction(successful)
        except Exception as exc:
            warn(f"macOS code signing failed: {exc}")
            for target, path in reversed(changed):
                if not restore_file(path, SPEC[target]["status"]):
                    warn(f"automatic rollback failed for {path}")
            return 1
        try:
            _mac_remove_quarantine(successful)
        except Exception as exc:
            warn(f"couldn't remove macOS quarantine: {exc}")
            rc = 1
    return rc


def _mac_is_isolated_profile(app: str) -> bool:
    with open(os.path.join(app, "Contents", "Info.plist"), "rb") as file_obj:
        bundle_id = plistlib.load(file_obj).get("CFBundleIdentifier", "")
    return isinstance(bundle_id, str) and bundle_id.startswith(_DESKTOP_PROFILE_ID_PREFIX)


def _mac_rollback_profile_restore(
    app: str, restored_paths: Sequence[str], previous: dict[str, str]
) -> None:
    # Signing restores its signature snapshots on failure. Put the original
    # binaries back too so their seal matches, keeping the profile runnable.
    for path in reversed(restored_paths):
        try:
            _copy_binary(previous[path], path)
        except Exception as rollback:
            warn(f"profile restore rollback failed: {rollback}")
            recovery = tempfile.mkdtemp(prefix=".restore-recovery-", dir=os.path.dirname(app))
            saved = os.path.join(recovery, os.path.basename(path))
            os.replace(previous[path], saved)
            warn(f"original profile binary retained at {saved}")


def _mac_run_restore(targets: Sequence[str], overrides: dict[str, str | None]) -> int:
    with tempfile.TemporaryDirectory(prefix="agy-profile-restore-") as temp:
        return _mac_run_restore_impl(targets, overrides, temp)


def _mac_run_restore_impl(
    targets: Sequence[str], overrides: dict[str, str | None], temp: str
) -> int:
    rc = 0
    paths = {target: resolve(target, overrides.get(target)) for target in targets}
    app_failures = _mac_prepare_apps(paths)
    profiles: dict[str, bool] = {}
    for path in paths.values():
        app = _mac_app_bundle(path) if path else None
        if app and app not in app_failures and app not in profiles:
            try:
                profiles[app] = _mac_is_isolated_profile(app)
            except Exception as exc:
                app_failures[app] = str(exc)

    restored: dict[str, dict[str, str]] = {}
    previous: dict[str, str] = {}
    touched_apps: list[str] = []

    for target in targets:
        spec = SPEC[target]
        path = paths[target]
        print(f"\n=== {spec['name']} ({target}) ===")
        if not path:
            warn(f"not found (use --path-{target} to point at it)")
            continue
        print(f"  target: {path}")
        app = _mac_app_bundle(path)
        if app in app_failures:
            warn(f"macOS signature backup failed: {app_failures[app]}")
            rc = 1
            continue
        try:
            if spec["status"](path) == "patched":
                if app and profiles.get(app):
                    saved = os.path.join(temp, str(len(previous)))
                    _copy_binary(path, saved)
                    previous[path] = saved
                if not restore_file(path, spec["status"]):
                    rc = 1
                    continue
                if app and app not in touched_apps:
                    touched_apps.append(app)
                if app:
                    restored.setdefault(app, {})[target] = path
            else:
                warn("not patched — skipping restore (backup may be a different build)")
        except Exception as exc:
            warn(f"error: {exc}")
            rc = 1

    for app in touched_apps:
        states = _mac_bundle_patch_states(app)
        remaining = {
            target: path
            for target, (state_val, path) in states.items()
            if state_val == "patched"
        }
        try:
            if profiles.get(app):
                # A copied profile has its own locally signed backend, ASAR
                # and helpers. Its pre-restore seal describes patched bytes;
                # sign the restored files and reseal, even on partial restore.
                _mac_sign_transaction({**remaining, **restored[app]})
            elif remaining:
                _mac_sign_transaction(remaining)
            else:
                _mac_restore_bundle_signature(app)
                ok(f"original signature restored for {os.path.basename(app)}")
        except Exception as exc:
            warn(f"macOS signature restore failed: {exc}")
            rc = 1
            if profiles.get(app):
                _mac_rollback_profile_restore(app, list(restored[app].values()), previous)
    return rc


def run(
    action: str,
    targets: Sequence[str],
    overrides: dict[str, str | None],
    macos_disable_library_validation: bool = False,
) -> int:
    if sys.platform == "darwin" and action == "patch":
        if macos_disable_library_validation:
            return _mac_run_patch(targets, overrides, disable_library_validation=True)
        return _mac_run_patch(targets, overrides)
    if sys.platform == "darwin" and action == "restore":
        return _mac_run_restore(targets, overrides)
    if action == "status":
        info(PATCH_STATUS_NOTE)
    rc = 0
    for target in targets:
        spec = SPEC[target]
        path = resolve(target, overrides.get(target))
        print(f"\n=== {spec['name']} ({target}) ===")
        if not path:
            warn(f"not found (use --path-{target} to point at it)")
            continue
        print(f"  target: {path}")
        try:
            if action == "status":
                status_label = spec["status"](path)
                ok(f"status: {status_label}")
            elif action == "patch":
                if not spec["patch"](path):
                    rc = 1
            elif action == "restore":
                if spec["status"](path) == "patched":
                    if not restore_file(path, spec["status"]):
                        rc = 1
                else:
                    warn("not patched — skipping restore (backup may be a different build)")
        except Exception as exc:
            warn(f"error: {exc}")
            rc = 1
    return rc


def _status_of(target: str, path: str | None) -> str:
    if not path:
        return "not found"
    try:
        return SPEC[target]["status"](path)
    except Exception:
        return "error"


def scan(overrides: dict[str, str | None]) -> tuple[dict[str, str | None], dict[str, str]]:
    """Resolve and scan all targets concurrently."""
    _reg_install_dirs.cache_clear()
    _roots.cache_clear()
    _roots()

    def scan_one(target: str) -> tuple[str, str | None, str]:
        path = resolve(target, overrides.get(target))
        return target, path, _status_of(target, path)

    paths: dict[str, str | None] = {}
    status: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=len(TARGETS)) as executor:
        for target, path, status_label in executor.map(scan_one, TARGETS):
            paths[target] = path
            status[target] = status_label
    return paths, status


# =============================================================================
# Interactive Terminal UI (Optional rich / questionary / prompt_toolkit)
# =============================================================================

_STYLE = {
    "patched": "bold green",
    "unpatched": "yellow",
    "unknown": "magenta",
    "not found": "dim",
    "error": "bold red",
    HOMEBREW_WRAPPER_STATUS: "yellow",
    SHELL_WRAPPER_STATUS: "yellow",
}
_ICON = {
    "patched": "✓",
    "unpatched": "●",
    "unknown": "?",
    "not found": "·",
    "error": "!",
    HOMEBREW_WRAPPER_STATUS: "!",
    SHELL_WRAPPER_STATUS: "!",
}
_WIN_STD_OUTPUT_HANDLE = -11
_WIN_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


def _render(console: Any, paths: dict[str, str | None], status: dict[str, str]) -> None:
    from rich.panel import Panel
    from rich.table import Table

    cur_cli_app: str | None = None
    cur_ide: str | None = None
    if os.name == "nt":
        try:
            cur_cli_app = current_account("cli-app")
            cur_ide = current_account("ide")
        except Exception:
            pass

    table = Table(box=None, expand=True, pad_edge=False)
    table.add_column("App", style="bold cyan", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Account", style="bold green", no_wrap=True)
    table.add_column("Location", style="dim", no_wrap=True, overflow="ellipsis", ratio=1)

    for target in ("cli", "app", "extension", "ide"):
        path = paths[target]
        status_label = status[target]
        account = cur_cli_app if target in ("cli", "app", "extension") else cur_ide
        account_text = account if account else "[white dim]—[/]"
        table.add_row(
            SPEC[target]["name"],
            f"[{_STYLE[status_label]}]{_ICON[status_label]} {status_label}[/]",
            account_text,
            path or "—",
        )

    console.print(
        Panel(
            table,
            title="[bold white]agy-manager[/] · Antigravity environment manager",
            subtitle="[dim]↑↓ move · enter select · space toggle[/]",
            border_style="cyan",
        )
    )
    console.print(PATCH_STATUS_NOTE, style="dim", markup=False)
    if os.name != "nt":
        console.print("Quota monitoring is available on Windows only.", style="dim")


def _render_usage(
    console: Any,
    results: dict[str | None, dict[str, Any]],
    label: str,
    cur: str | None = None,
) -> None:
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    if not results:
        return
    group_names = list(
        dict.fromkeys(
            group["name"] for result in results.values() for group in result["groups"]
        )
    )
    table = Table(box=None, expand=True, pad_edge=False)
    table.add_column("Account", style="bold white", ratio=1)
    for index, name in enumerate(group_names):
        color = "bright_cyan" if index % 2 == 0 else "bright_magenta"
        table.add_column(Text(f"{name}\n5h / weekly", style=f"bold {color}"), ratio=2)
    if not group_names:
        table.add_column("Quota status", ratio=2)
    table.add_column("Checked", width=8)

    for account, result in results.items():
        cells: list[Any] = []
        for name in group_names:
            matches = [group for group in result["groups"] if group["name"] == name]
            group = matches[0] if len(matches) == 1 else None
            cell = Text()
            for idx, window in enumerate(("5h", "weekly")):
                if idx:
                    cell.append(" / ")
                bucket = group["windows"][window] if group is not None else None
                quota = _usage_quota_label(bucket, compact=True)
                fraction = (
                    bucket["fraction"]
                    if bucket is not None and not bucket["disabled"]
                    else None
                )
                if fraction is None:
                    style = "white"
                elif fraction == 0:
                    style = "bold red"
                elif fraction <= 0.2:
                    style = "bold yellow"
                else:
                    style = "bold green"
                cell.append(quota, style=style)
            cells.append(cell)
        if result["error"] or not result["groups"]:
            message = result["error"] or "No quota data"
            cells = [Text(message, style="red" if result["error"] else "yellow")]
            cells.extend(Text("—") for _ in range(max(0, len(group_names) - 1)))
        account_text = Text(_usage_account_label(account), style="bold white")
        if result.get("active", account == cur):
            account_text.append(" ●", style="bold green")
        checked = time.strftime("%H:%M:%S", time.localtime(result["checked_at"]))
        table.add_row(account_text, *cells, checked)

    title = Text()
    title.append("Quotas", style="bold white")
    title.append(f" · {label}", style="cyan")
    console.print(
        Panel(
            table,
            title=title,
            title_align="left",
            border_style="cyan",
            subtitle=Text("Remaining: 5h / weekly", style="white"),
        )
    )


def _render_usage_panel(console: Any, body: Any) -> None:
    from rich.panel import Panel
    from rich.text import Text

    console.print(
        Panel(
            body,
            title=Text("Quotas", style="bold white"),
            title_align="left",
            border_style="cyan",
        )
    )


class _QuotaLoader:
    """Fetch dashboard quotas in a daemon thread without blocking the interactive menu."""

    def __init__(self, fetch: Callable[[], dict[str, Any]] | None = None) -> None:
        import threading

        self._fetch = fetch
        self._lock = threading.Lock()
        self._loading = False
        self._message = "Loading account quotas…"
        self._generation = 0
        self._pending: dict[str, Any] | None = None

    @property
    def loading(self) -> bool:
        with self._lock:
            return self._loading

    @property
    def message(self) -> str:
        with self._lock:
            return self._message

    def has_pending(self) -> bool:
        with self._lock:
            return self._pending is not None

    def start(self, message: str = "Refreshing account quotas…") -> bool:
        import threading

        with self._lock:
            if self._loading:
                return False
            self._loading = True
            self._message = message
            self._pending = None
            self._generation += 1
            generation = self._generation
        thread = threading.Thread(
            target=self._run,
            args=(generation,),
            name="agy-quota-loader",
            daemon=True,
        )
        thread.start()
        return True

    def _run(self, generation: int) -> None:
        fetch = self._fetch or _startup_usage
        try:
            refreshed = fetch()
        except Exception:
            refreshed = {"_errors": ["could not refresh account quotas"]}
        with self._lock:
            if self._generation == generation:
                self._pending = refreshed
                self._loading = False

    def apply_to(self, usage: dict[str, Any]) -> bool:
        """Apply a finished background result on the main thread; return True if applied."""
        with self._lock:
            if self._pending is None:
                return False
            refreshed = self._pending
            self._pending = None
        usage.clear()
        usage.update(refreshed)
        return True

    def discard_stale(self) -> None:
        """Ignore any in-flight or unapplied fetch started before an account mutation."""
        with self._lock:
            self._generation += 1
            self._pending = None
            self._loading = False


def _reconcile_usage_cache(
    usage: dict[str | None, dict[str, Any]],
    quota_profiles: dict[str | None, dict[str, Any] | None],
    current: str | None,
) -> None:
    """Keep cached quota entries only when profile content fingerprints still match."""
    snapshots = {result["fingerprint"]: result for result in usage.values()}
    if current in quota_profiles and current not in usage:
        fingerprint = _usage_fingerprint(quota_profiles[current] or {})
        if fingerprint in snapshots:
            usage[current] = dict(snapshots[fingerprint])
    for name in list(usage):
        if (
            name not in quota_profiles
            or usage[name]["fingerprint"] != _usage_fingerprint(quota_profiles[name] or {})
        ):
            del usage[name]
        else:
            usage[name]["active"] = name == current


def _select_account_name(
    console: Any,
    qs: Any,
    prompt: str,
    names: list[str],
    empty_message: str,
) -> str | None:
    import questionary

    if not names:
        console.print(f"[yellow]{empty_message}[/]")
        return None
    choices = [questionary.Choice(name, name) for name in names] + [
        questionary.Choice("Back", "back")
    ]
    selected = _tui_ask(console, questionary.select(prompt, style=qs, choices=choices))
    return None if not selected or selected == "back" else selected


def _accounts_submenu(
    console: Any,
    qs: Any,
    target_type: str,
    usage: dict[str | None, dict[str, Any]] | None = None,
) -> bool:
    import questionary
    from rich.panel import Panel
    from rich.table import Table

    label = "CLI + App + Extension" if target_type == "cli-app" else "IDE"
    usage_cache = {} if usage is None else usage
    changed = False

    def load_profiles() -> tuple[
        dict[str, dict[str, Any] | None],
        dict[str | None, dict[str, Any] | None],
        str | None,
    ]:
        profiles = profile_bundles(target_type)
        quota_profiles, current = _usage_profiles(target_type, profiles)
        return profiles, quota_profiles, current

    while True:
        console.clear()
        try:
            profiles, quota_profiles, current = _tui_run(console, "Loading accounts…", load_profiles)
            names = list(profiles)
        except Exception as exc:
            console.print(f"[bold red]accounts error:[/] {exc}")
            _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))
            return changed

        table = Table(box=None, expand=True, pad_edge=False)
        table.add_column("Account", style="bold cyan")
        table.add_column("", style="bold green", no_wrap=True)
        if names:
            for name in names:
                table.add_row(name, "● active" if name == current else "")
        else:
            table.add_row("[dim]— none saved —[/]", "")
        console.print(
            Panel(table, title=f"[bold white]accounts ({label})[/] · switch login", border_style="cyan")
        )
        if None in quota_profiles:
            console.print(
                "Current login is unsaved; its quotas are available below or via Check usage / quota."
            )

        _reconcile_usage_cache(usage_cache, quota_profiles, current)
        _render_usage(console, usage_cache, label, current)

        choices = [
            questionary.Choice("Check usage / quota", "usage"),
            questionary.Choice("Save current login as…", "save"),
            questionary.Choice("Switch to…", "use"),
            questionary.Choice("Rename…", "rename"),
        ]
        if target_type == "cli-app":
            choices.append(questionary.Choice("Sign in with Google", "login"))
        choices.extend([
            questionary.Choice("Sign out locally", "logout"),
            questionary.Choice("Remove…", "rm"),
            questionary.Choice("Back", "back"),
        ])
        action = _tui_ask(
            console,
            questionary.select(
                "Accounts:",
                style=qs,
                qmark="»",
                choices=choices,
            ),
        )
        if action in (None, "back"):
            return changed
        console.clear()
        console.rule(f"[bold cyan]{action}[/]")

        if action == "usage":
            refreshed = _tui_run(
                console, "Refreshing account quotas…", _collect_usage, target_type, quota_profiles
            )
            for name, result in refreshed.items():
                result["active"] = name == current
            usage_cache.clear()
            usage_cache.update(refreshed)
            changed = True
            _render_usage(console, usage_cache, label, current)
            if not quota_profiles:
                console.print("[yellow]No active login or saved accounts.[/]")
        elif action == "save":
            name = _tui_ask(console, questionary.text("Name for this account:", style=qs))
            if name and name.strip():
                _tui_run(console, "Saving account…", acct_save, target_type, name.strip())
                changed = True
        elif action == "logout":
            _tui_run(console, "Signing out…", acct_logout, target_type)
            changed = True
        elif action == "use":
            selected = _select_account_name(console, qs, "Switch to:", names, "Nothing saved yet.")
            if selected:
                _tui_run(console, "Switching account…", acct_use, target_type, selected)
                changed = True
        elif action == "rename":
            old_name = _select_account_name(
                console, qs, "Select account to rename:", names, "Nothing saved yet."
            )
            if old_name:
                new_name = _tui_ask(console, questionary.text(f"New name for '{old_name}':", style=qs))
                if new_name and new_name.strip():
                    _tui_run(
                        console, "Renaming account…", acct_rename, target_type, old_name, new_name.strip()
                    )
                    changed = True
        elif action == "login":
            import threading

            cancel = threading.Event()
            # No paste prompt here: the menu owns the terminal, and Ctrl+C cancels the wait.
            if (
                _tui_run_op(
                    console,
                    "Waiting for Google sign-in (Ctrl+C to cancel)…",
                    lambda: acct_login(target_type, prompt=False, cancel=cancel),
                    on_cancel=cancel.set,
                )
                == 0
            ):
                changed = True
        elif action == "rm":
            selected = _select_account_name(console, qs, "Remove:", names, "Nothing to remove.")
            if selected:
                _tui_run(console, "Removing account…", acct_rm, target_type, selected)
                changed = True
        _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))


def _accounts_menu(
    console: Any,
    qs: Any,
    usage: dict[str, Any] | None = None,
    overrides: dict[str, str | None] | None = None,
) -> bool:
    import questionary

    if sys.platform == "darwin":
        while True:
            console.clear()
            action = _tui_ask(
                console,
                questionary.select(
                    "macOS accounts & desktop profiles:",
                    style=qs,
                    choices=[
                        questionary.Choice("Sign in with Google (CLI + App + Extension)", "login"),
                        questionary.Choice("List profiles", "list"),
                        questionary.Choice("Create isolated profile", "create"),
                        questionary.Choice("Open profile", "open"),
                        questionary.Choice("Repair profile login isolation", "repair"),
                        questionary.Choice("Back", "back"),
                    ],
                ),
            )
            if action in (None, "back"):
                return False
            if action == "login":
                import threading

                cancel = threading.Event()
                console.clear()
                console.rule("[bold cyan]login[/]")
                _tui_run_op(
                    console,
                    "Waiting for Google sign-in (Ctrl+C to cancel)…",
                    lambda: acct_login("cli-app", prompt=False, overrides=overrides, cancel=cancel),
                    on_cancel=cancel.set,
                )
                _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))
                continue
            args = [action]
            if action != "list":
                name = _tui_ask(
                    console,
                    questionary.text("Profile name (lowercase letters, digits, - or _):", style=qs),
                )
                if not name:
                    continue
                args.append(name.strip())
            _tui_run(console, "Updating desktop profile…", run_desktop_accounts, args, overrides)
            _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))
    if os.name != "nt":
        console.print("[yellow]Account management is Windows-only (except 'accounts cli-app login').[/]")
        _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))
        return False
    usage_by_target = {} if usage is None else usage
    changed = False
    while True:
        console.clear()
        action = _tui_ask(
            console,
            questionary.select(
                "Manage accounts for:",
                style=qs,
                qmark="»",
                choices=[
                    questionary.Choice("CLI + App + Extension", "cli-app"),
                    questionary.Choice("IDE", "ide"),
                    questionary.Choice("Back", "back"),
                ],
            ),
        )
        if action in (None, "back"):
            return changed
        if _accounts_submenu(console, qs, action, usage_by_target.setdefault(action, {})):
            changed = True


class _TuiSessionOutput:
    """The interactive session owns the alternate screen, not each question."""

    def __init__(self, output: Any) -> None:
        self.output = output

    def __getattr__(self, name: str) -> Any:
        return getattr(self.output, name)

    def enter_alternate_screen(self) -> None:
        pass

    def quit_alternate_screen(self) -> None:
        pass


class _TuiDisplay:
    """Retain Rich renderables while prompt_toolkit owns the alternate screen."""

    def __init__(self, console: Any, output: Any = None) -> None:
        import threading

        self.console = console
        self.output = output
        self.items: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self._cache: tuple[int, Any] | None = None
        self.follow_tail = False
        self._revision = 0
        self._lock = threading.RLock()

    def print(self, *objects: Any, **kwargs: Any) -> None:
        with self._lock:
            self.items.append((objects, kwargs))
            self._revision += 1
            self._cache = None

    def rule(self, title: str = "", **kwargs: Any) -> None:
        from rich.rule import Rule

        self.print(Rule(title, **kwargs))

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache = None

    def clear(self) -> None:
        with self._lock:
            self.items.clear()
            self._revision += 1
            self._cache = None
            self.follow_tail = False

    def formatted(self, width: int) -> Any:
        import io
        from prompt_toolkit.formatted_text import ANSI, to_formatted_text
        from rich.console import Console

        with self._lock:
            if self._cache is not None and self._cache[0] == width:
                return self._cache[1]
            items, revision = list(self.items), self._revision
        buffer = io.StringIO()
        # Set both dimensions: Rich otherwise ignores an explicit width
        # when the parent process declares TERM=dumb.
        renderer = Console(
            file=buffer,
            width=max(1, width),
            height=self.console.height,
            force_terminal=True,
            color_system="truecolor",
            legacy_windows=False,
        )
        for objects, kwargs in items:
            renderer.print(*objects, **kwargs)
        text = to_formatted_text(ANSI(buffer.getvalue().rstrip("\n")))
        with self._lock:
            if self._revision == revision:
                self._cache = width, text
        return text


class _TuiAskSession:
    """Embed a Rich header and async loading spinner around a questionary prompt."""

    def __init__(
        self,
        console: _TuiDisplay,
        question: Any,
        operations: dict[str, tuple[str, Callable[[], Any]]],
        on_poll: Callable[[], bool] | None = None,
        on_cancel: Callable[[], None] | None = None,
    ) -> None:
        self.console = console
        self.question = question
        self.operations = operations
        self.on_poll = on_poll
        self.on_cancel = on_cancel
        self.app = question.application
        if console.output is not None:
            self.app.output = self.app.renderer.output = console.output
        self.menu = self.app.layout.container
        self.focus = self.app.layout.current_control
        self.scroll: int | None = None
        self.loading: dict[str, Any] = {}
        self._exit_question = self.app.exit

    def _header_text(self) -> Any:
        return self.console.formatted(self.app.output.get_size().columns)

    def _menu_height(self) -> int:
        if self.loading:
            return 1
        size = self.app.output.get_size()
        return min(size.rows, self.menu.preferred_height(size.columns, size.rows).preferred)

    def _header_metrics(self) -> tuple[int, int, int]:
        from prompt_toolkit.formatted_text import fragment_list_to_text

        text = fragment_list_to_text(self._header_text())
        lines = text.count("\n") + 1 if text else 0
        available = max(0, self.app.output.get_size().rows - self._menu_height())
        hint = int(lines > available and available > 1)
        return lines, min(lines, available - hint), hint

    def _scroll_position(self) -> int:
        lines, height, _ = self._header_metrics()
        limit = max(0, lines - height)
        if self.scroll is not None:
            return min(limit, max(0, self.scroll))
        return limit if self.console.follow_tail else 0

    def _build_key_bindings(self) -> Any:
        from prompt_toolkit.filters import Condition
        from prompt_toolkit.key_binding import KeyBindings

        bindings = KeyBindings()

        @bindings.add("c-c", eager=True)
        def cancel(event: Any) -> None:
            event.app.exit(exception=KeyboardInterrupt)

        @bindings.add("<any>", filter=Condition(lambda: bool(self.loading)))
        def ignore_while_loading(event: Any) -> None:
            del event

        @bindings.add("pageup")
        @bindings.add("pagedown")
        def scroll_header(event: Any) -> None:
            step = max(1, self._header_metrics()[1] - 1)
            delta = -step if event.key_sequence[0].key == "pageup" else step
            self.scroll = self._scroll_position() + delta

        return bindings

    async def _animate(self) -> None:
        import asyncio

        while self.loading:
            self.loading["display"].invalidate_cache()
            self.app.invalidate()
            await asyncio.sleep(0.08)

    async def _poll_background(self) -> None:
        import asyncio

        assert self.on_poll is not None
        while True:
            await asyncio.sleep(0.08)
            if self.loading:
                continue
            keep_going = self.on_poll()
            self.app.invalidate()
            if not keep_going:
                return

    async def _run_operation(self, answer: Any, callback: Callable[[], Any]) -> None:
        import asyncio

        try:
            await self.app.loop.run_in_executor(None, callback)
        except asyncio.CancelledError:
            raise
        except BaseException as error:
            self._exit_question(exception=error)
        else:
            if self.loading.get("cancelled"):
                self._exit_question(exception=KeyboardInterrupt)
            else:
                self._exit_question(result=answer)
        finally:
            self.loading.clear()
            self.app.layout.focus(self.focus)

    def _exit_or_run(
        self,
        indicator: Any,
        result: Any = None,
        exception: Any = None,
        style: str = "",
    ) -> None:
        is_interrupt = exception is KeyboardInterrupt or isinstance(exception, KeyboardInterrupt)
        if self.loading and is_interrupt:
            if self.on_cancel is not None:
                self.on_cancel()
                return
            # Finish writes and their verification/rollback before closing UI.
            self.loading["cancelled"] = True
            return
        # Keep this application and its alternate screen alive until the
        # operation finishes, including the existing tables and resize handling.
        if self.operations and exception is None and result in self.operations:
            if not self.loading:
                from rich.spinner import Spinner

                message, callback = self.operations[result]
                spinner = _TuiDisplay(self.console.console)
                spinner.print(Spinner("dots", text=message, style="cyan"))
                self.loading["display"] = spinner
                self.app.layout.focus(indicator)
                self.app.create_background_task(self._animate())
                self.app.create_background_task(self._run_operation(result, callback))
            return
        self._exit_question(result=result, exception=exception, style=style)

    def run(self) -> Any:
        from prompt_toolkit.data_structures import Point
        from prompt_toolkit.filters import Condition
        from prompt_toolkit.key_binding import ConditionalKeyBindings, merge_key_bindings
        from prompt_toolkit.layout import ConditionalContainer, HSplit, Layout, Window
        from prompt_toolkit.layout.controls import FormattedTextControl
        from prompt_toolkit.layout.dimension import Dimension

        header = FormattedTextControl(
            self._header_text,
            show_cursor=False,
            get_cursor_position=lambda: Point(0, self._scroll_position()),
        )
        indicator = FormattedTextControl(
            lambda: (
                self.loading["display"].formatted(self.app.output.get_size().columns)
                if self.loading
                else []
            ),
            focusable=True,
            show_cursor=False,
        )

        self.app.layout = Layout(
            HSplit([
                Window(
                    header,
                    height=lambda: Dimension.exact(self._header_metrics()[1]),
                    get_vertical_scroll=lambda _: self._scroll_position(),
                    always_hide_cursor=True,
                ),
                Window(
                    FormattedTextControl(
                        "PgUp/PgDn: scroll tables and results",
                        style="class:instruction",
                    ),
                    height=lambda: Dimension.exact(self._header_metrics()[2]),
                ),
                ConditionalContainer(
                    HSplit([self.menu], height=lambda: Dimension.exact(self._menu_height())),
                    filter=Condition(lambda: not self.loading),
                ),
                ConditionalContainer(
                    Window(indicator, height=1, always_hide_cursor=True),
                    filter=Condition(lambda: bool(self.loading)),
                ),
                Window(),
            ]),
            focused_element=self.focus,
        )
        self.app.full_screen = self.app.renderer.full_screen = True
        self.app.key_bindings = merge_key_bindings([
            ConditionalKeyBindings(
                self.app.key_bindings,
                filter=Condition(lambda: not self.loading),
            ),
            self._build_key_bindings(),
        ])
        self.app.min_redraw_interval = 0.03
        self.app.terminal_size_polling_interval = 0.1
        self.app.exit = functools.partial(self._exit_or_run, indicator)
        if self.on_poll is not None:
            self.app.pre_run_callables.append(
                lambda: self.app.create_background_task(self._poll_background())
            )
        try:
            return self.question.unsafe_ask()
        except KeyboardInterrupt:
            return None


def _tui_ask(
    console: _TuiDisplay,
    question: Any,
    operations: dict[str, tuple[str, Callable[[], Any]]] | None = None,
    on_poll: Callable[[], bool] | None = None,
    on_cancel: Callable[[], None] | None = None,
) -> Any:
    return _TuiAskSession(
        console, question, operations or {}, on_poll=on_poll, on_cancel=on_cancel
    ).run()


@contextlib.contextmanager
def _tui_output(console: _TuiDisplay) -> Iterator[None]:
    """Keep scriptable commands' ordinary print output in the menu screen."""
    from rich.text import Text

    class LogStream:
        def __init__(self) -> None:
            self.pending = ""

        def write(self, value: str) -> int:
            self.pending += value
            if "\n" in self.pending:
                lines, self.pending = self.pending.rsplit("\n", 1)
                # Older Rich decoders discard line breaks in from_ansi().
                for line in lines.split("\n"):
                    console.print(Text.from_ansi(line))
                console.follow_tail = True
            return len(value)

        def flush(self) -> None:
            if self.pending:
                console.print(Text.from_ansi(self.pending), end="")
                console.follow_tail = True
                self.pending = ""

    buffer = LogStream()
    try:
        with contextlib.redirect_stdout(buffer):
            yield
    finally:
        buffer.flush()


def _tui_run_op(
    console: _TuiDisplay,
    message: str,
    operation_fn: Callable[[], Any],
    *,
    on_cancel: Callable[[], None] | None = None,
) -> Any:
    """Run any operation inside the same UI, retaining live output and resize."""
    import questionary

    results: list[Any] = []

    def operation() -> None:
        with _tui_output(console):
            results.append(operation_fn())

    question = questionary.press_any_key_to_continue(message)
    question.application.pre_run_callables.append(
        lambda: question.application.exit(result="operation")
    )
    if _tui_ask(console, question, {"operation": (message, operation)}, on_cancel=on_cancel) is None:
        raise KeyboardInterrupt
    return results[0]


def _tui_run(
    console: _TuiDisplay, message: str, callback: Callable[..., Any], *args: Any, **kwargs: Any
) -> Any:
    """Run any operation inside the same UI, retaining live output and resize."""
    return _tui_run_op(console, message, lambda: callback(*args, **kwargs))


@contextlib.contextmanager
def _tui_console() -> Iterator[_TuiDisplay]:
    """Keep menu output out of shell history and restore Windows console flags."""
    from prompt_toolkit.application import get_app_session
    from rich.console import Console

    restore: tuple[Any, Any, int] | None = None
    if os.name == "nt" and sys.stdout.isatty():
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetStdHandle.argtypes = [wintypes.DWORD]
        kernel.GetStdHandle.restype = wintypes.HANDLE
        kernel.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetConsoleMode.restype = wintypes.BOOL
        kernel.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.SetConsoleMode.restype = wintypes.BOOL
        handle = kernel.GetStdHandle(_WIN_STD_OUTPUT_HANDLE)
        mode = wintypes.DWORD()
        # Rich otherwise selects its legacy renderer, which ignores screen erase.
        if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            if kernel.SetConsoleMode(handle, mode.value | _WIN_ENABLE_VIRTUAL_TERMINAL_PROCESSING):
                restore = kernel, handle, mode.value
    try:
        console = Console()
        output = get_app_session().output
        output.enter_alternate_screen()
        try:
            output.flush()
            yield _TuiDisplay(console, _TuiSessionOutput(output))
        finally:
            output.quit_alternate_screen()
            output.show_cursor()
            output.flush()
    finally:
        if restore is not None:
            kernel, handle, saved_mode = restore
            kernel.SetConsoleMode(handle, saved_mode)


def interactive(
    overrides: dict[str, str | None], macos_disable_library_validation: bool = False
) -> int:
    with _tui_console() as console:
        return _interactive(console, overrides, macos_disable_library_validation)


def _interactive(
    console: _TuiDisplay,
    overrides: dict[str, str | None],
    macos_disable_library_validation: bool = False,
) -> int:
    import questionary

    qs = questionary.Style([
        ("qmark", "fg:#00afff bold"),
        ("pointer", "fg:#00afff bold"),
        ("highlighted", "fg:#00afff bold"),
        ("selected", "fg:#00ff87 bold"),
        ("answer", "fg:#00ff87 bold"),
    ])
    usage: dict[str, Any] = {}
    quota_loader = _QuotaLoader()
    if os.name == "nt":
        quota_loader.start("Loading account quotas…")
    paths, status = _tui_run(console, "Scanning installed apps…", scan, overrides)

    def refresh_status() -> None:
        nonlocal paths, status
        paths, status = scan(overrides)

    def render_dashboard() -> None:
        from rich.spinner import Spinner
        from rich.text import Text

        quota_loader.apply_to(usage)
        console.clear()
        _render(console, paths, status)
        if os.name != "nt":
            return
        has_tables = False
        for target_type, label in (("cli-app", "CLI + App + Extension"), ("ide", "IDE")):
            scope_usage = usage.get(target_type, {})
            if scope_usage:
                has_tables = True
                _render_usage(console, scope_usage, label)
        errors = usage.get("_errors", [])
        if quota_loader.loading:
            spinner = Spinner("dots", text=quota_loader.message, style="cyan")
            if has_tables:
                console.print(spinner)
            else:
                _render_usage_panel(console, spinner)
        elif errors:
            if has_tables:
                for error in errors:
                    console.print(error, style="yellow", markup=False)
            else:
                _render_usage_panel(console, Text("\n".join(errors), style="yellow"))

    def poll_quotas() -> bool:
        if quota_loader.has_pending():
            render_dashboard()
            return quota_loader.loading
        if quota_loader.loading:
            console.invalidate_cache()
            return True
        return False

    choices = [
        questionary.Choice("Patch app(s)", "patch"),
        questionary.Choice("Restore app(s) from backup", "restore"),
        questionary.Choice("Manage accounts", "accounts"),
    ]
    operations: dict[str, tuple[str, Callable[[], Any]]] = {
        "refresh": ("Refreshing app status…", refresh_status),
    }
    if os.name == "nt":
        choices.append(questionary.Choice("Refresh quotas", "refresh-quotas"))
    choices.extend([
        questionary.Choice("Refresh status", "refresh"),
        questionary.Choice("Quit", "quit"),
    ])

    while True:
        render_dashboard()
        watch = poll_quotas if (quota_loader.loading or quota_loader.has_pending()) else None
        action = _tui_ask(
            console,
            questionary.select("What do you want to do?", style=qs, qmark="»", choices=choices),
            operations=operations,
            on_poll=watch,
        )
        if action in (None, "quit"):
            return 0
        if action == "refresh":
            continue
        if action == "refresh-quotas":
            quota_loader.start("Refreshing account quotas…")
            continue
        if action == "accounts":
            quota_loader.apply_to(usage)
            if _accounts_menu(console, qs, usage, overrides=overrides):
                quota_loader.discard_stale()
            continue

        console.clear()
        console.rule(f"[bold cyan]{action}[/]")
        opts = []
        for target in TARGETS:
            path = paths[target]
            status_label = status[target]
            if not path:
                continue
            if action == "patch" and status_label in (
                "patched",
                HOMEBREW_WRAPPER_STATUS,
                SHELL_WRAPPER_STATUS,
            ):
                continue
            if action == "restore" and status_label != "patched":
                continue
            opts.append(questionary.Choice(f"{SPEC[target]['name']}  · {status_label}", value=target))

        if not opts:
            if action == "patch" and HOMEBREW_WRAPPER_STATUS in status.values():
                console.print(
                    "[yellow]Cannot locate the executable behind the Homebrew wrapper. "
                    "Use --path-cli with the real Antigravity CLI binary.[/]"
                )
            elif action == "patch" and SHELL_WRAPPER_STATUS in status.values():
                console.print(
                    "[yellow]Cannot locate the executable behind the shell wrapper. "
                    "Use --path-cli with the real Antigravity CLI binary.[/]"
                )
            else:
                console.print(f"[yellow]Nothing to {action}.[/]")
            _tui_ask(console, questionary.press_any_key_to_continue("Enter to continue…", style=qs))
            continue

        selected = _tui_ask(
            console,
            questionary.checkbox(f"Select app(s) to {action}:", choices=opts, style=qs),
        )
        if not selected:
            continue

        def apply_action() -> None:
            run(
                action,
                selected,
                overrides,
                macos_disable_library_validation=macos_disable_library_validation,
            )
            # Restoring a shared agy also changes the other target's status.
            for target in TARGETS:
                status[target] = _status_of(target, paths[target])

        progress = "Patching app(s)…" if action == "patch" else "Restoring app(s)…"
        _tui_run(console, progress, apply_action)
        console.rule(style="dim")
        _tui_ask(
            console,
            questionary.press_any_key_to_continue("Enter to return to the menu…", style=qs),
        )


# =============================================================================
# CLI Entrypoint
# =============================================================================

def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Manage the Antigravity environment (patch location gates and manage profiles). "
            "Run with no arguments for the interactive menu."
        )
    )
    parser.add_argument(
        "action",
        choices=("menu", "status", "patch", "restore", "accounts"),
        nargs="?",
        help=(
            "menu (default) | status | patch | restore | "
            "accounts app <list|create|open|repair> [name] (macOS) | "
            "accounts <cli-app|ide> <list|save|use|rename|current|logout|rm|usage|login> "
            "[name1] [name2] [--no-browser] [--port <port>] [--timeout <seconds>]"
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=[],
        metavar="{" + ",".join(TARGETS) + "}",
        help="which apps to act on (default: all)",
    )
    for target in TARGETS:
        parser.add_argument(f"--path-{target}", help=f"explicit path for {target}")
    parser.add_argument(
        "--macos-disable-library-validation",
        action="store_true",
        help=(
            "allow an Electron app's main executable to load other/unsigned libraries "
            "after ad-hoc signing (macOS patch/menu only)"
        ),
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="accounts cli-app login: print the sign-in URL instead of opening a browser",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="accounts cli-app login: loopback port for the sign-in callback (default: any free port)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help=(
            "accounts cli-app login: seconds to wait for the sign-in callback "
            f"(default: {_LOGIN_TIMEOUT})"
        ),
    )
    args = parser.parse_args(argv)

    if args.macos_disable_library_validation and (
        sys.platform != "darwin" or args.action not in (None, "menu", "patch")
    ):
        parser.error("--macos-disable-library-validation is only available for patch/menu on macOS")

    has_login_opts = args.no_browser or args.port is not None or args.timeout is not None
    is_login_cmd = (
        args.action == "accounts"
        and len(args.targets) >= 2
        and args.targets[0].lower() == "cli-app"
        and args.targets[1].lower() in ("login", "signin")
    )
    if has_login_opts and not is_login_cmd:
        parser.error("--no-browser, --port, and --timeout are only available for 'accounts cli-app login'")
    if args.port is not None and not (0 <= args.port <= 65535):
        parser.error("--port must be between 0 and 65535")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be a positive number of seconds")

    overrides = {target: getattr(args, f"path_{target}") for target in TARGETS}
    if args.action == "accounts":
        return run_accounts(
            args.targets,
            overrides,
            login={
                "open_browser": not args.no_browser,
                "port": 0 if args.port is None else args.port,
                "timeout": _LOGIN_TIMEOUT if args.timeout is None else args.timeout,
            },
        )

    invalid_targets = [target for target in args.targets if target not in TARGETS]
    if invalid_targets:
        parser.error(
            f"invalid target(s): {', '.join(invalid_targets)} "
            f"(choose from: {', '.join(TARGETS)})"
        )

    if args.action in (None, "menu"):
        try:
            import questionary  # noqa: F401
            import rich  # noqa: F401
            from prompt_toolkit import VERSION as toolkit_version

            if tuple(map(int, toolkit_version[:3])) < (3, 0, 34):
                raise ImportError("interactive menu requires prompt-toolkit >= 3.0.34")
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise RuntimeError("not a terminal")
            return interactive(
                overrides,
                macos_disable_library_validation=args.macos_disable_library_validation,
            )
        except KeyboardInterrupt:
            print()
            return 0
        except ImportError:
            warn('interactive menu needs:  pip install rich questionary "prompt-toolkit>=3.0.34,<4"')
            if args.action == "menu":
                return 2
        except Exception:
            if args.action == "menu":
                warn("interactive menu needs a real terminal")
                return 2
        print("agy-manager - status")
        return run("status", list(TARGETS), overrides)

    targets = args.targets if args.targets else list(TARGETS)
    print(f"agy-manager - {args.action}")
    return run(
        args.action,
        targets,
        overrides,
        macos_disable_library_validation=args.macos_disable_library_validation,
    )


if __name__ == "__main__":
    raise SystemExit(main())
