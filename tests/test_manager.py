import base64
import contextlib
import errno
import io
import json
import os
import plistlib
import sqlite3
import struct
import tempfile
import unittest
from unittest import mock

import manager


def _write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def _try_symlink(source, target, target_is_directory=False):
    try:
        os.symlink(source, target, target_is_directory=target_is_directory)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314 or e.errno in (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.ENOTSUP):
            return False
        raise
    return True


def _minimal_pe(code=b"", data=b"", machine=0x8664):
    # One executable and one data section.
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", image, 0x84, machine)
    struct.pack_into("<H", image, 0x86, 2)
    struct.pack_into("<H", image, 0x94, 0)
    section_table = 0x98
    image[section_table:section_table + 8] = b".text\0\0\0"
    struct.pack_into("<II", image, section_table + 16, 0x40, 0x200)
    struct.pack_into("<I", image, section_table + 36, 0x60000020)
    second = section_table + 40
    image[second:second + 8] = b".data\0\0\0"
    struct.pack_into("<II", image, second + 16, 0x40, 0x280)
    struct.pack_into("<I", image, second + 36, 0xC0000040)
    image[0x200:0x200 + len(code)] = code
    image[0x280:0x280 + len(data)] = data
    return bytes(image)


def _minimal_elf(code=b"", machine=0x3E):
    # One executable and one read-only segment.
    code_size = max(0x20, len(code))
    data_offset = 0x100 + code_size
    image = bytearray(max(0x200, data_offset + 0x20))
    image[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", image, 18, machine)
    struct.pack_into("<Q", image, 32, 64)
    struct.pack_into("<HH", image, 54, 56, 2)
    struct.pack_into("<II", image, 64, 1, 5)
    struct.pack_into("<Q", image, 72, 0x100)
    struct.pack_into("<Q", image, 96, code_size)
    second = 64 + 56
    struct.pack_into("<II", image, second, 1, 4)
    struct.pack_into("<Q", image, second + 8, data_offset)
    struct.pack_into("<Q", image, second + 32, 0x20)
    image[0x100:0x100 + len(code)] = code
    return bytes(image)


def _minimal_macho(cputype=0x01000007):
    # One __TEXT,__text section.
    image = bytearray(0x300)
    image[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", image, 4, cputype)
    struct.pack_into("<I", image, 16, 1)
    struct.pack_into("<I", image, 20, 152)
    command = 32
    struct.pack_into("<II", image, command, 0x19, 152)
    struct.pack_into("<I", image, command + 64, 1)
    section = command + 72
    image[section:section + 16] = b"__text" + b"\0" * 10
    image[section + 16:section + 32] = b"__TEXT" + b"\0" * 10
    struct.pack_into("<Q", image, section + 40, 0x20)
    struct.pack_into("<I", image, section + 48, 0x200)
    struct.pack_into("<I", image, section + 64, 0x80000400)
    return bytes(image)

def _minimal_fat_macho(cputypes=(0x01000007,)):
    image = bytearray(0x100 + len(cputypes) * 0x400)
    image[:4] = b"\xca\xfe\xba\xbe"
    struct.pack_into(">I", image, 4, len(cputypes))
    for i, cputype in enumerate(cputypes):
        thin = _minimal_macho(cputype)
        offset = 0x100 + i * 0x400
        struct.pack_into(">IIIII", image, 8 + i * 20, cputype, 3, offset, len(thin), 8)
        image[offset:offset + len(thin)] = thin
    return bytes(image)


def _mac_app(tmp, electron=False):
    tmp = os.path.realpath(tmp)
    app = os.path.join(tmp, "Antigravity.app")
    contents = os.path.join(app, "Contents")
    main = os.path.join(contents, "MacOS", "Antigravity")
    signature = os.path.join(contents, "_CodeSignature", "CodeResources")
    language_server = os.path.join(contents, "Resources", "bin", "language_server")
    main_js = os.path.join(contents, "Resources", "app", "out", "main.js")
    for path in (main, signature, language_server, main_js):
        os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(os.path.join(contents, "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleExecutable": "Antigravity"}, f)
    _write(main, b"vendor-main-signature")
    _write(signature, b"vendor-resource-envelope")
    _write(language_server, _minimal_macho())
    _write(main_js, b"original-js")
    if electron:
        framework = os.path.join(contents, "Frameworks", "Electron Framework.framework", "Electron Framework")
        os.makedirs(os.path.dirname(framework))
        _write(framework, b"vendor-framework-signature")
    return app, main, signature, language_server, main_js


class GateStateTests(unittest.TestCase):
    def setUp(self):
        self.gate = manager.Gate(b"ORIG", b"DONE", b"DONE")

    def test_duplicate_and_mixed_signatures_are_ambiguous(self):
        with self.assertRaises(manager.SignatureNotFound):
            self.gate.find(b"OTHER")
        for data in (b"ORIG--ORIG", b"DONE--DONE", b"ORIG--DONE"):
            with self.subTest(data=data), self.assertRaises(manager.SignatureAmbiguous):
                self.gate.find(data)

    def test_multigate_scans_only_matching_architecture(self):
        x64 = manager.Gate(b"X64", b"X64P", b"X64P", arch="x64")
        arm64 = manager.Gate(b"ARM", b"ARMP", b"ARMP", arch="arm64")
        multi = manager.MultiGate(x64, arm64)
        self.assertEqual(multi.resolve(b"X64--ARM", arch="x64"), ("unpatched", 0, x64))
        self.assertEqual(multi.resolve(b"X64--ARM", arch="arm64"), ("unpatched", 5, arm64))
        with self.assertRaises(manager.SignatureAmbiguous):
            multi.resolve(b"X64--ARM")

    def test_current_signatures_recognize_original_and_patched_states(self):
        fixtures = (
            # CLI 1.5.28 Windows x64, offset 0x3aeff34, SHA256
            # 6d37dca0411c925695687eadc38aa414693fa4ac6f8d91db82b768c2dd600b02.
            (manager.CLI_GATE, manager.CLI_GATE_X64, 9,
             "4885c90f84c7010000807908000f85bd0100004889c8e8fa6bfaff"
             "488b0c2448898c2498000000488b4c240848894c2458"),
            # CLI 1.5.28 Windows ARM64, offset 0x33514d8, SHA256
            # 34c601ae6ee7e6eca0d6ae94090b77b2f12db75e3c6ae5868fda128e5335c774.
            (manager.CLI_GATE, manager.CLI_GATE_ARM64, 8,
             "e11700b5a00b00b402204039620b00373cd6fe97"
             "e04b00f9e12b00f9e0037cb2"),
            # Manager 2.38.0 Windows x64, offset 0x33865f4, SHA256
            # 4faa9277c25164c81036012c6aa1c8ebfa49e1aa482f51a0ba64cd5ef0bf9fd4.
            (manager.MANAGER_GATE, manager.MANAGER_GATE_X64, 0,
             "80780800743e488b54247848895060"),
            # Manager 2.38.0 Windows ARM64, offset 0x2dc6a4c, SHA256
            # aeb6f3dd0220054226da07c1294a169033a2cb1034cdda4ebd48d1a5fb0b99bf.
            (manager.MANAGER_GATE, manager.MANAGER_GATE_ARM64, 0,
             "03204039a3010036e31348a9031006a9"),
            # Extension 1.14.0 / agy 1.5.28 Windows x64, offset 0x3137ffc, SHA256
            # 6d37dca0411c925695687eadc38aa414693fa4ac6f8d91db82b768c2dd600b02.
            (manager.EXTENSION_GATE, manager.EXTENSION_GATE_X64, 0,
             "80780800743b488b54247048895060"),
            # Extension backend agy 1.5.28 macOS ARM64, offset 0x28bc688, SHA256
            # c3d7830aea80434d3be632b5a8a11e47bb3f765856c2aa010bc4f9f775eebac2.
            (manager.EXTENSION_GATE, manager.MANAGER_GATE_ARM64, 0,
             "03204039a3010036e31348a9031006a9"),
        )
        for multi, gate, offset, hex_source in fixtures:
            with self.subTest(target=multi.desc, arch=gate.arch):
                source = bytes.fromhex(hex_source)
                self.assertEqual(multi.resolve(source, arch=gate.arch), ("unpatched", offset, gate))
                patched = source[:offset] + gate.fix + source[offset + len(gate.fix):]
                self.assertEqual(multi.resolve(patched, arch=gate.arch), ("patched", offset, gate))

    def test_arm64_signatures_require_correct_registers(self):
        cases = (
            (manager.CLI_GATE,
             "e21700b5a00b00b402204039620b00373cd6fe97"
             "e04b00f9e12b00f9e0037cb2"),
            (manager.MANAGER_GATE, "03204039a4010036e31348a9031006a9"),
            (manager.EXTENSION_GATE, "03204039a4010036e31348a9031006a9"),
        )
        for gate, hex_source in cases:
            with self.subTest(target=gate.desc), self.assertRaises(manager.SignatureNotFound):
                gate.resolve(bytes.fromhex(hex_source), arch="arm64")


class ExecutableRangeTests(unittest.TestCase):
    def _info(self, payload):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture")
            _write(path, payload)
            return manager.executable_info(path)

    def test_executable_ranges_and_architectures(self):
        fixtures = (
            (_minimal_pe(), "x64", ((0x200, 0x240),)),
            (_minimal_pe(machine=0xAA64), "arm64", ((0x200, 0x240),)),
            (_minimal_elf(), "x64", ((0x100, 0x120),)),
            (_minimal_elf(machine=0xB7), "arm64", ((0x100, 0x120),)),
            (_minimal_macho(), "x64", ((0x200, 0x220),)),
            (_minimal_macho(cputype=0x0100000C), "arm64", ((0x200, 0x220),)),
            (_minimal_fat_macho(), "x64", ((0x300, 0x320),)),
            (_minimal_fat_macho((0x01000007, 0x0100000C)), None,
             ((0x300, 0x320), (0x700, 0x720))),
        )
        for payload, arch, ranges in fixtures:
            with self.subTest(arch=arch, magic=payload[:4]):
                self.assertEqual(self._info(payload), (ranges, arch))

    def test_gate_status_ignores_non_executable_match(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture.exe")
            _write(path, _minimal_pe(code=b"safe", data=b"ORIG"))
            self.assertEqual(manager.gate_status(path, gate)[0], "unknown")
            _write(path, _minimal_pe(code=b"ORIG", data=b"ORIG"))
            self.assertEqual(manager.gate_status(path, gate)[0], "unpatched")

    def test_gate_status_routes_detected_architecture(self):
        x64 = manager.Gate(b"X64", b"X64P", b"X64P", arch="x64")
        arm64 = manager.Gate(b"ARM", b"ARMP", b"ARMP", arch="arm64")
        gate = manager.MultiGate(x64, arm64)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture.exe")
            _write(path, _minimal_pe(code=b"X64--ARM", machine=0x8664))
            self.assertEqual(manager.gate_status(path, gate)[0], "unpatched")
            _write(path, _minimal_pe(code=b"X64--ARM", machine=0xAA64))
            self.assertEqual(manager.gate_status(path, gate)[0], "unpatched")

    def test_executable_info_reports_scripts_and_unknown_formats_without_macho_error(self):
        cases = (
            (b"#!/bin/sh\nexec /usr/lib/antigravity-cli/agy \"$@\"\n", "script wrapper"),
            (b"plain text file", "unsupported executable format"),
            (b"", "unsupported executable format"),
        )
        for payload, expected in cases:
            with self.subTest(expected=expected, magic=payload[:4]):
                with self.assertRaises(ValueError) as cm:
                    self._info(payload)
                self.assertIn(expected, str(cm.exception))
                self.assertNotIn("unsupported Mach-O header", str(cm.exception))


class CliDiscoveryTests(unittest.TestCase):
    def test_path_selection_precedes_newer_installations_and_preserves_fallbacks(self):
        for platform in ("posix", "nt"):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as home:
                name = "agy.exe" if platform == "nt" else "agy"
                preferred = os.path.join(home, "path", name)
                older = os.path.join(home, "agy", "bin", name) if platform == "nt" else os.path.join(home, ".local", "bin", name)
                newer = os.path.join(home, "agy-new", name) if platform == "nt" else os.path.join(home, "bin", name)
                for timestamp, path in enumerate((preferred, older, newer), start=1):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    _write(path, b"fixture")
                    os.utime(path, (timestamp, timestamp))
                existing = {preferred, older, newer}
                for entry, expected in ((preferred, [preferred, newer, older]),
                                        (None, [newer, older]),
                                        (os.path.join(home, "missing", name), [newer, older])):
                    with (self.subTest(entry=entry),
                          mock.patch.object(manager.os, "name", platform),
                          mock.patch.object(manager.os.path, "expanduser", return_value=home),
                          mock.patch.object(manager.os.path, "exists", side_effect=lambda p: p in existing),
                          mock.patch.object(manager, "_roots", return_value=[home]),
                          mock.patch.object(manager.shutil, "which", return_value=entry),
                          mock.patch.object(manager.subprocess, "run", side_effect=AssertionError("app executed"))):
                        self.assertEqual(manager.cli_default_paths(), expected)
                        self.assertEqual(manager.resolve("cli", None), expected[0])
                        self.assertEqual(manager.resolve("cli", older), older)

    def test_linux_shell_wrapper_resolution_and_safe_blocking(self):
        cli_x64 = bytes.fromhex(
            "4885c90f84c7010000807908000f85bd0100004889c8e8fa6bfaff"
            "488b0c2448898c2498000000488b4c240848894c2458"
        )
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "linux"),
              mock.patch.object(manager.subprocess, "run", side_effect=AssertionError("wrapper executed"))):
            wrapper = os.path.join(tmp, "bin", "agy")
            binary = os.path.join(tmp, "lib", "antigravity-cli", "agy")
            other_script = os.path.join(tmp, "lib", "other.sh")
            macho = os.path.join(tmp, "lib", "macho")
            os.makedirs(os.path.dirname(wrapper))
            os.makedirs(os.path.dirname(binary))
            original_elf = _minimal_elf(code=cli_x64)
            _write(binary, original_elf)
            _write(other_script, b"#!/bin/sh\nexit 0\n")
            _write(macho, _minimal_macho())
            shell_binary = binary.replace(os.sep, "/")
            cli = dict(manager.SPEC["cli"], find=lambda: [wrapper])

            valid_wrappers = (
                f'#!/bin/sh\nexport AGY_CLI_DISABLE_AUTO_UPDATE=1\nexec {shell_binary} "$@"\n',
                f'#!/bin/bash\n# distro launcher\n\nAGY_CLI_DISABLE_AUTO_UPDATE="true" exec "{shell_binary}" "$@"\n',
                f'#!/usr/bin/env sh\nexport A=1 B="two"\nexec "{shell_binary}" "$@"\n',
            )
            for script in valid_wrappers:
                with self.subTest(valid=script.splitlines()[0]):
                    source = script.encode()
                    _write(wrapper, source)
                    with mock.patch.dict(manager.SPEC, {"cli": cli}):
                        self.assertEqual(manager.resolve("cli", None), os.path.realpath(binary))
                        self.assertEqual(manager.resolve("cli", wrapper), os.path.realpath(binary))
                        self.assertEqual(manager.state("cli"), (os.path.realpath(binary), "unpatched"))
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertEqual(manager.run("patch", ["cli"], {}), 0)
                            self.assertEqual(manager.state("cli"), (os.path.realpath(binary), "patched"))
                            self.assertEqual(manager.run("restore", ["cli"], {}), 0)
                            self.assertEqual(manager.state("cli"), (os.path.realpath(binary), "unpatched"))
                    with open(wrapper, "rb") as f:
                        self.assertEqual(f.read(), source)
                    with open(binary, "rb") as f:
                        self.assertEqual(f.read(), original_elf)

            blocked_wrappers = (
                f'#!/bin/sh\nexec "{shell_binary}.missing" "$@"\n',
                f'#!/bin/sh\nexec "{other_script.replace(os.sep, "/")}" "$@"\n',
                f'#!/bin/sh\nexec "{macho.replace(os.sep, "/")}" "$@"\n',
                f'#!/bin/sh\nexec "{wrapper.replace(os.sep, "/")}" "$@"\n',
                f'#!/bin/sh\nexec "{shell_binary}" "$@"; exit 0\n',
                f'#!/bin/sh\nexec "{shell_binary}" "$@"\nexit 0\n',
                '#!/bin/sh\nexec "$(touch sentinel)" "$@"\n',
                '#!/bin/sh\nexec "$AGY_BINARY" "$@"\n',
                f'#!/bin/sh\nexport X=$(id)\nexec "{shell_binary}" "$@"\n',
                '#!/bin/sh\nexit 0\n',
            )
            for script in blocked_wrappers:
                with self.subTest(blocked=script):
                    source = script.encode()
                    _write(wrapper, source)
                    self.assertEqual(manager.resolve("cli", wrapper), wrapper)
                    self.assertEqual(manager.gate_status(wrapper, manager.CLI_GATE)[0],
                                     manager.SHELL_WRAPPER_STATUS)

            readonly_source = b"#!/bin/sh\nexit 0\n"
            _write(wrapper, readonly_source)
            os.chmod(wrapper, 0o555)
            try:
                with (mock.patch.dict(manager.SPEC, {"cli": cli}),
                      mock.patch.object(manager, "is_locked") as probe,
                      mock.patch.object(manager, "make_backup") as backup,
                      contextlib.redirect_stdout(io.StringIO()) as output):
                    self.assertEqual(manager.state("cli"), (wrapper, manager.SHELL_WRAPPER_STATUS))
                    self.assertEqual(manager.run("status", ["cli"], {}), 0)
                    self.assertEqual(manager.run("patch", ["cli"], {}), 1)
                self.assertIn("status: shell wrapper", output.getvalue())
                self.assertIn("is a shell wrapper script", output.getvalue())
                self.assertNotIn("Mach-O", output.getvalue())
                probe.assert_not_called()
                backup.assert_not_called()
                with open(wrapper, "rb") as f:
                    self.assertEqual(f.read(), readonly_source)
            finally:
                os.chmod(wrapper, 0o644)


class ExtensionTests(unittest.TestCase):
    @staticmethod
    def hub_code(arch="x64"):
        if arch == "arm64":
            # Real agy 1.5.28 macOS ARM64 bytes; provenance is in GateStateTests.
            return bytes.fromhex("03204039a3010036e31348a9031006a9")
        # agy 1.5.28 Windows x64, PersonalAuthValidator.Validate gate at 0x3137ffc.
        # Original SHA256: 6d37dca0411c925695687eadc38aa414693fa4ac6f8d91db82b768c2dd600b02.
        return bytes.fromhex("80780800743b488b54247048895060")

    @classmethod
    def binary(cls, shared=False, arch="x64"):
        code = cls.hub_code(arch)
        if arch == "arm64":
            if shared:
                # Real agy 1.5.28 CLI gate alongside the ARM64 hub validator.
                code = bytes.fromhex(
                    "e11700b5a00b00b402204039620b00373cd6fe97"
                    "e04b00f9e12b00f9e0037cb2") + b"\x00" * 8 + code
            image = bytearray(_minimal_macho(cputype=0x0100000C))
            struct.pack_into("<Q", image, 32 + 72 + 40, 0x80)
            image[0x200:0x200 + len(code)] = code
            return image
        if shared:
            # CLI 1.5.28 Windows x64 gate alongside the agy 1.5.28 hub validator.
            code = bytes.fromhex(
                "4885c90f84c7010000807908000f85bd0100004889c8e8fa6bfaff"
                "488b0c2448898c2498000000488b4c240848894c2458") + b"\x90" * 7 + code
        image = bytearray(_minimal_pe(code=code))
        struct.pack_into("<I", image, 0x98 + 16, 0x80)
        return image

    def test_discovery_uses_extension_install_directory_on_each_platform(self):
        with tempfile.TemporaryDirectory() as home:
            directory = os.path.join(home, ".gemini", "bin")
            os.makedirs(directory)
            for platform in ("nt", "posix"):
                with self.subTest(platform=platform), mock.patch.object(manager.os, "name", platform):
                    path = os.path.join(directory, manager._bin("agy"))
                    _write(path, b"fixture")
                    with (mock.patch.object(manager.os.path, "expanduser", return_value=home),
                          mock.patch.object(manager.shutil, "which") as which):
                        self.assertEqual(manager.resolve("extension", None), path)
                    which.assert_not_called()

    def test_extension_refuses_unsupported_or_ambiguous_arm64_before_write(self):
        source = self.hub_code("arm64")
        fix = manager.MANAGER_GATE_ARM64.fix
        patched = fix + source[len(fix):]
        for code in (self.hub_code(), source[:4] + b"\xa4" + source[5:],
                     source * 2, patched * 2, source + patched):
            with (self.subTest(code=code.hex()), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy")
                original = self.binary(arch="arm64")
                original[0x200:0x200 + len(code)] = code
                _write(path, original)
                self.assertEqual(manager.main(["patch", "extension", "--path-extension", path]), 1)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)
                self.assertFalse(os.path.exists(path + manager.BAK))

    def test_shared_cli_extension_backup_stays_pristine_in_both_orders(self):
        cases = ((arch, order) for arch in ("x64", "arm64")
                 for order in (("cli", "extension"), ("extension", "cli")))
        for arch, order in cases:
            with (self.subTest(arch=arch, order=order), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy.exe")
                original = self.binary(shared=True, arch=arch)
                _write(path, original)
                args = ["--path-cli", path, "--path-extension", path]
                for target in order:
                    self.assertEqual(manager.SPEC[target]["status"](path)[0], "unpatched")
                self.assertEqual(manager.main(["patch", *order, *args]), 0)
                for target in order:
                    self.assertEqual(manager.SPEC[target]["status"](path)[0], "patched")
                self.assertEqual(manager.gate_status(path, manager.MANAGER_GATE)[0],
                                 "patched" if arch == "arm64" else "unknown")
                self.assertEqual(manager.main(["status", "extension", *args]), 0)
                self.assertEqual(manager.main(["patch", "extension", *args]), 0)
                with open(path + manager.BAK, "rb") as f:
                    self.assertEqual(f.read(), original)
                self.assertEqual(manager.main(["restore", order[0], *args]), 0)
                for target in order:
                    self.assertEqual(manager.SPEC[target]["status"](path)[0], "unpatched")
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_failed_second_gate_restores_first_gate_and_preserves_clean_backup(self):
        for first, second, gate in (("cli", "extension", manager.EXTENSION_GATE_X64),
                                    ("extension", "cli", manager.CLI_GATE_X64)):
            with (self.subTest(first=first), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy.exe")
                original = self.binary(shared=True)
                _write(path, original)
                overrides = {first: path, second: path}
                self.assertEqual(manager.run("patch", [first], overrides), 0)
                with open(path, "rb") as f:
                    before = f.read()
                with mock.patch.object(gate, "fix", b"\x90" * len(gate.fix)):
                    self.assertEqual(manager.run("patch", [second], overrides), 1)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), before)
                with open(path + manager.BAK, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_shared_binary_rejects_missing_or_mismatched_backup(self):
        for backup_kind in ("missing", "mismatched", "already_patched"):
            with (self.subTest(backup=backup_kind), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy.exe")
                original = self.binary(shared=True)
                _write(path, original)
                overrides = {"cli": path, "extension": path}
                self.assertEqual(manager.run("patch", ["cli"], overrides), 0)
                if backup_kind == "missing":
                    os.unlink(path + manager.BAK)
                elif backup_kind == "mismatched":
                    with open(path, "r+b") as f:
                        f.seek(-1, os.SEEK_END); f.write(b"X")
                with open(path, "rb") as f:
                    before = f.read()
                if backup_kind == "already_patched":
                    _write(path + manager.BAK, before)
                self.assertEqual(manager.run("patch", ["extension"], overrides), 1)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), before)
                if backup_kind == "missing":
                    self.assertFalse(os.path.exists(path + manager.BAK))
                else:
                    with open(path + manager.BAK, "rb") as f:
                        self.assertEqual(f.read(), before if backup_kind == "already_patched" else original)

    def test_changed_target_after_backup_is_rejected_before_write(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "agy.exe")
            original = self.binary()
            _write(path, original)
            real_backup = manager.make_backup
            def change_after_backup(*args, **kwargs):
                bak = real_backup(*args, **kwargs)
                with open(path, "r+b") as f:
                    f.seek(-1, os.SEEK_END); f.write(b"X")
                return bak
            with mock.patch.object(manager, "make_backup", side_effect=change_after_backup):
                self.assertEqual(manager.run("patch", ["extension"], {"extension": path}), 1)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original[:-1] + b"X")
            with open(path + manager.BAK, "rb") as f:
                self.assertEqual(f.read(), original)

    def test_updated_unpatched_binary_refreshes_stale_backup(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "agy.exe")
            original = self.binary(shared=True)
            updated = original[:-1] + b"X"
            _write(path + manager.BAK, original)
            _write(path, updated)
            # Equal sizes and timestamps must not reuse a cached comparison
            # after refreshing the backup's contents.
            for filename in (path, path + manager.BAK):
                os.utime(filename, (1_000_000_000, 1_000_000_000))
            overrides = {"extension": path}
            self.assertEqual(manager.run("patch", ["extension"], overrides), 0)
            with open(path + manager.BAK, "rb") as f:
                self.assertEqual(f.read(), updated)
            self.assertEqual(manager.run("restore", ["extension"], overrides), 0)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), updated)

class AccountTests(unittest.TestCase):
    @staticmethod
    def _cli_bundle(refresh_token, saved_at="now"):
        live = json.dumps({"token": {"refresh_token": refresh_token}}).encode()
        return {"cred": base64.b64encode(live).decode(), "saved_at": saved_at}

    def test_account_list_loads_each_profile_once(self):
        bundles = {"first": self._cli_bundle("one"), "second": self._cli_bundle("two")}
        live = json.dumps({"token": {"refresh_token": "one"}}).encode()
        with (mock.patch.object(manager, "profile_names", return_value=list(bundles)),
              mock.patch.object(manager, "profile_load", side_effect=lambda _, n: bundles[n]) as load,
              mock.patch.object(manager, "cred_read", return_value=live),
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(manager.acct_list("cli-manager"), 0)
        self.assertEqual(load.call_count, len(bundles))

    def test_ide_read_fetches_requested_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "state.vscdb")
            con = sqlite3.connect(db)
            try:
                con.execute("create table ItemTable(key text primary key, value)")
                con.execute("insert into ItemTable values(?,?)", (manager.IDE_KEYS[0], "token"))
                con.execute("insert into ItemTable values(?,?)", ("unrelated", "ignored"))
                con.commit()
            finally:
                con.close()
            self.assertEqual(manager.ide_read(db), {manager.IDE_KEYS[0]: "token"})

    @staticmethod
    def _ide_oauth_token(*payloads):
        encoded = [base64.urlsafe_b64encode(payload).rstrip(b"=") for payload in payloads]
        return base64.b64encode(b"\x00" + b"\x00".join(encoded) + b"\x00").decode()

    def test_ide_refresh_token_requires_one_token_regardless_of_wrapper(self):
        cases = [((b"new-wrapper-format:1//fixture-refresh-token_123\xff",), "1//fixture-refresh-token_123"),
                 ((b"first-wrapper:1//fixture-refresh-token_one\xff",
                   b"second-wrapper:1//fixture-refresh-token_two\xff"), None)]
        for index, (payloads, expected) in enumerate(cases):
            with self.subTest(case=index):
                self.assertEqual(manager._ide_refresh_token(self._ide_oauth_token(*payloads)), expected)


class UsageTests(unittest.TestCase):
    @staticmethod
    def _bundle(**fields):
        token = {"access_token": "fixture-access", "refresh_token": "fixture-refresh",
                 "expiry": "2030-01-01T00:00:00Z"}
        token.update(fields)
        return {"cred": base64.b64encode(json.dumps({"token": token}).encode()).decode()}

    @staticmethod
    def _summary():
        # Field names and grouping verified in both Windows binaries and a live summary.
        return {"groups": [
            {"displayName": "Gemini Models", "buckets": [
                {"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": .9,
                 "resetTime": "2026-10-08T20:42:48Z"},
                {"bucketId": "gemini-5h", "window": "5h", "remainingFraction": .75,
                 "resetTime": "2026-10-05T14:39:31Z"}]},
            {"displayName": "Claude and GPT models", "buckets": [
                {"bucketId": "3p-weekly", "window": "weekly", "remainingFraction": 1,
                 "resetTime": "2026-10-12T10:54:57Z"},
                {"bucketId": "3p-5h", "window": "5h", "remainingFraction": 0,
                 "resetTime": "2026-10-05T15:54:57Z"}]}]}

    def test_quota_schema_and_unknown_values(self):
        for response in (self._summary(), {"response": self._summary()}):
            groups = manager._parse_usage(response)
            self.assertEqual([g["windows"][w]["fraction"] for g in groups for w in ("5h", "weekly")],
                             [.75, .9, 0, 1])
            self.assertEqual(groups[0]["windows"]["weekly"]["reset"],
                             manager._usage_timestamp("2026-10-08T23:42:48+03:00"))
        self.assertIsNone(manager._usage_timestamp("2026-10-08T23:42:48"))
        for value in (None, True, "0.5", float("nan"), float("inf"), -.1, 1.1, 10 ** 500):
            with self.subTest(invalid_fraction=value):
                group = manager._parse_usage({"groups": [{"buckets": [
                    {"window": "5h", "remainingFraction": value, "remainingAmount": "100"}]}]})[0]
                for window in ("5h", "weekly"):
                    self.assertEqual(manager._usage_cells(group["windows"][window], 0), ("no data", "not reported"))
        for count in (2, 3):
            with self.subTest(duplicate_windows=count):
                group = manager._parse_usage({"groups": [{"buckets": [
                    {"window": "5h", "remainingFraction": .5}] * count}]})[0]
                self.assertIsNone(group["windows"]["5h"])
        group = manager._parse_usage({"groups": [{"buckets": [
            {"window": "5h", "disabled": True}, {"window": "weekly", "remainingFraction": 0}]}]})[0]
        self.assertEqual(manager._usage_cells(group["windows"]["5h"], 0)[0], "unavailable")
        self.assertEqual(manager._usage_cells(group["windows"]["weekly"], 0)[0], "0% [RATE-LIMITED]")
        quota, reset = manager._usage_cells({"fraction": .25, "reset": 1, "disabled": False}, 60)
        self.assertEqual(quota, "25.0%")
        self.assertIn("refresh to confirm", reset)
        self.assertEqual(manager._parse_usage({"groups": [], "buckets": [{"remainingFraction": 1}]}), [])
        for response in ({}, {"groups": None}, {"groups": {}}, [], {"response": None}):
            with self.subTest(invalid_response=response), self.assertRaises(manager.UsageError):
                manager._parse_usage(response)

    def test_oauth_refresh_modes_and_safe_failures(self):
        oauth = AccountTests._ide_oauth_token(b"wrapper:1//fixture-refresh_123\xff")
        ide = {"ide": {manager.IDE_KEYS[0]: manager._enc(oauth)}}
        refreshed = {"access_token": "fixture-new-access"}
        cases = [
            ("expired CLI", "cli-manager", self._bundle(expiry="2000-01-01T00:00:00Z"), [refreshed, self._summary()], False),
            ("saved IDE", "ide", ide, [refreshed, self._summary()], False),
            ("401 retry", "cli-manager", self._bundle(), [manager._UsageHTTPError(401), refreshed, self._summary()], False),
            ("401 repeated", "cli-manager", self._bundle(), [manager._UsageHTTPError(401), refreshed, manager._UsageHTTPError(401)], True)]
        cases.extend((str(status), "cli-manager", self._bundle(), [manager._UsageHTTPError(status)], True)
                     for status in (403, 429, 500))
        with (mock.patch.object(manager, "cred_write", side_effect=AssertionError("unexpected credential write")),
              mock.patch.object(manager, "profile_save", side_effect=AssertionError("unexpected profile save")),
              mock.patch.object(manager, "ide_write", side_effect=AssertionError("unexpected IDE write")),
              mock.patch.object(manager, "ide_read", side_effect=AssertionError("unexpected live IDE read"))):
            for name, target, bundle, responses, failed in cases:
                with self.subTest(case=name), mock.patch.object(manager, "_usage_post", side_effect=responses) as post:
                    before = json.dumps(bundle)
                    if failed:
                        with self.assertRaises(manager.UsageError): manager._profile_usage(target, bundle)
                    else:
                        self.assertEqual(len(manager._profile_usage(target, bundle)), 2)
                        self.assertEqual(post.call_args, mock.call(manager._USAGE_URL, {}, "fixture-new-access"))
                        refresh_call = next(call for call in post.call_args_list if call.args[0] == "https://oauth2.googleapis.com/token")
                        payload = manager.urllib.parse.parse_qs(refresh_call.args[1].decode())
                        self.assertEqual(payload["grant_type"], ["refresh_token"])
                        if target == "ide": self.assertEqual(payload["refresh_token"], ["1//fixture-refresh_123"])
                    self.assertEqual(post.call_count, len(responses))
                    self.assertEqual(json.dumps(bundle), before)
            for bundle in ({}, {"cred": "not-base64"}, {"cred": base64.b64encode(b'[]').decode()},
                           self._bundle(access_token=None, refresh_token=None),
                           self._bundle(access_token="bad\nheader", refresh_token=None)):
                with mock.patch.object(manager, "_usage_post") as post:
                    with self.assertRaises(manager.UsageError): manager._profile_usage("cli-manager", bundle)
                    post.assert_not_called()

    def test_http_transport_and_credential_redaction(self):
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = b'{"groups":[]}'
        with mock.patch.object(manager.urllib.request, "build_opener", return_value=opener) as build:
            self.assertEqual(manager._usage_post(manager._USAGE_URL, {}, "fixture-access"), {"groups": []})
            request = opener.open.call_args.args[0]
            self.assertEqual((request.get_method(), request.data, request.get_header("Authorization")),
                             ("POST", b"{}", "Bearer fixture-access"))
            self.assertEqual(opener.open.call_args.kwargs["timeout"], manager._USAGE_TIMEOUT)
            self.assertIsInstance(build.call_args.args[0], manager._UsageNoRedirect)
        self.assertIsNone(manager._UsageNoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com"))
        marker = "fixture-private-marker"
        cases = [manager.urllib.error.URLError(marker), ValueError(marker),
                 manager.urllib.error.HTTPError(manager._USAGE_URL, 401, marker, {}, io.BytesIO(marker.encode())),
                 b'[]', b'not JSON', b'x' * (manager._USAGE_MAX_RESPONSE + 1)]
        for index, response in enumerate(cases):
            with self.subTest(case=index):
                opener = mock.MagicMock()
                if isinstance(response, Exception): opener.open.side_effect = response
                else: opener.open.return_value.__enter__.return_value.read.return_value = response
                with mock.patch.object(manager.urllib.request, "build_opener", return_value=opener):
                    with self.assertRaises(manager.UsageError) as caught:
                        manager._usage_post(manager._USAGE_URL, {}, marker)
                    self.assertNotIn(marker, str(caught.exception))

    def test_live_account_sources_and_deduplication(self):
        cli = self._bundle()
        access_only = self._bundle(refresh_token=None)
        oauth = AccountTests._ide_oauth_token(b"wrapper:1//fixture-refresh_123\xff")
        ide = {"ide": {manager.IDE_KEYS[0]: manager._enc(oauth)}}
        cases = [("cli-manager", cli, {}, {None}), ("ide", ide, {}, {None}),
                 ("cli-manager", cli, {"personal": cli}, {"personal"}),
                 ("ide", ide, {"personal": ide}, {"personal"}),
                 ("cli-manager", access_only, {"personal": access_only}, {"personal"}),
                 ("cli-manager", cli, {"Current · unsaved": self._bundle(refresh_token="another-refresh")},
                  {None, "Current · unsaved"}),
                 ("cli-manager", None, {}, set()), ("ide", None, {}, set())]
        for index, (target, live, profiles, expected) in enumerate(cases):
            with self.subTest(case=index):
                raw_cli = base64.b64decode(live["cred"]) if live and target == "cli-manager" else None
                raw_ide = {key: manager._dec(value) for key, value in live["ide"].items()} if live and target == "ide" else {}
                with (mock.patch.object(manager, "profile_bundles", return_value=profiles) as load,
                      mock.patch.object(manager, "cred_read", return_value=raw_cli) as credentials,
                      mock.patch.object(manager, "_ide_state_db", return_value="fixture.db" if raw_ide else None),
                      mock.patch.object(manager, "ide_read", return_value=raw_ide) as read_ide,
                      mock.patch.object(manager, "_profile_usage", return_value=[]) as fetch,
                      mock.patch.object(manager, "cred_write", side_effect=AssertionError("unexpected write")),
                      mock.patch.object(manager, "ide_write", side_effect=AssertionError("unexpected write")),
                      mock.patch.object(manager, "profile_save", side_effect=AssertionError("unexpected save"))):
                    results = manager._check_usage(target)
                self.assertEqual(set(results), expected)
                self.assertTrue(all(row["error"] is None for row in results.values()))
                self.assertEqual(sum(row["active"] for row in results.values()), int(live is not None))
                self.assertEqual(fetch.call_count, len(expected))
                self.assertEqual(credentials.call_count, int(target == "cli-manager"))
                self.assertEqual(read_ide.call_count, int(bool(raw_ide)))
                load.assert_called_once_with(target)

    def test_usage_cli_selection_failures_and_redaction(self):
        good, bad = self._bundle(), self._bundle(refresh_token=None)
        cases = [(None, {"good": good, "bad": bad}, None, 1),
                 ("good", {"good": good}, None, 0),
                 (None, {}, good, 0)]
        for name, profiles, live, expected_code in cases:
            with self.subTest(named=name, unsaved=live is not None):
                output = io.StringIO()
                def fetch(_, bundle):
                    if bundle is bad: raise manager.UsageError("OAuth refresh rejected; sign in again")
                    return manager._parse_usage(self._summary())
                with (mock.patch.object(manager, "profile_names", return_value=list(profiles)) as names,
                      mock.patch.object(manager, "profile_load", side_effect=lambda _, key: profiles[key]) as load,
                      mock.patch.object(manager, "_usage_live_bundle", return_value=live) as read,
                      mock.patch.object(manager, "current_account", return_value=None),
                      mock.patch.object(manager, "_profile_usage", side_effect=fetch),
                      contextlib.redirect_stdout(output)):
                    self.assertEqual(manager.acct_usage("cli-manager", name), expected_code)
                self.assertEqual(load.call_count, len(profiles))
                self.assertEqual(names.call_count, int(name is None))
                self.assertEqual(read.call_count, int(name is None))
                self.assertIn("75.0%", output.getvalue())
                if expected_code: self.assertIn("OAuth refresh rejected", output.getvalue())
                if live: self.assertIn("Current · unsaved", output.getvalue())
                for token in ("fixture-access", "fixture-refresh"): self.assertNotIn(token, output.getvalue())
        with (mock.patch.object(manager.os, "name", "nt"),
              mock.patch.object(manager, "acct_usage", return_value=1) as usage):
            self.assertEqual(manager.main(["accounts", "ide", "usage", "one"]), 1)
            usage.assert_called_once_with("ide", "one")

    def test_startup_scope_isolation_and_platform_guard(self):
        with (mock.patch.object(manager.os, "name", "nt"),
              mock.patch.object(manager, "_usage_live_bundle", return_value=None),
              mock.patch.object(manager, "profile_bundles", return_value={"one": self._bundle()}) as load,
              mock.patch.object(manager, "_collect_usage", return_value={}) as collect):
            manager._startup_usage()
            self.assertEqual(load.call_args_list, [mock.call("cli-manager"), mock.call("ide")])
            self.assertEqual(collect.call_count, 2)
        with (mock.patch.object(manager.os, "name", "nt"),
              mock.patch.object(manager, "profile_bundles", side_effect=ValueError("fixture-private-marker"))):
            result = manager._startup_usage()
            self.assertEqual(len(result["_errors"]), 2)
            self.assertNotIn("fixture-private-marker", str(result))
        with (mock.patch.object(manager.os, "name", "posix"),
              mock.patch.object(manager, "profile_bundles") as load):
            self.assertEqual(manager._startup_usage(), {}); load.assert_not_called()

    def test_tui_terminal_cleanup(self):
        import ctypes
        import sys
        kernel, console, output = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()
        kernel.GetStdHandle.return_value = 42
        kernel.SetConsoleMode.return_value = 1
        def read_mode(handle, pointer):
            pointer._obj.value = 3
            return 1
        kernel.GetConsoleMode.side_effect = read_mode
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                kernel.reset_mock(); console.reset_mock(); output.reset_mock()
                with (mock.patch.dict(sys.modules, {
                        "rich.console": mock.Mock(Console=mock.Mock(return_value=console)),
                        "prompt_toolkit.application": mock.Mock(get_app_session=mock.Mock(return_value=mock.Mock(output=output)))}),
                      mock.patch.object(manager.os, "name", "nt"),
                      mock.patch.object(manager.sys.stdout, "isatty", return_value=True),
                      mock.patch.object(ctypes, "WinDLL", return_value=kernel, create=True)):
                    try:
                        with manager._tui_console():
                            if interrupted: raise KeyboardInterrupt
                    except KeyboardInterrupt: self.assertTrue(interrupted)
                self.assertEqual(kernel.SetConsoleMode.call_args_list, [mock.call(42, 7), mock.call(42, 3)])
                console.screen.assert_not_called()
                output.enter_alternate_screen.assert_called_once()
                output.quit_alternate_screen.assert_called_once()
                output.show_cursor.assert_called_once()
        clear = mock.Mock()
        console = mock.Mock(legacy_windows=True)
        with (mock.patch.object(manager.os, "name", "nt"),
              mock.patch.dict(sys.modules, {"prompt_toolkit.shortcuts": mock.Mock(clear=clear)})):
            manager._clear_tui(console)
            clear.assert_called_once(); console.clear.assert_not_called()
        console.legacy_windows = False
        manager._clear_tui(console)
        console.clear.assert_called_once()

    def test_account_menu_snapshot_lifecycle(self):
        import sys
        bundle = self._bundle()
        result = {"groups": [], "error": None, "checked_at": 1, "fingerprint": manager._usage_fingerprint(bundle)}
        cases = [("changed", {"one": bundle}, bundle,
                  {"one": {"fingerprint": manager._usage_fingerprint(self._bundle(refresh_token="changed"))}},
                  ["usage", "back"], {"one"}, True),
                 ("saved", {"one": dict(bundle, saved_at="new")}, dict(bundle, saved_at="old"),
                  {None: dict(result)}, ["back"], {"one"}, False),
                 ("logged out", {}, None, {None: dict(result)}, ["back"], set(), False)]
        for name, profiles, live, usage, answers, expected, refresh in cases:
            with self.subTest(case=name):
                console, questionary = mock.MagicMock(), mock.MagicMock()
                questionary.select.return_value.ask.side_effect = answers
                rendered = []
                with (mock.patch.dict(sys.modules, {"questionary": questionary,
                        "rich.table": mock.MagicMock(), "rich.panel": mock.MagicMock()}),
                      mock.patch.object(manager, "profile_bundles", return_value=profiles),
                      mock.patch.object(manager, "_usage_live_bundle", return_value=live),
                      mock.patch.object(manager, "_collect_usage", return_value={"one": dict(result)}) as collect,
                      mock.patch.object(manager, "_render_usage",
                                        side_effect=lambda _, rows, *args: rendered.append(set(rows)))):
                    manager._accounts_submenu(console, None, "cli-manager", usage)
                self.assertEqual(set(usage), expected)
                self.assertEqual(collect.call_count, int(refresh))
                if refresh: self.assertEqual(rendered, [set(), {"one"}, {"one"}])
                if usage:
                    self.assertTrue(usage["one"]["active"])
                    self.assertEqual(usage["one"]["checked_at"], 1)

    def test_main_refresh_preserves_menu_and_does_not_repeat_quota_checks(self):
        import sys
        for platform in ("nt", "posix"):
            with self.subTest(platform=platform):
                console, questionary = mock.MagicMock(), mock.MagicMock()
                actions = ["refresh", "refresh-quotas", "quit"] if platform == "nt" else ["refresh", "quit"]
                questionary.select.return_value.ask.side_effect = actions
                questionary.Choice.side_effect = lambda title, value: value
                usage, refreshed = {"cli-manager": {"one": {"checked_at": 1}}}, {"cli-manager": {"one": {"checked_at": 2}}}
                rendered, clears_at_refresh = [], []
                def refresh_results():
                    clears_at_refresh.append(console.clear.call_count)
                    return usage if len(clears_at_refresh) == 1 else refreshed
                with (mock.patch.dict(sys.modules, {"questionary": questionary}),
                      mock.patch.object(manager.os, "name", platform),
                      mock.patch.object(manager, "scan", return_value=({}, {})) as scan,
                      mock.patch.object(manager, "_render"),
                      mock.patch.object(manager, "_render_usage", side_effect=lambda _, rows, *args: rendered.append(dict(rows))),
                      mock.patch.object(manager, "_startup_usage", side_effect=refresh_results) as refresh):
                    self.assertEqual(manager._interactive(console, {}), 0)
                windows = platform == "nt"
                self.assertEqual([rows["one"]["checked_at"] for rows in rendered if rows], [1, 1, 2] if windows else [])
                self.assertEqual(refresh.call_count, 2 if windows else 0)
                self.assertEqual(scan.call_count, 2)
                self.assertEqual(clears_at_refresh, [0, 2] if windows else [])
                messages = ["Scanning installed apps…", "Refreshing account quotas…", "Refreshing app status…",
                            "Refreshing account quotas…"] if windows else ["Scanning installed apps…", "Refreshing app status…"]
                self.assertEqual(console.status.call_args_list, [mock.call(message) for message in messages])
                self.assertEqual("refresh-quotas" in questionary.select.call_args.kwargs["choices"], windows)
                questionary.press_any_key_to_continue.assert_not_called()

class DesktopProfileTests(unittest.TestCase):
    @staticmethod
    def token_binary():
        # Real ARM64 2.19.1 constructor bytes; relocate only its ADRP for this
        # minimal Mach-O fixture. The fallback string is code, not a credential.
        code = bytes.fromhex("03000090 63c83d91 a40380d2 e39306a9 e0230191 e10740b2 e20301aa 4791ac97 e18303a9")
        image = bytearray(_minimal_macho(0x0100000C))
        image.extend(b"\0" * (0x1000 - len(image)))
        struct.pack_into("<QQQQ", image, 32 + 24, 0, len(image), 0, len(image))
        struct.pack_into("<Q", image, 32 + 72 + 40, len(code))
        image[0x200:0x200 + len(code)] = code
        image[0xf72:0xf72 + 29] = b"jetski-standalone-oauth-token"
        return image

    @staticmethod
    def fixture(tmp):
        app, _, _, server, _ = _mac_app(tmp)
        _write(server, DesktopProfileTests.token_binary())
        info = os.path.join(app, "Contents", "Info.plist")
        with open(info, "rb") as f:
            plist = plistlib.load(f)
        plist["CFBundleShortVersionString"] = "2.19.1"
        plist["CFBundleIdentifier"] = "com.google.antigravity"
        plist["CFBundleName"] = "Antigravity"
        with open(info, "wb") as f:
            plistlib.dump(plist, f)
        header = {"files": {"dist": {"files": {}}}}
        scripts = {
            "dist/main.js": 'const lock = electron_1.app.requestSingleInstanceLock();',
            "dist/paths.js": "\n".join("path_1.default.join(os_1.default.homedir(), '.gemini', 'fixture');" for _ in range(5)),
            "dist/languageServer.js": "        // Point the LS at the main process' host bridge server.\n"
                                      "        env['AGY_BROWSER_ACTIVE_PORT_FILE'] = (0, paths_1.getActivePortFilePath)();",
            "dist/updater.js": "\n".join("function " + name + "() {}" for name in
                ("initAutoUpdater", "checkForUpdates", "quitAndInstall", "applyHostUpdate", "setAutoUpdateChecking")),
        }
        for name in scripts:
            header["files"]["dist"]["files"][name.split("/")[1]] = {"offset": "0", "size": 0}
        archive = os.path.join(app, "Contents", "Resources", "app.asar")
        manager._asar_write(archive, header, b"", scripts)
        return app, server, archive

    def test_create_profiles_preserves_source_and_separates_all_storage(self):
        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign") as sign):
            source, server, archive = self.fixture(tmp)
            with open(archive, "rb") as f:
                original = f.read()
            for name in ("work", "personal"):
                self.assertEqual(manager.desktop_profile_create(name, {"manager": server}), 0)
                profile = manager._desktop_profile_path(name)
                if os.name == "posix":
                    self.assertEqual(os.stat(profile).st_mode & 0o777, 0o700)
                copied = os.path.join(profile, "Antigravity.app")
                with open(os.path.join(copied, "Contents", "Info.plist"), "rb") as f:
                    plist = plistlib.load(f)
                self.assertEqual(plist["CFBundleIdentifier"], "com.parsa.agy-profile." + name)
                self.assertEqual(plist["CFBundleName"], "Antigravity")
                self.assertEqual(plist["CFBundleURLTypes"][0]["CFBundleURLSchemes"], ["antigravity-profile-" + name])
                header, payload = manager._asar_read(os.path.join(copied, "Contents", "Resources", "app.asar"))
                main = manager._asar_content(header, payload, "dist/main.js")
                self.assertLess(main.index("setPath"), main.index("requestSingleInstanceLock"))
                paths = manager._asar_content(header, payload, "dist/paths.js")
                self.assertNotIn("os_1.default.homedir()", paths)
                ls = manager._asar_content(header, payload, "dist/languageServer.js")
                self.assertIn('"--gemini_dir"', ls)
                self.assertIn('"--local_chrome_user_data_dir"', ls)
                self.assertIn('env["SSH_CONNECTION"]', ls)
                self.assertEqual(manager._asar_content(header, payload, "dist/updater.js").count("return; // Profile"), 5)
            self.assertEqual(sign.call_count, 2)
            with open(archive, "rb") as f:
                self.assertEqual(f.read(), original)
            with self.assertRaises(ValueError):
                manager.desktop_profile_create("work", {"manager": server})

    def test_create_from_patched_source_preserves_isolation_after_restore(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign"),
              contextlib.redirect_stdout(io.StringIO())):
            _, server, _ = self.fixture(tmp)
            original = self.token_binary()
            # Real Manager ARM64 gate, separate from the credential constructor.
            original[0x240:0x250] = bytes.fromhex("03204039a3010036e31348a9031006a9")
            struct.pack_into("<Q", original, 32 + 72 + 40, 0x50)
            patched = bytearray(original)
            patched[0x240:0x248] = manager.MANAGER_GATE_ARM64.fix
            _write(server, patched)
            _write(server + manager.BAK, original)
            self.assertEqual(manager.desktop_profile_create("work", {"manager": server}), 0)
            profile = manager._desktop_profile_path("work")
            copied = os.path.join(profile, "Antigravity.app", "Contents", "Resources", "bin", "language_server")
            manager._desktop_namespace_credentials(copied + manager.BAK, profile, check_only=True)
            self.assertEqual(manager.gate_status(copied, manager.MANAGER_GATE)[0], "patched")
            app = os.path.join(profile, "Antigravity.app")
            seal = os.path.join(app, "Contents", "_CodeSignature", "CodeResources")

            def digest():
                with open(copied, "rb") as f:
                    return manager.hashlib.sha256(f.read()).digest()

            _write(seal, digest())

            def command(args, check=True):
                if os.path.realpath(args[-1]) == os.path.realpath(app):
                    if "--sign" in args:
                        _write(seal, digest())
                    elif "--verify" in args:
                        with open(seal, "rb") as f:
                            if f.read() != digest():
                                raise OSError("fixture resource seal does not match restored backend")
                return manager.subprocess.CompletedProcess(args, 0, "", "Signature=adhoc\nCodeDirectory flags=0x0(none)\n")

            with (mock.patch.object(manager, "_mac_command", side_effect=command),
                  mock.patch.object(manager, "_mac_restore_bundle_signature") as vendor_restore):
                self.assertEqual(manager.run("restore", ["manager"], {"manager": copied}), 0)
            vendor_restore.assert_not_called()
            with open(seal, "rb") as f:
                self.assertEqual(f.read(), digest())
            self.assertEqual(manager.gate_status(copied, manager.MANAGER_GATE)[0], "unpatched")
            manager._desktop_namespace_credentials(copied, profile, check_only=True)
            with open(server, "rb") as f:
                self.assertEqual(f.read(), patched)
            with open(server + manager.BAK, "rb") as f:
                self.assertEqual(f.read(), original)
            # Legacy or externally replaced unsafe backups must be refused.
            _write(copied + manager.BAK, original)
            with open(copied, "rb") as f:
                before = f.read()
            self.assertFalse(manager.restore_file(copied))
            with open(copied, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_full_profile_restore_signing_failure_rolls_back_and_can_retry(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign"),
              mock.patch.object(manager, "_mac_prepare_signature_backup"),
              contextlib.redirect_stdout(io.StringIO())):
            _, server, _ = self.fixture(tmp)
            original = self.token_binary()
            original[0x240:0x250] = bytes.fromhex("03204039a3010036e31348a9031006a9")
            struct.pack_into("<Q", original, 32 + 72 + 40, 0x50)
            patched = bytearray(original)
            patched[0x240:0x248] = manager.MANAGER_GATE_ARM64.fix
            _write(server, patched)
            _write(server + manager.BAK, original)
            manager.desktop_profile_create("work", {"manager": server})
            root = manager._desktop_profiles_root()
            profile = os.path.join(root, "work")
            copied = os.path.join(profile, "Antigravity.app", "Contents", "Resources", "bin", "language_server")
            with open(copied, "rb") as f:
                before = f.read()
            with mock.patch.object(manager, "_mac_sign_transaction", side_effect=OSError("fixture signing failure")):
                self.assertEqual(manager.run("restore", ["manager"], {"manager": copied}), 1)
            with open(copied, "rb") as f:
                self.assertEqual(f.read(), before)
            manager._desktop_namespace_credentials(copied, profile, check_only=True)
            with (mock.patch.object(manager, "_mac_sign_transaction") as sign,
                  mock.patch.object(manager, "_mac_restore_bundle_signature") as vendor_restore):
                self.assertEqual(manager.run("restore", ["manager"], {"manager": copied}), 0)
                sign.assert_called_once_with({"manager": copied})
                vendor_restore.assert_not_called()
            self.assertEqual(manager.gate_status(copied, manager.MANAGER_GATE)[0], "unpatched")
            # If the binary rollback itself fails, retain the original
            # outside the restore transaction's automatic cleanup.
            _write(copied, before)
            real_copy = manager._copy_binary

            def fail_rollback(src, dst):
                if os.path.basename(src) == "0" and dst == copied:
                    raise OSError("fixture rollback failure")
                return real_copy(src, dst)

            with (mock.patch.object(manager, "_mac_sign_transaction", side_effect=OSError("fixture signing failure")),
                  mock.patch.object(manager, "_copy_binary", side_effect=fail_rollback)):
                self.assertEqual(manager.run("restore", ["manager"], {"manager": copied}), 1)
            recoveries = [n for n in os.listdir(profile) if n.startswith(".restore-recovery-")]
            self.assertEqual(len(recoveries), 1)
            with open(os.path.join(profile, recoveries[0], "language_server"), "rb") as f:
                self.assertEqual(f.read(), before)

    def test_repair_namespaces_inherited_backup(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")),
              mock.patch.object(manager, "_desktop_profile_sign"),
              contextlib.redirect_stdout(io.StringIO())):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            _, server, _ = self.fixture(profile)
            _write(server + manager.BAK, self.token_binary())
            self.assertEqual(manager.desktop_profile_repair("work"), 0)
            manager._desktop_namespace_credentials(server, profile, check_only=True)
            manager._desktop_namespace_credentials(server + manager.BAK, profile, check_only=True)

    def test_profile_signing_covers_backend_and_backup_before_bundle(self):
        for backup in (False, True):
            with (self.subTest(backup=backup), tempfile.TemporaryDirectory() as tmp,
                  mock.patch.object(manager, "_mac_codesign") as sign,
                  mock.patch.object(manager, "_mac_library_validation_entitlements", return_value=None)):
                app, server, _ = self.fixture(tmp)
                if backup:
                    _write(server + manager.BAK, self.token_binary())
                manager._desktop_profile_namespace_credentials(app, tmp)
                manager._desktop_profile_sign(app)
                expected = [mock.call(server)]
                if backup:
                    expected.append(mock.call(server + manager.BAK))
                expected.append(mock.call(app, bundle=True, entitlements=None,
                                          identifier="com.google.antigravity"))
                self.assertEqual(sign.call_args_list, expected)

    def test_repair_retains_original_when_install_and_rollback_both_fail(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")),
              mock.patch.object(manager, "_desktop_profile_sign")):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            app, server, _ = self.fixture(profile)
            original = self.token_binary()
            data = os.path.join(profile, "user-data")
            os.mkdir(data)
            marker = os.path.join(data, "history")
            _write(marker, b"private fixture history")
            rename = os.rename

            def fail_final_rename(src, dst):
                if os.path.realpath(dst) == app:
                    raise OSError("fixture final rename denied")
                return rename(src, dst)

            with mock.patch.object(manager.os, "rename", side_effect=fail_final_rename):
                with self.assertRaisesRegex(OSError, "original app retained at") as failure:
                    manager.desktop_profile_repair("work")
            recoveries = [n for n in os.listdir(profile) if n.startswith(".recovery-")]
            self.assertEqual(len(recoveries), 1)
            saved = os.path.join(profile, recoveries[0], "Antigravity.app")
            self.assertIn(saved, str(failure.exception))
            self.assertFalse(os.path.exists(app))
            with open(os.path.join(saved, "Contents", "Resources", "bin", "language_server"), "rb") as f:
                self.assertEqual(f.read(), original)
            with open(marker, "rb") as f:
                self.assertEqual(f.read(), b"private fixture history")
            self.assertFalse(any(n.startswith(".repair-") for n in os.listdir(profile)))

    def test_failed_signing_never_publishes_profile_and_cleans_temporary_copy(self):
        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign", side_effect=OSError("fixture signing failure"))):
            _, server, _ = self.fixture(tmp)
            with self.assertRaises(OSError):
                manager.desktop_profile_create("work", {"manager": server})
            self.assertEqual(os.listdir(manager._desktop_profiles_root()), [])

    def test_unknown_build_and_archive_layout_fail_before_copying(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager.shutil, "copytree") as copy):
            app, server, archive = self.fixture(tmp)
            header, payload = manager._asar_read(archive)
            manager._asar_write(archive, header, payload, {"dist/main.js": "unsupported fixture"})
            with self.assertRaises(ValueError):
                manager.desktop_profile_create("work", {"manager": server})
            copy.assert_not_called()
            self.assertFalse(os.path.exists(manager._desktop_profiles_root()))

    def test_profile_names_and_symlinks_cannot_escape_storage_root(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp)):
            for name in ("../escape", "", "Work", "/absolute", "has space", "a" * 49):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    manager._desktop_profile_path(name)
            if _try_symlink(os.path.dirname(tmp), os.path.join(tmp, "work"), target_is_directory=True):
                with self.assertRaises(ValueError):
                    manager._desktop_profile_path("work")

    def test_open_uses_profile_executable_and_private_process_permissions(self):
        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.subprocess, "Popen") as launch):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            app, _, _, _, _ = _mac_app(profile)
            path = os.path.join(app, "Contents", "Resources", "bin", "language_server")
            _write(path, self.token_binary())
            manager._desktop_namespace_credentials(path, profile)
            launch.return_value.wait.return_value = 0
            self.assertEqual(manager.desktop_profile_open("work"), 0)
            self.assertEqual(os.path.realpath(launch.call_args.args[0][0]), manager._mac_bundle_main(app))
            self.assertEqual(launch.call_args.kwargs["umask"], 0o077)
            self.assertTrue(launch.call_args.kwargs["start_new_session"])

    def test_root_is_refused_and_macos_route_preserves_override(self):
        with (contextlib.redirect_stdout(io.StringIO()), mock.patch.object(manager.os, "geteuid", return_value=0, create=True)):
            self.assertEqual(manager.run_desktop_accounts(["list"]), 2)
        with (mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "run_desktop_accounts", return_value=0) as run):
            overrides = {"manager": "/custom/server"}
            self.assertEqual(manager.run_accounts(["manager", "open", "work"], overrides), 0)
            run.assert_called_once_with(["open", "work"], overrides)

    def test_copied_helper_identity_and_loading_entitlements_remain_compatible(self):
        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_mac_codesign") as sign,
              mock.patch.object(manager, "_mac_entitlements", return_value={}),
              mock.patch.object(manager, "_mac_library_validation_entitlements", return_value=None)):
            app, server, _ = self.fixture(tmp)
            framework_dir = os.path.join(app, "Contents", "Frameworks")
            os.mkdir(framework_dir)
            helper, _, _, _, _ = _mac_app(framework_dir)
            helper_info = os.path.join(helper, "Contents", "Info.plist")
            with open(helper_info, "rb") as f:
                plist = plistlib.load(f)
            plist.update(CFBundleIdentifier="com.google.antigravity.helper.GPU", ElectronTeamID="fixture-team")
            with open(helper_info, "wb") as f:
                plistlib.dump(plist, f)
            self.assertEqual(manager.desktop_profile_create("work", {"manager": server}), 0)
            copied_helper = os.path.join(manager._desktop_profile_path("work"), "Antigravity.app", "Contents", "Frameworks", "Antigravity.app")
            with open(os.path.join(copied_helper, "Contents", "Info.plist"), "rb") as f:
                plist = plistlib.load(f)
            self.assertEqual(plist["CFBundleIdentifier"], "com.parsa.agy-profile.work.helper.GPU")
            self.assertNotIn("ElectronTeamID", plist)
            helper_call = next(c for c in sign.call_args_list if c.kwargs.get("identifier", "").endswith("helper.GPU"))
            self.assertTrue(helper_call.kwargs["entitlements"][manager.MAC_DISABLE_LIBRARY_VALIDATION])
            self.assertTrue(helper_call.kwargs["entitlements"]["com.apple.security.cs.allow-jit"])

    def test_archive_corruption_is_rejected_before_script_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, archive = self.fixture(tmp)
            header, payload = manager._asar_read(archive)
            damaged = bytearray(payload)
            damaged[0] ^= 1
            with self.assertRaises(ValueError):
                manager._asar_content(header, damaged, "dist/main.js")

    def test_real_token_constructor_recognizes_both_states(self):
        original = bytes.fromhex("c39400d0 63c83d91 a40380d2 e39306a9 e0230191 e10740b2 e20301aa 4791ac97 e18303a9")
        gate = manager.DESKTOP_TOKEN_GATE_ARM64
        self.assertEqual(gate.find(original)[0], "unpatched")
        patched = original[:8] + gate.fix + original[12:]
        self.assertEqual(gate.find(patched)[0], "patched")
        with self.assertRaises(manager.SignatureAmbiguous):
            gate.find(original + original)

    def test_credentials_are_namespaced_without_touching_shared_login_or_user_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "server")
            _write(path, self.token_binary())
            profile = os.path.join(tmp, "work")
            manager._desktop_namespace_credentials(path, profile)
            manager._desktop_namespace_credentials(path, profile, check_only=True)
            with open(path, "rb") as f:
                data = f.read()
            self.assertEqual(data[0xf72:0xf72 + 29], manager._desktop_token_name(profile) + b"\0")
            with self.assertRaises(ValueError):
                manager._desktop_namespace_credentials(path, os.path.join(tmp, "personal"), check_only=True)
            self.assertEqual(manager.gate_status(path, manager.DESKTOP_TOKEN_GATE_ARM64)[0], "patched")

    def test_credential_constructor_failures_do_not_write(self):
        for change in ("missing", "duplicate", "wrong_literal", "nonexecutable"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                data = self.token_binary()
                if change == "missing":
                    data[0x200] = 0
                elif change == "duplicate":
                    data[0x224:0x248] = data[0x200:0x224]
                    struct.pack_into("<Q", data, 32 + 72 + 40, 72)
                elif change == "wrong_literal":
                    data[0xf72] = 0
                else:
                    struct.pack_into("<Q", data, 32 + 72 + 40, 0)
                path = os.path.join(tmp, "server")
                _write(path, data)
                with self.assertRaises((ValueError, manager.SignatureNotFound, manager.SignatureAmbiguous)):
                    manager._desktop_namespace_credentials(path, tmp)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), data)

    def test_repair_rolls_back_app_swap_when_final_verification_fails(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")),
              mock.patch.object(manager, "_desktop_profile_sign")):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            app, _, _, server, _ = _mac_app(profile)
            original = self.token_binary()
            _write(server, original)
            real = manager._desktop_namespace_credentials

            def fail_final(path, profile, check_only=False):
                if os.path.realpath(path) == server and check_only:
                    raise ValueError("final app verification failed")
                return real(path, profile, check_only)

            with mock.patch.object(manager, "_desktop_namespace_credentials", side_effect=fail_final):
                with self.assertRaisesRegex(ValueError, "final app verification"):
                    manager.desktop_profile_repair("work")
            with open(server, "rb") as f:
                self.assertEqual(f.read(), original)
            self.assertEqual(os.listdir(profile), ["Antigravity.app"])

    def test_credential_patch_rolls_back_failed_final_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "server")
            original = self.token_binary()
            _write(path, original)
            real = manager._desktop_token_location
            calls = 0

            def fail_final(*args):
                nonlocal calls
                calls += 1
                if calls == 5:
                    raise ValueError("final verification failed")
                return real(*args)

            with mock.patch.object(manager, "_desktop_token_location", side_effect=fail_final):
                with self.assertRaisesRegex(ValueError, "final verification"):
                    manager._desktop_namespace_credentials(path, tmp)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original)

    def test_repair_preserves_profile_data_and_original_on_sign_failure(self):
        for fail in (False, True):
            with (self.subTest(sign_failure=fail), tempfile.TemporaryDirectory() as tmp,
                  mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
                  mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")),
                  mock.patch.object(manager, "_desktop_profile_sign", side_effect=OSError("sign failed") if fail else None),
                  contextlib.redirect_stdout(io.StringIO())):
                profile = os.path.join(tmp, "work")
                os.mkdir(profile)
                app, _, _, server, _ = _mac_app(profile)
                original = self.token_binary()
                _write(server, original)
                data = os.path.join(profile, "user-data")
                os.mkdir(data)
                marker = os.path.join(data, "history")
                _write(marker, b"private fixture history")
                if fail:
                    with self.assertRaisesRegex(OSError, "sign failed"):
                        manager.desktop_profile_repair("work")
                    with open(server, "rb") as f:
                        self.assertEqual(f.read(), original)
                else:
                    self.assertEqual(manager.desktop_profile_repair("work"), 0)
                    manager._desktop_namespace_credentials(server, profile, check_only=True)
                with open(marker, "rb") as f:
                    self.assertEqual(f.read(), b"private fixture history")
                self.assertEqual(sorted(os.listdir(profile)), ["Antigravity.app", "user-data"])

    def test_repair_refuses_running_profile_before_copying(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.shutil, "copytree") as copy):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            app, executable, _, _, _ = _mac_app(profile)
            with mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout=os.path.join(profile, "Antigravity.app", "Contents", "MacOS", "Antigravity"))):
                with self.assertRaisesRegex(ValueError, "close this extra"):
                    manager.desktop_profile_repair("work")
            copy.assert_not_called()

    def test_legacy_profile_open_refuses_to_load_shared_credentials(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=tmp),
              mock.patch.object(manager.subprocess, "Popen") as launch):
            profile = os.path.join(tmp, "work")
            os.mkdir(profile)
            app, _, _, _, _ = _mac_app(profile)
            _write(os.path.join(app, "Contents", "Resources", "bin", "language_server"), self.token_binary())
            with self.assertRaisesRegex(ValueError, "repair"):
                manager.desktop_profile_open("work")
            launch.assert_not_called()

class TransactionTests(unittest.TestCase):
    def test_macos_signed_inode_denial_uses_replacement_for_patch_and_restore(self):
        gate = manager.Gate(rb"ORIG", rb"DONE", b"DONE", arch="arm64")
        status = lambda path: manager.gate_status(path, gate)
        real_open = open
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.mmap, "mmap", side_effect=AssertionError("unsafe file mapping")),
              contextlib.redirect_stdout(io.StringIO())):
            path = os.path.realpath(os.path.join(tmp, "language_server"))
            original = bytearray(_minimal_macho(0x0100000C))
            original[0x200:0x204] = b"ORIG"
            _write(path, original)
            os.chmod(path, 0o755)
            link = os.path.join(tmp, "linked-server")
            linked = _try_symlink(path, link)
            if not linked:
                link = path

            def deny_installed_write(filename, mode="r", *args, **kwargs):
                if os.path.realpath(filename) == path and any(c in mode for c in "+wa"):
                    raise PermissionError(errno.EPERM, "Operation not permitted", path)
                return real_open(filename, mode, *args, **kwargs)

            inode = os.stat(path).st_ino
            with mock.patch("builtins.open", side_effect=deny_installed_write):
                self.assertTrue(manager.gate_patch(link, gate, "Fixture", "language_server"))
                self.assertEqual(status(link)[0], "patched")
                self.assertNotEqual(os.stat(path).st_ino, inode)
                self.assertTrue(manager.restore_file(link, status))
                self.assertEqual(status(link)[0], "unpatched")
            if linked:
                self.assertTrue(os.path.islink(link))
            if os.name == "posix":
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o755)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original)
            self.assertFalse(any(name.startswith(".agy-write-") for name in os.listdir(tmp)))

    def test_macos_directory_denial_does_not_attempt_patch_or_backup(self):
        with (mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch("builtins.open", side_effect=PermissionError(errno.EPERM, "denied")),
              mock.patch.object(manager.tempfile, "mkstemp", side_effect=PermissionError(errno.EACCES, "denied")),
              mock.patch.object(manager, "make_backup") as backup,
              contextlib.redirect_stdout(io.StringIO())):
            self.assertFalse(manager.gate_patch("/fixture", manager.Gate(rb"ORIG", rb"DONE", b"DONE"),
                                                "Fixture", "fixture"))
        backup.assert_not_called()

    def test_macos_app_management_denial_explains_privacy_permission_even_as_root(self):
        with (mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.os, "geteuid", return_value=0, create=True),
              mock.patch.object(manager, "_mac_app_bundle", return_value="/Applications/Fixture.app"),
              mock.patch("builtins.open", side_effect=PermissionError(errno.EPERM, "Operation not permitted")),
              mock.patch.object(manager.tempfile, "mkstemp", side_effect=PermissionError(errno.EPERM, "directory denied")),
              mock.patch.object(manager, "make_backup") as backup,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertFalse(manager.gate_patch("/Applications/Fixture.app/Contents/MacOS/fixture",
                                                manager.Gate(rb"ORIG", rb"DONE", b"DONE"), "Fixture", "fixture"))
        backup.assert_not_called()
        self.assertIn("Privacy & Security > App Management", output.getvalue())
        self.assertIn("sudo does not grant", output.getvalue())
        self.assertIn("directory denied", output.getvalue())
        self.assertNotIn("use an account with write access", output.getvalue())

    def test_macos_staging_and_replacement_failures_preserve_installed_inode(self):
        for fix in (b"FAIL", b"DONE"):
            with (self.subTest(fix=fix), tempfile.TemporaryDirectory() as tmp,
                  mock.patch.object(manager.sys, "platform", "darwin"),
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "language_server")
                original = bytearray(_minimal_macho(0x0100000C))
                original[0x200:0x204] = b"ORIG"
                _write(path, original)
                inode = os.stat(path).st_ino
                gate = manager.Gate(rb"ORIG", rb"DONE", fix, arch="arm64")
                with mock.patch.object(manager.os, "replace", side_effect=PermissionError(errno.EPERM, "denied")) as replace:
                    self.assertFalse(manager.gate_patch(path, gate, "Fixture", "language_server"))
                self.assertEqual(replace.call_count, int(fix == b"DONE"))
                self.assertEqual(os.stat(path).st_ino, inode)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)
                self.assertFalse(any(name.startswith(".agy-write-") for name in os.listdir(tmp)))

    def test_write_access_errors_are_reported_without_modifying_target(self):
        sharing_error = PermissionError(errno.EACCES, "sharing violation")
        sharing_error.winerror = 32
        cases = (
            (PermissionError(errno.EACCES, "Permission denied"), "permission denied", False),
            (OSError(errno.ETXTBSY, "Text file busy"), "is in use", True),
            (OSError(errno.EROFS, "Read-only file system"), "cannot open", False),
            (sharing_error, "is in use", True),
        )
        gate = manager.Gate(rb"ORIG", rb"DONE", b"DONE")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "language_server")
            original = _minimal_pe(code=b"ORIG")
            _write(path, original)
            for error, message, in_use in cases:
                with self.subTest(error=str(error)), contextlib.redirect_stdout(io.StringIO()) as output:
                    with (mock.patch("builtins.open", side_effect=error),
                          mock.patch.object(manager, "make_backup") as backup):
                        self.assertFalse(manager.gate_patch(path, gate, "Manager", "language_server"))
                    backup.assert_not_called()
                    self.assertIn(message, output.getvalue())
                    self.assertIn(str(error), output.getvalue())
                    self.assertEqual("close Manager" in output.getvalue(), in_use)
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), original)

    def test_binary_patch_is_verified_idempotent_and_restorable(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        status = lambda path: manager.gate_status(path, gate)
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "fixture.exe")
            original = _minimal_pe(code=b"ORIG")
            _write(path, original)
            self.assertTrue(manager.gate_patch(path, gate, "Fixture", "fixture.exe"))
            self.assertEqual(status(path)[0], "patched")
            self.assertTrue(manager.gate_patch(path, gate, "Fixture", "fixture.exe"))
            self.assertTrue(manager.restore_file(path, status))
            self.assertEqual(status(path)[0], "unpatched")
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original)

    def test_failed_binary_verification_rolls_back(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"FAIL")
        for platform in ("win32", "linux", "darwin"):
            mapping = (mock.patch.object(manager.mmap, "mmap", side_effect=AssertionError("unsafe file mapping"))
                       if platform == "darwin" else contextlib.nullcontext())
            with (self.subTest(platform=platform), tempfile.TemporaryDirectory() as tmp,
                  mock.patch.object(manager.sys, "platform", platform), mapping,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "fixture.exe")
                original = _minimal_pe(code=b"ORIG")
                _write(path, original)
                self.assertFalse(manager.gate_patch(path, gate, "Fixture", "fixture.exe"))
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_restore_refuses_unrecognized_backup(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        status = lambda path: manager.gate_status(path, gate)
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "fixture.exe")
            live = _minimal_pe(code=b"DONE")
            _write(path, live)
            _write(path + manager.BAK, _minimal_pe(code=b"OTHER"))
            self.assertFalse(manager.restore_file(path, status))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), live)

    def test_ide_patch_requires_one_gate_and_restores(self):
        source = b"before;resetIsTierGCPTos(),this.account.isGoogleInternal;after"
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "main.js")
            _write(path, source)
            with mock.patch.object(manager, "_ide_cache_dirs", return_value=[]):
                self.assertTrue(manager.ide_patch(path))
                self.assertEqual(manager.ide_status(path)[0], "patched")
                self.assertTrue(manager.ide_patch(path))
                self.assertTrue(manager.restore_file(path, manager.ide_status))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), source)

    def test_ide_refuses_duplicate_and_mixed_gates(self):
        original = b"resetIsTierGCPTos(),this.a.isGoogleInternal"
        patched = manager.IDE_DONE
        with self.assertRaises(manager.SignatureAmbiguous):
            manager._ide_gate_state(original + b";" + original)
        with self.assertRaises(manager.SignatureAmbiguous):
            manager._ide_gate_state(original + b";" + patched)


class MacCodeSigningTests(unittest.TestCase):
    def test_homebrew_cli_resolves_literal_binary_without_running_wrapper(self):
        with (tempfile.TemporaryDirectory(prefix="agy brew ") as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.subprocess, "run", side_effect=AssertionError("wrapper executed"))):
            wrapper = os.path.join(tmp, ".homebrew-command-wrappers", "agy")
            binary = os.path.join(tmp, "antigravity")
            os.makedirs(os.path.dirname(wrapper))
            _write(binary, _minimal_macho())
            entry = os.path.join(tmp, "agy")
            if not _try_symlink(wrapper, entry):
                entry = wrapper
            cli = dict(manager.SPEC["cli"], find=lambda: [entry])
            shell_binary = binary.replace(os.sep, "/")
            for prefix in ('AGY_CLI_DISABLE_AUTO_UPDATE="true" ', ""):
                with self.subTest(prefix=prefix):
                    source = f'#!/bin/bash\n{prefix}exec "{shell_binary}"  "$@"\n'.encode()
                    _write(wrapper, source)
                    with mock.patch.dict(manager.SPEC, {"cli": cli}):
                        self.assertEqual(manager.state("cli"), (os.path.realpath(binary), "unknown"))
                        self.assertEqual(manager.resolve("cli", entry), os.path.realpath(binary))
                    with open(wrapper, "rb") as f:
                        self.assertEqual(f.read(), source)
                    with open(binary, "rb") as f:
                        self.assertEqual(f.read(), _minimal_macho())
            with mock.patch.object(manager.sys, "platform", "linux"):
                self.assertEqual(manager.resolve("cli", entry), entry)

    def test_homebrew_cli_leaves_unresolved_or_dynamic_wrappers_blocked(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.subprocess, "run", side_effect=AssertionError("wrapper executed"))):
            wrapper = os.path.join(tmp, ".homebrew-command-wrappers", "agy")
            binary = os.path.join(tmp, "antigravity")
            os.makedirs(os.path.dirname(wrapper))
            _write(binary, _minimal_macho())
            outside = os.path.join(tmp, "outside", "antigravity")
            os.makedirs(os.path.dirname(outside))
            _write(outside, _minimal_macho())
            for command in (f'exec "{binary}.missing" "$@"',
                            f'exec "{outside}" "$@"',
                            f'exec "{binary}" "$@"; exit 0',
                            f'exec "{binary}" "$@"\nexit 0',
                            'exec "$(touch sentinel)" "$@"',
                            'exec "$AGY_BINARY" "$@"',
                            'exec "unterminated',
                            'exit 0'):
                with self.subTest(command=command):
                    _write(wrapper, f"#!/bin/bash\n{command}\n".encode())
                    self.assertEqual(manager.resolve("cli", wrapper), wrapper)
                    self.assertEqual(manager.gate_status(wrapper, manager.CLI_GATE)[0],
                                     manager.HOMEBREW_WRAPPER_STATUS)

    def test_macos_patch_rejects_homebrew_command_wrapper_before_write_probe(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "is_locked") as probe,
              mock.patch.object(manager, "make_backup") as backup,
              mock.patch.object(manager, "_mac_sign_transaction") as sign,
              contextlib.redirect_stdout(io.StringIO()) as output):
            wrapper = os.path.join(tmp, ".homebrew-command-wrappers", "agy")
            original = b"#!/bin/bash\nexit 0\n"
            os.makedirs(os.path.dirname(wrapper))
            _write(wrapper, original)
            os.chmod(wrapper, 0o555)
            entry = os.path.join(tmp, "agy")
            if not _try_symlink(wrapper, entry):
                entry = wrapper
            cli = dict(manager.SPEC["cli"], find=lambda: [entry])
            with mock.patch.dict(manager.SPEC, {"cli": cli}):
                self.assertEqual(manager.state("cli"), (entry, "Homebrew wrapper"))
                self.assertEqual(manager.run("status", ["cli"], {}), 0)
                self.assertEqual(manager.run("patch", ["cli"], {}), 1)

            self.assertIn("status: Homebrew wrapper", output.getvalue())
            self.assertIn("is a Homebrew command wrapper", output.getvalue())
            probe.assert_not_called()
            backup.assert_not_called()
            sign.assert_not_called()
            with open(wrapper, "rb") as f:
                self.assertEqual(f.read(), original)

    def test_electron_preflight_failures_leave_app_untouched(self):
        for failure in ("conflict", "entitlements", "entitlement_type", "flags", "team", "read"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                app, main, signature, _, main_js = _mac_app(tmp, electron=True)
                source = b"resetIsTierGCPTos(),this.account.isGoogleInternal"
                _write(main_js, source)
                originals = {path: manager._mac_entry_digest(path) for path in (main, signature, main_js)}

                def command(args, check=True):
                    if failure == "read":
                        raise OSError("fixture codesign read failure")
                    if "--entitlements" in args:
                        values = {manager.MAC_DISABLE_LIBRARY_VALIDATION: "true"} if failure == "entitlement_type" else {}
                        xml = "<plist>" if failure == "entitlements" else plistlib.dumps(values).decode()
                        return manager.subprocess.CompletedProcess(args, 0, xml, "")
                    details = "" if failure == "team" else "TeamIdentifier=GOOGLE\n"
                    if failure != "flags":
                        details += "CodeDirectory flags=0x10000(runtime)\n"
                    return manager.subprocess.CompletedProcess(args, 0, "", details)

                with (mock.patch.object(manager, "_mac_command", side_effect=command),
                      mock.patch.object(manager, "_mac_prepare_signature_backup") as backup,
                      mock.patch.object(manager, "_mac_sign_transaction") as sign,
                      contextlib.redirect_stdout(io.StringIO()) as output):
                    self.assertEqual(manager._mac_run_patch(["ide"], {"ide": main_js}), 1)
                backup.assert_not_called()
                sign.assert_not_called()
                self.assertFalse(os.path.exists(main_js + manager.BAK))
                for path, digest in originals.items():
                    self.assertEqual(manager._mac_entry_digest(path), digest)
                if failure == "conflict":
                    self.assertIn("--macos-disable-library-validation", output.getvalue())

    def test_electron_without_library_validation_conflict_needs_no_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _, _, _, _ = _mac_app(tmp, electron=True)
            for flags, entitlements in (("0x0(none)", {}),
                                        ("0x10000(runtime)", {manager.MAC_DISABLE_LIBRARY_VALIDATION: True})):
                with self.subTest(flags=flags):
                    def command(args, check=True):
                        xml = plistlib.dumps(entitlements).decode() if "--entitlements" in args else ""
                        return manager.subprocess.CompletedProcess(args, 0, xml, "CodeDirectory flags=" + flags)
                    with mock.patch.object(manager, "_mac_command", side_effect=command):
                        self.assertIsNone(manager._mac_library_validation_entitlements(app))

    def test_electron_opt_in_signing_preserves_entitlements_and_rolls_back_failures(self):
        for failure in (None, "sign", "verify", "entitlements", "metadata"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                app, main, signature, _, main_js = _mac_app(tmp, electron=True)
                framework = os.path.join(app, "Contents", "Frameworks", "Electron Framework.framework", "Electron Framework")
                source = b"resetIsTierGCPTos(),this.account.isGoogleInternal"
                _write(main_js, source)
                originals = {path: manager._mac_entry_digest(path) for path in (main, signature, main_js, framework)}
                original_entitlements = {"com.apple.security.cs.allow-jit": True,
                                         "com.apple.security.cs.allow-unsigned-executable-memory": False}
                expected = {**original_entitlements, manager.MAC_DISABLE_LIBRARY_VALIDATION: True}
                signed_paths = []

                def command(args, check=True):
                    with open(main, "rb") as f:
                        signed = f.read() != b"vendor-main-signature"
                    if failure == "metadata" and "-d" in args and "--verbose=2" in args:
                        if manager.ide_status(main_js)[0] == "patched":
                            return manager.subprocess.CompletedProcess(args, 1, "", "fixture metadata read failure")
                    if "--sign" in args:
                        self.assertEqual(args[-1], app)
                        self.assertNotIn("--deep", args)
                        self.assertIn("--preserve-metadata=identifier,flags,runtime", args)
                        with open(args[args.index("--entitlements") + 1], "rb") as f:
                            self.assertEqual(plistlib.load(f), expected)
                        signed_paths.append(args[-1])
                        _write(main, b"ad-hoc-main-signature")
                        _write(signature, b"ad-hoc-resource-envelope")
                        if failure == "sign":
                            raise OSError("fixture signing failure")
                    elif "--verify" in args and signed and failure == "verify":
                        raise OSError("fixture verification failure")
                    elif "--entitlements" in args:
                        entitlements = expected if signed and failure != "entitlements" else original_entitlements
                        return manager.subprocess.CompletedProcess(args, 0, plistlib.dumps(entitlements).decode(), "")
                    details = "CodeDirectory flags=0x10000(runtime)\n"
                    details += "Signature=adhoc\nTeamIdentifier=not set\n" if signed else "TeamIdentifier=GOOGLE\n"
                    return manager.subprocess.CompletedProcess(args, 0, "", details)

                with (mock.patch.object(manager.sys, "platform", "darwin"),
                      mock.patch.object(manager, "_mac_command", side_effect=command),
                      mock.patch.object(manager, "_mac_remove_quarantine"),
                      contextlib.redirect_stdout(io.StringIO())):
                    result = manager.main(["--macos-disable-library-validation", "--path-ide", main_js, "patch", "ide"])
                    self.assertEqual(result, 0 if failure is None else 1)
                    if failure is None:
                        self.assertEqual(manager.ide_status(main_js)[0], "patched")
                        self.assertEqual(manager.main(["--path-ide", main_js, "restore", "ide"]), 0)
                self.assertEqual(signed_paths, [] if failure == "metadata" else [app])
                for path, digest in originals.items():
                    self.assertEqual(manager._mac_entry_digest(path), digest)

    def test_macos_signs_each_binary_then_bundle_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = os.path.realpath(tmp)
            app, _, _, language_server, main_js = _mac_app(tmp)
            agy = os.path.join(tmp, "agy")
            extension = os.path.join(tmp, "hub-agy")
            _write(agy, _minimal_macho())
            _write(extension, _minimal_macho())
            calls = []

            def record(path, bundle=False):
                calls.append((path, bundle))

            with (mock.patch.object(manager, "_mac_codesign", side_effect=record),
                  contextlib.redirect_stdout(io.StringIO())):
                manager._mac_sign_transaction(
                    {"cli": agy, "manager": language_server, "ide": main_js, "extension": extension})

            self.assertEqual(calls, [(agy, False), (language_server, False), (extension, False), (app, True)])

    def test_macos_signing_failure_restores_every_modified_signature_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, main, signature, language_server, _ = _mac_app(tmp)
            originals = {}
            for path in (main, signature, language_server):
                with open(path, "rb") as f:
                    originals[path] = f.read()

            def fail_on_bundle(path, bundle=False):
                if bundle:
                    _write(main, b"partially-signed-main")
                    _write(signature, b"partially-signed-envelope")
                    raise OSError("fixture signing failure")
                _write(path, b"partially-signed-binary")

            with (mock.patch.object(manager, "_mac_codesign", side_effect=fail_on_bundle),
                  self.assertRaises(OSError)):
                manager._mac_sign_transaction({"manager": language_server})

            for path, original in originals.items():
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_macos_restore_returns_persistent_vendor_bundle_signature(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            app, main, signature, _, _ = _mac_app(tmp)
            backup = app + manager.MAC_SIGNATURE_BAK
            os.makedirs(backup)
            manager._mac_write_signature_snapshot(app, backup)
            _write(main, b"ad-hoc-main-signature")
            _write(signature, b"ad-hoc-resource-envelope")

            with mock.patch.object(manager, "_mac_codesign_verify") as verify:
                manager._mac_restore_bundle_signature(app)

            verify.assert_called_once_with(app, bundle=True)
            with open(main, "rb") as f:
                self.assertEqual(f.read(), b"vendor-main-signature")
            with open(signature, "rb") as f:
                self.assertEqual(f.read(), b"vendor-resource-envelope")

    def test_macos_patch_signing_failure_rolls_back_new_gate(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        spec = {
            "name": "Fixture CLI",
            "find": lambda: [],
            "status": lambda path: manager.gate_status(path, gate),
            "patch": lambda path: manager.gate_patch(path, gate, "Fixture", "agy"),
        }
        for target in ("cli", "extension"):
            with (self.subTest(target=target), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy")
                image = bytearray(_minimal_macho())
                image[0x200:0x204] = b"ORIG"
                _write(path, image)
                with (mock.patch.dict(manager.SPEC, {target: spec}),
                      mock.patch.object(manager, "_mac_sign_transaction",
                                        side_effect=OSError("fixture signing failure"))):
                    self.assertEqual(manager._mac_run_patch([target], {target: path}), 1)
                self.assertEqual(spec["status"](path)[0], "unpatched")
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), bytes(image))

    def test_macos_patch_automatically_removes_quarantine_after_signing(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        spec = {
            "name": "Fixture CLI",
            "find": lambda: [],
            "status": lambda path: manager.gate_status(path, gate),
            "patch": lambda path: manager.gate_patch(path, gate, "Fixture", "agy"),
        }
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "agy")
            image = bytearray(_minimal_macho())
            image[0x200:0x204] = b"ORIG"
            _write(path, image)
            with (mock.patch.dict(manager.SPEC, {"cli": spec}),
                  mock.patch.object(manager, "_mac_sign_transaction") as sign,
                  mock.patch.object(manager, "_mac_remove_quarantine") as quarantine):
                self.assertEqual(manager._mac_run_patch(["cli"], {"cli": path}), 0)
            sign.assert_called_once_with({"cli": path})
            quarantine.assert_called_once_with({"cli": path})

    def test_macos_quarantine_removal_covers_bundle_recursively(self):
        attribute = "com.apple.quarantine"
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            app, main, _, _, main_js = _mac_app(tmp)
            values = {app: b"root-value", main: b"nested-value"}
            removed = []

            def listxattr(path, follow_symlinks=False):
                return [attribute] if path in values else []

            def getxattr(path, name, follow_symlinks=False):
                self.assertEqual(name, attribute)
                return values[path]

            def removexattr(path, name, follow_symlinks=False):
                self.assertEqual(name, attribute)
                removed.append(path)

            with (mock.patch.object(manager.os, "listxattr", side_effect=listxattr, create=True),
                  mock.patch.object(manager.os, "getxattr", side_effect=getxattr, create=True),
                  mock.patch.object(manager.os, "removexattr", side_effect=removexattr, create=True),
                  mock.patch.object(manager.os, "setxattr", create=True)):
                manager._mac_remove_quarantine({"ide": main_js})

            self.assertCountEqual(removed, [app, main])

    def test_macos_flow_is_dispatched_only_on_darwin(self):
        with (mock.patch.object(manager.sys, "platform", "linux"),
              mock.patch.object(manager, "_mac_run_patch") as mac_patch):
            self.assertEqual(manager.run("patch", [], {}), 0)
            mac_patch.assert_not_called()
        with (mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "_mac_run_patch", return_value=7) as mac_patch):
            self.assertEqual(manager.run("patch", [], {}), 7)
            mac_patch.assert_called_once_with([], {})

    def test_macos_xattr_fallback_preserves_bytes_and_checks_errors(self):
        value = b"\x00\xff\nquarantine"
        path = os.path.abspath("file with spaces")
        attr = "com.apple.quarantine"
        with (mock.patch.object(manager.os, "listxattr", None, create=True),
              mock.patch.object(manager.os, "getxattr", None, create=True),
              mock.patch.object(manager.os, "setxattr", None, create=True),
              mock.patch.object(manager.os, "removexattr", None, create=True),
              mock.patch.object(manager, "_mac_command") as command):
            command.return_value.stdout = attr + "\n"
            self.assertEqual(manager._mac_xattr("list", path), [attr])
            command.return_value.stdout = value.hex() + "\n"
            self.assertEqual(manager._mac_xattr("get", path, attr), value)
            manager._mac_xattr("set", path, attr, value)
            manager._mac_xattr("remove", path, attr)
            self.assertEqual(command.call_args_list, [
                mock.call(["/usr/bin/xattr", "-s", path]),
                mock.call(["/usr/bin/xattr", "-s", "-p", "-x", attr, path]),
                mock.call(["/usr/bin/xattr", "-s", "-w", "-x", attr, value.hex(), path]),
                mock.call(["/usr/bin/xattr", "-s", "-d", attr, path]),
            ])
            command.side_effect = OSError("permission denied")
            with self.assertRaises(OSError):
                manager._mac_xattr("list", path)

    def test_macos_quarantine_failure_restores_removed_attributes(self):
        attr = "com.apple.quarantine"
        value = b"\x00\xff\noriginal"
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.realpath(os.path.join(tmp, name)) for name in ("one", "two")]
            for path in paths:
                _write(path, b"fixture")
            def operation(action, path, attribute=None, data=None):
                if action == "list": return [attr]
                if action == "get": return value
                if action == "remove" and path == paths[1]:
                    raise OSError("permission denied")
            with mock.patch.object(manager, "_mac_xattr", side_effect=operation) as xattr:
                with self.assertRaises(OSError):
                    manager._mac_remove_quarantine(dict(zip(("cli", "manager"), paths)))
                self.assertEqual(xattr.call_args_list[-1],
                                 mock.call("set", paths[0], attr, value))


if __name__ == "__main__":
    unittest.main()
