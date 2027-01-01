import base64
import contextlib
import errno
import hashlib
import io
import json
import os
import plistlib
import sqlite3
import stat
import struct
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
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
    struct.pack_into("<II", image, section_table + 16, max(0x40, len(code)), 0x200)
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


def _minimal_macho(cputype=0x01000007, code=b""):
    # One __TEXT,__text section.
    code_size = max(0x20, len(code))
    image = bytearray(max(0x300, 0x200 + code_size))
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
    struct.pack_into("<Q", image, section + 40, code_size)
    struct.pack_into("<I", image, section + 48, 0x200)
    struct.pack_into("<I", image, section + 64, 0x80000400)
    image[0x200:0x200 + len(code)] = code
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


def _build_gopclntab(funcs, arch="x64"):
    """Build a minimal valid Go 1.20+ gopclntab for sorted (name, entry, end) entries."""
    minlc = 1 if arch == "x64" else 4
    names = bytearray()
    name_offs = []
    for name, _, _ in funcs:
        name_offs.append(len(names))
        names.extend(name + b"\0")
    fn_off = 0x48
    cu_off = (fn_off + len(names) + 7) & ~7
    pcln_off = cu_off
    nfunc = len(funcs)
    ftab_size = (nfunc + 1) * 8
    ftab = bytearray(ftab_size)
    func_infos = bytearray()
    for i, (_, entry, _) in enumerate(funcs):
        fi_off = ftab_size + len(func_infos)
        struct.pack_into("<II", ftab, i * 8, entry, fi_off)
        func_infos.extend(struct.pack("<II", entry, name_offs[i]))
    struct.pack_into("<II", ftab, nfunc * 8, funcs[-1][2], 0)
    hdr = struct.pack(
        "<IBBBBQQQQQQQQ",
        0xFFFFFFF1, 0, 0, minlc, 8,
        nfunc, 0, 0, fn_off, cu_off, cu_off, cu_off, pcln_off,
    )
    return bytes(hdr + names.ljust(cu_off - fn_off, b"\0") + ftab + func_infos)


def _minimal_go_pe(funcs, code, machine=0x8664):
    arch = "arm64" if machine == 0xAA64 else "x64"
    pcln = _build_gopclntab(funcs, arch=arch)
    text_off = 0x200
    text_size = max(0x40, (len(code) + 0x1F) & ~0x1F)
    rdata_off = text_off + text_size
    rdata_size = max(0x40, (len(pcln) + 0x1F) & ~0x1F)
    image = bytearray(rdata_off + rdata_size + 0x10)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", image, 0x84, machine)
    struct.pack_into("<H", image, 0x86, 2)
    struct.pack_into("<H", image, 0x94, 0x20)
    opt = 0x98
    struct.pack_into("<H", image, opt, 0x20B)
    struct.pack_into("<Q", image, opt + 24, 0x140000000)
    sec = opt + 0x20
    image[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, sec + 8, text_size, 0x1000, text_size, text_off)
    struct.pack_into("<I", image, sec + 36, 0x60000020)
    sec2 = sec + 40
    image[sec2:sec2 + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", image, sec2 + 8, rdata_size, 0x10000, rdata_size, rdata_off)
    struct.pack_into("<I", image, sec2 + 36, 0x40000040)
    image[text_off:text_off + len(code)] = code
    image[rdata_off:rdata_off + len(pcln)] = pcln
    return bytes(image)


def _minimal_go_elf(funcs, code, machine=0x3E):
    arch = "arm64" if machine == 0xB7 else "x64"
    pcln = _build_gopclntab(funcs, arch=arch)
    text_off = 0x100
    text_size = max(0x40, (len(code) + 0x1F) & ~0x1F)
    ro_off = text_off + text_size
    ro_size = max(0x40, (len(pcln) + 0x1F) & ~0x1F)
    image = bytearray(ro_off + ro_size + 0x10)
    image[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", image, 18, machine)
    struct.pack_into("<Q", image, 32, 64)
    struct.pack_into("<HH", image, 54, 56, 2)
    struct.pack_into("<IIQQQQ", image, 64, 1, 5, text_off, text_off, text_off, text_size)
    struct.pack_into("<IIQQQQ", image, 64 + 56, 1, 4, ro_off, ro_off, ro_off, ro_size)
    image[text_off:text_off + len(code)] = code
    image[ro_off:ro_off + len(pcln)] = pcln
    return bytes(image)


def _encode_sleb128(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and (byte & 0x40) == 0) or (value == -1 and (byte & 0x40) != 0):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _minimal_go_android_elf(funcs, code, crt_pad=0x100):
    """Build an Android ARM64 PIE ELF with CRT padding before Go text and APS2 .rela.dyn."""
    pcln = _build_gopclntab(funcs, arch="arm64")
    fn_off = struct.unpack_from("<Q", pcln, 32)[0]
    pcln_tbl_off = struct.unpack_from("<Q", pcln, 64)[0]
    text_off = 0x100
    go_text_off = text_off + crt_pad
    text_size = max(0x40, (crt_pad + len(code) + 0x1F) & ~0x1F)
    ro_off = text_off + text_size
    ro_size = max(0x40, (len(pcln) + 0x1F) & ~0x1F)
    mod_off = ro_off + ro_size
    mod_size = 0x200
    # Emit non-monotonic APS2 groups (delta 176 before deltas 0/8/104) like LLD on Android.
    aps2 = bytearray(b"APS2")
    aps2.extend(_encode_sleb128(4))             # num_relocs
    aps2.extend(_encode_sleb128(0))             # init reloc_offset
    # Group 1: 1 reloc at mod_off + 176 -> go_text_off (flags: by_info|has_addend = 9)
    aps2.extend(_encode_sleb128(1))
    aps2.extend(_encode_sleb128(9))
    aps2.extend(_encode_sleb128(0x403))         # R_AARCH64_RELATIVE
    aps2.extend(_encode_sleb128(mod_off + 176))
    aps2.extend(_encode_sleb128(go_text_off))
    # Group 2: 3 relocs at mod_off + 0, +8, +104 (flags: by_info|has_addend = 9)
    aps2.extend(_encode_sleb128(3))
    aps2.extend(_encode_sleb128(9))
    aps2.extend(_encode_sleb128(0x403))
    prev_off, prev_add = mod_off + 176, go_text_off
    for off, add in ((mod_off, ro_off), (mod_off + 8, ro_off + fn_off), (mod_off + 104, ro_off + pcln_tbl_off)):
        aps2.extend(_encode_sleb128(off - prev_off))
        aps2.extend(_encode_sleb128(add - prev_add))
        prev_off, prev_add = off, add
    rela_off = mod_off + mod_size
    rela_size = (len(aps2) + 0xF) & ~0xF
    shstr = b"\0.text\0.rodata\0.go.module\0.rela.dyn\0.shstrtab\0"
    shstr_off = rela_off + rela_size
    shoff = (shstr_off + len(shstr) + 7) & ~7
    image = bytearray(shoff + 6 * 64)
    image[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", image, 18, 0xB7)     # EM_AARCH64
    struct.pack_into("<Q", image, 32, 64)       # e_phoff
    struct.pack_into("<Q", image, 40, shoff)    # e_shoff
    struct.pack_into("<HHHHH", image, 54, 56, 2, 64, 6, 5)
    struct.pack_into("<IIQQQQ", image, 64, 1, 5, text_off, text_off, text_off, text_size)
    struct.pack_into("<IIQQQQ", image, 64 + 56, 1, 6, ro_off, ro_off, ro_off, shstr_off - ro_off)
    image[text_off:go_text_off] = b"\x1f\x20\x03\xd5" * (crt_pad // 4)
    image[go_text_off:go_text_off + len(code)] = code
    image[ro_off:ro_off + len(pcln)] = pcln
    image[rela_off:rela_off + len(aps2)] = aps2
    image[shstr_off:shstr_off + len(shstr)] = shstr
    sections = (
        (0, 0, 0, 0, 0, 0),
        (shstr.index(b".text\0"), 1, 6, text_off, text_off, text_size),
        (shstr.index(b".rodata\0"), 1, 2, ro_off, ro_off, ro_size),
        (shstr.index(b".go.module\0"), 1, 3, mod_off, mod_off, mod_size),
        (shstr.index(b".rela.dyn\0"), manager._ELF_SHT_ANDROID_RELA, 2, rela_off, rela_off, len(aps2)),
        (shstr.index(b".shstrtab\0"), 3, 0, 0, shstr_off, len(shstr)),
    )
    for idx, (nm, typ, flg, addr, off, sz) in enumerate(sections):
        struct.pack_into("<IIQQQQ", image, shoff + idx * 64, nm, typ, flg, addr, off, sz)
    return bytes(image)


def _minimal_go_macho(funcs, code, cputype=0x0100000C):
    arch = "arm64" if cputype == 0x0100000C else "x64"
    pcln = _build_gopclntab(funcs, arch=arch)
    text_off = 0x200
    text_size = max(0x40, (len(code) + 0x1F) & ~0x1F)
    pcln_off = text_off + text_size
    pcln_size = max(0x40, (len(pcln) + 0x1F) & ~0x1F)
    image = bytearray(pcln_off + pcln_size + 0x10)
    image[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", image, 4, cputype)
    struct.pack_into("<I", image, 16, 1)
    cmd_size = 72 + 2 * 80
    struct.pack_into("<I", image, 20, cmd_size)
    cmd = 32
    struct.pack_into("<II", image, cmd, 0x19, cmd_size)
    image[cmd + 8:cmd + 14] = b"__TEXT"
    struct.pack_into("<QQQQ", image, cmd + 24, 0, len(image), 0, len(image))
    struct.pack_into("<I", image, cmd + 64, 2)
    s1 = cmd + 72
    image[s1:s1 + 6] = b"__text"
    image[s1 + 16:s1 + 22] = b"__TEXT"
    struct.pack_into("<QQI", image, s1 + 32, text_off, text_size, text_off)
    struct.pack_into("<I", image, s1 + 64, 0x80000400)
    s2 = s1 + 80
    image[s2:s2 + 16] = b"__lrodata_gopcln"
    image[s2 + 16:s2 + 22] = b"__TEXT"
    struct.pack_into("<QQI", image, s2 + 32, pcln_off, pcln_size, pcln_off)
    image[text_off:text_off + len(code)] = code
    image[pcln_off:pcln_off + len(pcln)] = pcln
    return bytes(image)


def _go_cli_fixture(arch="x64"):
    """Keep CLI 1.5.32 branch distances and redirect calls to a local stub."""
    inelig = b"\xc3" * 16 if arch == "x64" else b"\xc0\x03\x5f\xd6" * 4
    if arch == "x64":
        # Linux x64 at 0xd4510ab. Both je and jne target gate start + 0x1d9.
        call_rel = struct.pack("<i", 0 - (0x20 + 27))
        fn_code = (
            bytes.fromhex("4885c9 0f84d0010000 80790800 0f85c6010000 4889c8 e8")
            + call_rel
            + bytes.fromhex("488b0c24 48898c24a0000000 488b4c2408 48894c2460")
        ).ljust(0x1D9, b"\x90") + b"\xc3"
        gate_rel = 9
        expected_fix = b"\x48\x85\xc9\x90"
    else:
        # macOS ARM64 at 0x33b2b1c. cbz/tbnz target +0x178 and cbnz targets +0x308.
        ret = b"\xc0\x03\x5f\xd6"
        bl_ins = 0x94000000 | (((0 - (0x20 + 16)) // 4) & 0x03FFFFFF)
        fn_code = (
            bytes.fromhex("411800b5 a00b00b4 02204039 620b0037")
            + struct.pack("<I", bl_ins)
            + bytes.fromhex("e04f00f9 e12f00f9 e0037cb2")
        ).ljust(0x178, b"\x00") + ret
        fn_code = fn_code.ljust(0x308, b"\x00") + ret
        gate_rel = 8
        expected_fix = b"\x22\x00\x80\x52"
    code = inelig.ljust(0x20, b"\x90" if arch == "x64" else b"\x00") + fn_code
    funcs = [
        (b"google3/third_party/jetski/cli/backend/backend.IneligibilityFromResult", 0, 0x20),
        (b"google3/third_party/jetski/cli/backend/backend.(*ServerBackend).handleAuthResult.func1", 0x20, len(code)),
    ]
    return funcs, code, 0x20 + gate_rel, expected_fix


def _go_validator_fixture(arch="x64"):
    """Build real App 2.40.0 / agy 1.5.30 PersonalAuthValidator.Validate code."""
    if arch == "x64":
        # Real bytes: cmp byte[rax+8],0 ; je +0x10 ; mov rdx,[rsp+0x90] ; mov [rax+0x60],rdx ; ... ; ret
        fn_code = bytes.fromhex("807808007410488b94249000000048895060") + b"\x90" * 4 + b"\xc3"
        expected_fix = b"\xc6\x40\x08\x01\x90\x90"
    else:
        # Real bytes: ldrb w4,[x3,#8] ; tbz w4,#0,+0xc ; ldp x4,x5,[sp,#0xa0] ; stp x4,x5,[x3,#0x60] ; ret
        fn_code = struct.pack(
            "<IIIII",
            0x39402064,  # ldrb w4, [x3, #8]
            0x36000064,  # tbz  w4, #0, +0xc (offset 0x10 -> ret)
            0xA94A17E4,  # ldp  x4, x5, [sp, #0xa0]
            0xA9061464,  # stp  x4, x5, [x3, #0x60]
            0xD65F03C0,  # ret
        )
        expected_fix = b"\x24\x00\x80\x52\x64\x20\x00\x39"
    funcs = [
        (b"google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate", 0, len(fn_code)),
    ]
    return funcs, fn_code, 0, expected_fix


def _go_unified_login_fixture(arch="x64", text_va=0x1000, env_literal=b"AGY_UNIFIED_LOGIN"):
    """Build real App/CLI authclient.unifiedLoginEnabled code plus stdlib stubs."""
    stub = (b"\xc3" * 16) if arch == "x64" else (b"\xc0\x03\x5f\xd6" * 4)
    stubs = stub * 3  # 0x00=os.Getenv, 0x10=strings.TrimSpace, 0x20=strings.ToLower
    fn_off = len(stubs)  # 0x30
    if arch == "x64":
        fn_len = 0x60
        lit_off = fn_off + fn_len  # 0x90
        lea_disp = struct.pack("<i", lit_off - (fn_off + 6 + 7))
        call_getenv = struct.pack("<i", 0x00 - (fn_off + 13 + 5))
        call_trim = struct.pack("<i", 0x10 - (fn_off + 18 + 5))
        call_lower = struct.pack("<i", 0x20 - (fn_off + 23 + 5))
        fn_code = (
            b"\x49\x3b\x66\x10"      # cmp rsp, [r14+0x10]
            + b"\x76\x50"            # jbe +0x56 (within fn_len)
            + b"\x48\x8d\x05" + lea_disp
            + b"\xe8" + call_getenv
            + b"\xe8" + call_trim
            + b"\xe8" + call_lower
        ).ljust(fn_len - 1, b"\x90") + b"\xc3"
        expected_fix = b"\x31\xc0\xc3\x90"
    else:
        fn_len = 0x40
        lit_off = fn_off + fn_len  # 0x70
        page_off = (text_va + lit_off) & 0xFFF
        bl = lambda pos, dst: 0x94000000 | (((dst - (fn_off + pos)) // 4) & 0x03FFFFFF)
        fn_code = struct.pack(
            "<IIIIIIIIIIIIIIII",
            0xF9400B90,                          # ldr x16, [x28, #16]
            0xEB3063FF,                          # cmp sp, x16
            0x54000189,                          # b.ls +0x30 (offset 0x38)
            0x90000000,                          # adrp x0, #0
            0x91000000 | (page_off << 10),       # add x0, x0, #page_off
            bl(0x14, 0x00),                      # bl os.Getenv
            bl(0x18, 0x10),                      # bl strings.TrimSpace
            bl(0x1C, 0x20),                      # bl strings.ToLower
            0xD503201F, 0xD503201F, 0xD503201F, 0xD503201F,
            0xD503201F, 0xD503201F, 0xD503201F, 0xD65F03C0,
        )
        expected_fix = struct.pack("<II", 0x52800000, 0xD65F03C0)
    code = stubs + fn_code + env_literal + b"\0"
    funcs = [
        (b"os.Getenv", 0x00, 0x10),
        (b"strings.TrimSpace", 0x10, 0x20),
        (b"strings.ToLower", 0x20, 0x30),
        (b"google3/third_party/jetski/language_server/auth_client/authclient.unifiedLoginEnabled", fn_off, fn_off + fn_len),
    ]
    return funcs, code, fn_off, expected_fix


def _go_cli_unified_login_fixture(arch="x64", text_va=0x1000, bad_default=False):
    """Build two CLI env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true) callers plus a 17-byte decoy."""
    stub = (b"\xc3" * 16) if arch == "x64" else (b"\xc0\x03\x5f\xd6" * 4)
    if arch == "x64":
        fn1_off, fn2_off, decoy_off = 0x10, 0x30, 0x50
        lit_agy_off = 0x70
        lit_decoy_off = 0x90
        def_bytes = (b"\xb9\x02\x00\x00\x00" if bad_default else b"\xb9\x01\x00\x00\x00")
        def make_caller(off, lit_off, d_bytes, nop=b""):
            lea_disp = struct.pack("<i", lit_off - (off + 7))
            call_pos = 17 + len(nop)
            call_disp = struct.pack("<i", 0x00 - (off + call_pos + 5))
            body = b"\x48\x8d\x05" + lea_disp + b"\xbb\x11\x00\x00\x00" + d_bytes + nop + b"\xe8" + call_disp
            return body.ljust(0x1F, b"\x90") + b"\xc3"
        code = (
            stub
            + make_caller(fn1_off, lit_agy_off, def_bytes)
            + make_caller(fn2_off, lit_agy_off, b"\xb9\x01\x00\x00\x00", nop=b"\x66\x90")
            + make_caller(decoy_off, lit_decoy_off, b"\xb9\x01\x00\x00\x00")
            + b"AGY_UNIFIED_LOGIN\0".ljust(0x20, b"\0")
            + b"AGY_CLI_HIDE_LOGO\0"
        )
        expected_edits = ((fn1_off + 12, b"\xb9\x00\x00\x00\x00"), (fn2_off + 12, b"\xb9\x00\x00\x00\x00"))
    else:
        fn1_off, fn2_off, fn3_off, decoy_off = 0x10, 0x30, 0x50, 0x70
        lit_agy_off = 0x90
        lit_decoy_off = 0xB0
        agy_poff = (text_va + lit_agy_off) & 0xFFF
        decoy_poff = (text_va + lit_decoy_off) & 0xFFF
        def_ins = 0xD2800042 if bad_default else 0xB24003E2  # movz x2,#2 vs orr x2,xzr,#1
        bl = lambda off, pos: 0x94000000 | (((0x00 - (off + pos)) // 4) & 0x03FFFFFF)
        def make_arm_caller(off, poff, d_ins):
            return struct.pack(
                "<IIIIIIII",
                0x90000000,                       # adrp x0, #0
                0x91000000 | (poff << 10),        # add x0, x0, #poff
                0xD2800221,                       # movz x1, #17
                d_ins,                            # orr x2, xzr, #1
                bl(off, 0x10),                    # bl env.IsOnOrDefault
                0xD65F03C0, 0xD503201F, 0xD503201F,
            )
        # Real Linux ARM64 1.6.2 CommitUnifiedPlan pattern: x2=1 hoisted and reused by strb w2.
        shared_r2_caller = struct.pack(
            "<IIIIIIII",
            0xB24003E2,                           # orr x2, xzr, #1
            0x39031BE2,                           # strb w2, [sp, #0xc6]
            0x90000000,                           # adrp x0, #0
            0x91000000 | (agy_poff << 10),        # add x0, x0, #agy_poff
            0xD2800221,                           # movz x1, #17
            bl(fn3_off, 0x14),                    # bl env.IsOnOrDefault -> mov w0, #0
            0xD65F03C0, 0xD503201F,
        )
        code = (
            stub
            + make_arm_caller(fn1_off, agy_poff, def_ins)
            + make_arm_caller(fn2_off, agy_poff, 0x52800022)  # movz w2, #1
            + shared_r2_caller
            + make_arm_caller(decoy_off, decoy_poff, 0xB24003E2)
            + b"AGY_UNIFIED_LOGIN\0".ljust(0x20, b"\0")
            + b"AGY_CLI_HIDE_LOGO\0"
        )
        fix = struct.pack("<I", manager._ARM64_CLI_DEFAULT_FALSE)
        fix_ret = struct.pack("<I", manager._ARM64_CLI_RET_FALSE)
        expected_edits = ((fn1_off + 12, fix), (fn2_off + 12, fix), (fn3_off + 20, fix_ret))
    funcs = [
        (b"google3/third_party/jetski/cli/env/env.IsOnOrDefault", 0x00, 0x10),
        (b"google3/third_party/jetski/cli/model/model.AuthModel.unifiedOptions", fn1_off, fn2_off),
        (
            b"google3/third_party/jetski/cli/backend/backend.(*ServerBackend).UnifiedAuthPolicy",
            fn2_off,
            decoy_off if arch == "x64" else fn3_off,
        ),
        *(
            []
            if arch == "x64"
            else [(b"google3/third_party/jetski/cli/backend/backend.(*ServerBackend).CommitUnifiedPlan", fn3_off, decoy_off)]
        ),
        (b"google3/third_party/jetski/cli/render/render.Banner", decoy_off, lit_agy_off),
    ]
    return funcs, code, expected_edits


class SignatureAndFormatTests(unittest.TestCase):
    def test_current_signatures_recognize_original_patched_and_reject_invalid(self):
        # Verify PE, ELF, and Mach-O gopclntab resolution for x64 and arm64.
        builders = (
            ("pe", "x64", 0x140001000, lambda f, c: (_minimal_go_pe(f, c, 0x8664), 0x200)),
            ("pe", "arm64", 0x140001000, lambda f, c: (_minimal_go_pe(f, c, 0xAA64), 0x200)),
            ("elf", "x64", 0x100, lambda f, c: (_minimal_go_elf(f, c, 0x3E), 0x100)),
            ("elf", "arm64", 0x100, lambda f, c: (_minimal_go_elf(f, c, 0xB7), 0x100)),
            ("android_elf", "arm64", 0x200, lambda f, c: (_minimal_go_android_elf(f, c), 0x200)),
            ("macho", "x64", 0x200, lambda f, c: (_minimal_go_macho(f, c, 0x01000007), 0x200)),
            ("macho", "arm64", 0x200, lambda f, c: (_minimal_go_macho(f, c, 0x0100000C), 0x200)),
        )
        for fmt, arch, text_va, build in builders:
            cli_funcs, cli_code, cli_rel, cli_fix = _go_cli_fixture(arch)
            val_funcs, val_code, val_rel, val_fix = _go_validator_fixture(arch)
            uni_funcs, uni_code, uni_rel, uni_fix = _go_unified_login_fixture(arch, text_va=text_va)
            cli_uni_funcs, cli_uni_code, cli_uni_edits = _go_cli_unified_login_fixture(arch, text_va=text_va)
            for target_name, multi, funcs, code, rel, expected_fix in (
                ("cli", manager.CLI_GATE, cli_funcs, cli_code, cli_rel, cli_fix),
                ("app", manager.APP_GATE, val_funcs, val_code, val_rel, val_fix),
                ("extension", manager.EXTENSION_GATE, val_funcs, val_code, val_rel, val_fix),
                ("unified_login", manager.UNIFIED_LOGIN_GATE, uni_funcs, uni_code, uni_rel, uni_fix),
            ):
                with self.subTest(fmt=fmt, arch=arch, target=target_name):
                    img, text_off = build(funcs, code)
                    off = text_off + rel
                    state, got_off, spec = multi.resolve(img, ((text_off, text_off + len(code)),), arch=arch)
                    self.assertEqual((state, got_off, spec.fix), ("unpatched", off, expected_fix))
                    patched = img[:off] + spec.fix + img[off + len(spec.fix):]
                    state2, got_off2, spec2 = multi.resolve(patched, ((text_off, text_off + len(code)),), arch=arch)
                    self.assertEqual((state2, got_off2, spec2), ("patched", off, spec))
            with self.subTest(fmt=fmt, arch=arch, target="cli_unified_login"):
                img, text_off = build(cli_uni_funcs, cli_uni_code)
                ranges = ((text_off, text_off + len(cli_uni_code)),)
                exp = tuple((text_off + rel_off, fix) for rel_off, fix in cli_uni_edits)
                state, got_off, spec = manager.CLI_UNIFIED_LOGIN_GATE.resolve(img, ranges, arch=arch)
                self.assertEqual((state, got_off, spec.edits), ("unpatched", exp[0][0], exp))
                # Mixed (1 patched, 1 unpatched) must be rejected as ambiguous.
                mixed = bytearray(img)
                mixed[exp[0][0]:exp[0][0] + len(exp[0][1])] = exp[0][1]
                with self.assertRaises(manager.SignatureAmbiguous):
                    manager.CLI_UNIFIED_LOGIN_GATE.resolve(bytes(mixed), ranges, arch=arch)
                for e_off, e_fix in exp:
                    mixed[e_off:e_off + len(e_fix)] = e_fix
                state2, got_off2, spec2 = manager.CLI_UNIFIED_LOGIN_GATE.resolve(bytes(mixed), ranges, arch=arch)
                self.assertEqual((state2, got_off2, spec2), ("patched", exp[0][0], spec))

        # Verify register, stack-offset, and x64 JCC-alignment NOP resilience
        # (e.g., disp8 [rsp+0x78], agy 1.6.6/1.6.7 `66 90` before `je`, and w3/x0 [sp,#0x80]).
        alt_x64 = bytes.fromhex("80780800740d488b54247848895060") + b"\x90" * 4 + b"\xc3"
        self.assertEqual(manager._scan_validator_x64_code(alt_x64, 0), ("unpatched", 0, b"\xc6\x40\x08\x01\x90\x90"))
        jcc_nop_val = (
            bytes.fromhex("80780800 6690 7447 488b942498000000 48895060")
            + b"\x90" * 0x40
            + b"\xc3"
        )
        jcc_nop_fix = bytes.fromhex("c6400801 6690 9090")
        self.assertEqual(manager._scan_validator_x64_code(jcc_nop_val, 0), ("unpatched", 0, jcc_nop_fix))
        self.assertEqual(
            manager._scan_validator_x64_code(jcc_nop_fix + jcc_nop_val[len(jcc_nop_fix):], 0),
            ("patched", 0, jcc_nop_fix),
        )
        for bad_gap in (b"\x66\x90", b"\x66\x90\x90", b"\x0f\x1f\x40\x00"):
            with self.subTest(bad_val_gap=bad_gap.hex()):
                bad_val = bytes.fromhex("c6400801") + bad_gap + bytes.fromhex("488b942498000000 48895060") + b"\xc3"
                with self.assertRaises(manager.SignatureNotFound):
                    manager._scan_validator_x64_code(bad_val, 0)
        cli_nop = (
            bytes.fromhex("4885c9 7410 80790800 6690 7508 4889c8 e800000000")
            + b"\xc3"
        )
        cli_nop_fix = bytes.fromhex("4885c990")
        self.assertEqual(manager._scan_cli_x64_code(cli_nop, 0, 0x15), ("unpatched", 5, cli_nop_fix))
        self.assertEqual(
            manager._scan_cli_x64_code(cli_nop[:5] + cli_nop_fix + cli_nop[9:], 0, 0x15),
            ("patched", 5, cli_nop_fix),
        )
        alt_arm64 = struct.pack("<IIIII", 0x39402003, 0x36000063, 0xA94813E3, 0xA9061003, 0xD65F03C0)
        self.assertEqual(
            manager._scan_validator_arm64_code(alt_arm64, 0),
            ("unpatched", 0, b"\x23\x00\x80\x52\x03\x20\x00\x39"),
        )

        # Reject mismatched registers, wrong call/branch targets, or missing gopclntab.
        bad_arm64_val = struct.pack("<IIIII", 0x39402064, 0x36000065, 0xA94A17E4, 0xA9061464, 0xD65F03C0)
        with self.assertRaises(manager.SignatureNotFound):
            manager._scan_validator_arm64_code(bad_arm64_val, 0)
        _, cli_x64_code, _, _ = _go_cli_fixture("x64")
        with self.assertRaises(manager.SignatureNotFound):
            manager._scan_cli_x64_code(cli_x64_code[0x20:], 0x20, 0x10)  # wrong IneligibilityFromResult target
        _, cli_arm_code, _, _ = _go_cli_fixture("arm64")
        with self.assertRaises(manager.SignatureNotFound):
            manager._scan_cli_arm64_code(cli_arm_code[0x20:], 0x20, 0x10)
        with self.assertRaises(manager.SignatureNotFound):
            manager.CLI_GATE.resolve(_minimal_pe(code=b"\x90" * 32), arch="x64")

        # Reject unifiedLoginEnabled when env literal or prologue does not match,
        # and distinguish absent symbol (OptionalGateAbsent) from broken symbol (SignatureNotFound).
        for arch, machine in (("x64", 0x8664), ("arm64", 0xAA64)):
            bad_funcs, bad_code, _, _ = _go_unified_login_fixture(
                arch, text_va=0x140001000, env_literal=b"WRONG_ENV_VAR_XYZ"
            )
            bad_img = _minimal_go_pe(bad_funcs, bad_code, machine)
            with self.assertRaises(manager.SignatureNotFound) as ctx:
                manager.UNIFIED_LOGIN_GATE.resolve(bad_img, ((0x200, 0x200 + len(bad_code)),), arch=arch)
            self.assertNotIsInstance(ctx.exception, manager.OptionalGateAbsent)

            val_funcs, val_code, _, _ = _go_validator_fixture(arch)
            old_img = _minimal_go_pe(val_funcs, val_code, machine)
            with self.assertRaises(manager.OptionalGateAbsent):
                manager.UNIFIED_LOGIN_GATE.resolve(old_img, ((0x200, 0x200 + len(val_code)),), arch=arch)
            with self.assertRaises(manager.OptionalGateAbsent):
                manager.CLI_UNIFIED_LOGIN_GATE.resolve(old_img, ((0x200, 0x200 + len(val_code)),), arch=arch)

            bad_cu_funcs, bad_cu_code, _ = _go_cli_unified_login_fixture(arch, text_va=0x140001000, bad_default=True)
            bad_cu_img = _minimal_go_pe(bad_cu_funcs, bad_cu_code, machine)
            with self.assertRaises(manager.SignatureNotFound) as ctx:
                manager.CLI_UNIFIED_LOGIN_GATE.resolve(bad_cu_img, ((0x200, 0x200 + len(bad_cu_code)),), arch=arch)
            self.assertNotIsInstance(ctx.exception, manager.OptionalGateAbsent)

        # Optional unifiedLoginEnabled transaction lifecycle: older build, combined patch,
        # upgrade from primary-only patched build, and safe failure when symbol is unrecognizable.
        with tempfile.TemporaryDirectory() as tmp:
            val_funcs, val_code, _, val_fix = _go_validator_fixture("x64")
            uni_funcs, uni_code, uni_rel, uni_fix = _go_unified_login_fixture("x64", text_va=0x140001000)
            # Older build (no unifiedLoginEnabled symbol) still patches cleanly.
            old_path = os.path.join(tmp, "old_server.exe")
            _write(old_path, _minimal_go_pe(val_funcs, val_code, 0x8664))
            self.assertEqual(manager.gate_status(old_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "unpatched")
            self.assertTrue(manager.gate_patch(old_path, manager.APP_GATE, "App", (manager.UNIFIED_LOGIN_GATE,)))
            self.assertEqual(manager.gate_status(old_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "patched")

            # Combined build: both PersonalAuthValidator.Validate and unifiedLoginEnabled.
            val_pad = len(uni_code) + ((-len(uni_code)) & 0xF)
            combo_code = uni_code.ljust(val_pad, b"\x90") + val_code
            combo_funcs = uni_funcs + [(val_funcs[0][0], val_pad, val_pad + len(val_code))]
            combo_img = _minimal_go_pe(combo_funcs, combo_code, 0x8664)
            combo_path = os.path.join(tmp, "combo_server.exe")
            _write(combo_path, combo_img)
            self.assertEqual(manager.gate_status(combo_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "unpatched")
            self.assertTrue(manager.gate_patch(combo_path, manager.APP_GATE, "App", (manager.UNIFIED_LOGIN_GATE,)))
            self.assertEqual(manager.gate_status(combo_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "patched")
            self.assertTrue(manager.restore_file(combo_path))
            with open(combo_path, "rb") as handle:
                self.assertEqual(handle.read(), combo_img)

            # Upgrade path: primary gate already patched with pristine .agybak -> patches unifiedLoginEnabled only.
            upg_path = os.path.join(tmp, "upgrade_server.exe")
            _write(upg_path + manager.BAK, combo_img)
            val_off = 0x200 + val_pad
            partial_img = combo_img[:val_off] + val_fix + combo_img[val_off + len(val_fix):]
            _write(upg_path, partial_img)
            self.assertEqual(manager.gate_status(upg_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "unpatched")
            self.assertTrue(manager.gate_patch(upg_path, manager.APP_GATE, "App", (manager.UNIFIED_LOGIN_GATE,)))
            self.assertEqual(manager.gate_status(upg_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "patched")
            with open(upg_path + manager.BAK, "rb") as handle:
                self.assertEqual(handle.read(), combo_img)
            with open(upg_path, "rb") as handle:
                final_bytes = handle.read()
            self.assertEqual(final_bytes[0x200 + uni_rel:0x200 + uni_rel + len(uni_fix)], uni_fix)

            # Broken unifiedLoginEnabled symbol present -> refuse to patch safely.
            bad_uni_funcs, bad_uni_code, _, _ = _go_unified_login_fixture(
                "x64", text_va=0x140001000, env_literal=b"WRONG_ENV_VAR_XYZ"
            )
            bad_pad = len(bad_uni_code) + ((-len(bad_uni_code)) & 0xF)
            bad_combo = _minimal_go_pe(
                bad_uni_funcs + [(val_funcs[0][0], bad_pad, bad_pad + len(val_code))],
                bad_uni_code.ljust(bad_pad, b"\x90") + val_code,
                0x8664,
            )
            bad_path = os.path.join(tmp, "bad_combo.exe")
            _write(bad_path, bad_combo)
            self.assertEqual(manager.gate_status(bad_path, manager.APP_GATE, (manager.UNIFIED_LOGIN_GATE,)), "unknown")
            self.assertFalse(manager.gate_patch(bad_path, manager.APP_GATE, "App", (manager.UNIFIED_LOGIN_GATE,)))
            with open(bad_path, "rb") as handle:
                self.assertEqual(handle.read(), bad_combo)

        token = bytes.fromhex("c39400d0 63c83d91 a40380d2 e39306a9 e0230191 e10740b2 e20301aa 4791ac97 e18303a9")
        tgate = manager.DESKTOP_TOKEN_GATE_ARM64
        self.assertEqual(tgate.find(token)[0], "unpatched")
        self.assertEqual(tgate.find(token[:8] + tgate.fix + token[12:])[0], "patched")
        with self.assertRaises(manager.SignatureAmbiguous):
            tgate.find(token + token)

    def test_gate_uniqueness_and_architecture_routing(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        with self.assertRaises(manager.SignatureNotFound):
            gate.find(b"OTHER")
        for data in (b"ORIG--ORIG", b"DONE--DONE", b"ORIG--DONE"):
            with self.subTest(data=data), self.assertRaises(manager.SignatureAmbiguous):
                gate.find(data)
        x64 = manager.Gate(b"X64", b"X64P", b"X64P", arch="x64")
        arm64 = manager.Gate(b"ARM", b"ARMP", b"ARMP", arch="arm64")
        multi = manager.MultiGate(x64, arm64)
        self.assertEqual(multi.resolve(b"X64--ARM", arch="x64"), ("unpatched", 0, x64))
        self.assertEqual(multi.resolve(b"X64--ARM", arch="arm64"), ("unpatched", 5, arm64))
        with self.assertRaises(manager.SignatureAmbiguous):
            multi.resolve(b"X64--ARM")

    def test_executable_ranges_architectures_and_format_diagnostics(self):
        fixtures = (
            (_minimal_pe(), "x64", ((0x200, 0x240),)),
            (_minimal_pe(machine=0xAA64), "arm64", ((0x200, 0x240),)),
            (_minimal_elf(), "x64", ((0x100, 0x120),)),
            (_minimal_elf(machine=0xB7), "arm64", ((0x100, 0x120),)),
            (_minimal_macho(), "x64", ((0x200, 0x220),)),
            (_minimal_macho(cputype=0x0100000C), "arm64", ((0x200, 0x220),)),
            (_minimal_fat_macho(), "x64", ((0x300, 0x320),)),
            (_minimal_fat_macho((0x01000007, 0x0100000C)), None, ((0x300, 0x320), (0x700, 0x720))),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture")
            for payload, arch, ranges in fixtures:
                with self.subTest(arch=arch, magic=payload[:4]):
                    _write(path, payload)
                    self.assertEqual(manager.executable_info(path), (ranges, arch))
            for payload, expected in (
                (b'#!/bin/sh\nexec /usr/lib/antigravity-cli/agy "$@"\n', "script wrapper"),
                (b"plain text file", "unsupported executable format"),
                (b"", "unsupported executable format"),
            ):
                with self.subTest(invalid=expected, magic=payload[:4]):
                    _write(path, payload)
                    with self.assertRaises(ValueError) as cm:
                        manager.executable_info(path)
                    self.assertIn(expected, str(cm.exception))
                    self.assertNotIn("unsupported Mach-O header", str(cm.exception))

    def test_gate_status_scans_only_executable_ranges_for_detected_arch(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        multi = manager.MultiGate(manager.Gate(b"X64", b"X64P", b"X64P", arch="x64"),
                                  manager.Gate(b"ARM", b"ARMP", b"ARMP", arch="arm64"))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture.exe")
            _write(path, _minimal_pe(code=b"safe", data=b"ORIG"))
            self.assertEqual(manager.gate_status(path, gate), "unknown")
            _write(path, _minimal_pe(code=b"ORIG", data=b"ORIG"))
            self.assertEqual(manager.gate_status(path, gate), "unpatched")
            for machine in (0x8664, 0xAA64):
                _write(path, _minimal_pe(code=b"X64--ARM", machine=machine))
                self.assertEqual(manager.gate_status(path, multi), "unpatched")


class CliAndWrapperTests(unittest.TestCase):
    def test_cli_and_extension_discovery_priorities(self):
        for platform in ("posix", "nt"):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as home:
                name = "agy.exe" if platform == "nt" else "agy"
                preferred = os.path.join(home, "path", name)
                older = os.path.join(home, "agy", "bin", name) if platform == "nt" else os.path.join(home, ".local", "bin", name)
                newer = os.path.join(home, "agy-new", name) if platform == "nt" else os.path.join(home, "bin", name)
                ext = os.path.join(home, ".gemini", "bin", name)
                for ts, path in enumerate((preferred, older, newer, ext), start=1):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    _write(path, b"fixture")
                    os.utime(path, (ts, ts))
                existing = {preferred, older, newer, ext}
                for entry, expected in ((preferred, [preferred, newer, older]),
                                        (None, [newer, older]),
                                        (os.path.join(home, "missing", name), [newer, older])):
                    with (self.subTest(entry=entry),
                          mock.patch.object(manager.os, "name", platform),
                          mock.patch.object(manager.os.path, "expanduser", return_value=home),
                          mock.patch.object(manager.os.path, "exists", side_effect=lambda p: p in existing),
                          mock.patch.object(manager, "_roots", return_value=[home]),
                          mock.patch.object(manager.shutil, "which", return_value=entry) as which):
                        self.assertEqual(manager.cli_default_paths(), expected)
                        self.assertEqual(manager.resolve("cli", None), expected[0])
                        self.assertEqual(manager.resolve("cli", older), older)
                        which.reset_mock()
                        self.assertEqual(manager.resolve("extension", None), ext)
                        which.assert_not_called()

        with self.subTest(target="app_linux_remote_server"), tempfile.TemporaryDirectory() as home:
            remote_old = os.path.join(home, ".antigravity-server", "bin", "2.9.0", "language_server")
            remote_rc = os.path.join(home, ".antigravity-server", "bin", "2.43.1-rc.1", "language_server")
            remote_new = os.path.join(home, ".antigravity-server", "bin", "2.43.1", "language_server")
            remote_other = os.path.join(home, ".antigravity-server", "bin", "2.10.0", "language_server")
            # Give older version a newer mtime (e.g., after patching) to verify semver takes priority.
            for ts, path in ((40, remote_old), (30, remote_rc), (20, remote_other), (10, remote_new)):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                _write(path, b"fixture")
                os.utime(path, (ts, ts))
            expected_remote = [remote_new, remote_rc, remote_other, remote_old]
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", "linux"),
                  mock.patch.object(manager.os.path, "expanduser", return_value=home),
                  mock.patch.object(manager, "_posix_find", return_value=[])):
                self.assertEqual(manager.app_default_bins(), expected_remote)
                self.assertEqual(manager.resolve("app", None), remote_new)
                self.assertEqual(manager.resolve("app", remote_old), remote_old)
            native_app = os.path.join(home, "antigravity", "resources", "bin", "language_server")
            os.makedirs(os.path.dirname(native_app), exist_ok=True)
            _write(native_app, b"fixture")
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", "linux"),
                  mock.patch.object(manager.os.path, "expanduser", return_value=home),
                  mock.patch.object(manager, "_posix_find", return_value=[native_app])):
                self.assertEqual(manager.app_default_bins(), [native_app, *expected_remote])
                self.assertEqual(manager.resolve("app", None), native_app)

    def test_shell_wrappers_resolve_safely_and_block_unrecognized(self):
        with (tempfile.TemporaryDirectory(prefix="agy wrap ") as tmp,
              mock.patch.object(manager.subprocess, "run", side_effect=AssertionError("wrapper executed"))):
            # macOS Homebrew wrapper resolution & blocking
            brew_wrapper = os.path.join(tmp, ".homebrew-command-wrappers", "agy")
            brew_bin = os.path.join(tmp, "antigravity")
            brew_outside = os.path.join(tmp, "outside", "antigravity")
            os.makedirs(os.path.dirname(brew_wrapper))
            os.makedirs(os.path.dirname(brew_outside))
            _write(brew_bin, _minimal_macho())
            _write(brew_outside, _minimal_macho())
            brew_entry = os.path.join(tmp, "agy")
            if not _try_symlink(brew_wrapper, brew_entry):
                brew_entry = brew_wrapper
            brew_shell = brew_bin.replace(os.sep, "/")
            with mock.patch.object(manager.sys, "platform", "darwin"):
                for prefix in ('AGY_CLI_DISABLE_AUTO_UPDATE="true" ', ""):
                    src = f'#!/bin/bash\n{prefix}exec "{brew_shell}"  "$@"\n'.encode()
                    _write(brew_wrapper, src)
                    self.assertEqual(manager.resolve("cli", brew_entry), os.path.realpath(brew_bin))
                    with open(brew_wrapper, "rb") as f:
                        self.assertEqual(f.read(), src)
                for bad in (f'exec "{brew_shell}.missing" "$@"', f'exec "{brew_outside.replace(os.sep, "/")}" "$@"',
                            f'exec "{brew_shell}" "$@"; exit 0', 'exec "$(touch sentinel)" "$@"', 'exit 0'):
                    _write(brew_wrapper, f"#!/bin/bash\n{bad}\n".encode())
                    self.assertEqual(manager.resolve("cli", brew_wrapper), brew_wrapper)
                    self.assertEqual(manager.gate_status(brew_wrapper, manager.CLI_GATE),
                                     manager.HOMEBREW_WRAPPER_STATUS)

            # Linux distro shell wrapper (CachyOS-style) resolution, patch/restore & blocking
            lin_wrapper = os.path.join(tmp, "usr_bin", "agy")
            lin_bin = os.path.join(tmp, "usr_lib", "antigravity-cli", "agy")
            lin_script = os.path.join(tmp, "usr_lib", "other.sh")
            os.makedirs(os.path.dirname(lin_wrapper))
            os.makedirs(os.path.dirname(lin_bin))
            cli_funcs, cli_code, _, _ = _go_cli_fixture("x64")
            orig_elf = _minimal_go_elf(cli_funcs, cli_code, machine=0x3E)
            _write(lin_bin, orig_elf)
            _write(lin_script, b"#!/bin/sh\nexit 0\n")
            lin_shell = lin_bin.replace(os.sep, "/")
            lin_cli = dict(manager.SPEC["cli"], find=lambda: [lin_wrapper])
            cli_state = lambda: (p := manager.resolve("cli", None), manager._status_of("cli", p))
            with mock.patch.object(manager.sys, "platform", "linux"):
                for script in (
                    f'#!/bin/sh\nexport AGY_CLI_DISABLE_AUTO_UPDATE=1\nexec "{lin_shell}" "$@"\n',
                    f'#!/bin/bash\n# launcher\nAGY_CLI_DISABLE_AUTO_UPDATE="true" exec "{lin_shell}" "$@"\n',
                ):
                    src = script.encode()
                    _write(lin_wrapper, src)
                    with mock.patch.dict(manager.SPEC, {"cli": lin_cli}), contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(cli_state(), (os.path.realpath(lin_bin), "unpatched"))
                        self.assertEqual(manager.run("patch", ["cli"], {}), 0)
                        self.assertEqual(cli_state(), (os.path.realpath(lin_bin), "patched"))
                        self.assertEqual(manager.run("restore", ["cli"], {}), 0)
                        self.assertEqual(cli_state(), (os.path.realpath(lin_bin), "unpatched"))
                    with open(lin_wrapper, "rb") as f:
                        self.assertEqual(f.read(), src)
                    with open(lin_bin, "rb") as f:
                        self.assertEqual(f.read(), orig_elf)
                for bad in (f'exec "{lin_shell}.missing" "$@"', f'exec "{lin_script.replace(os.sep, "/")}" "$@"',
                            f'exec "{brew_shell}" "$@"', f'exec "{lin_shell}" "$@"\nexit 0',
                            'export X=$(id)\nexec "' + lin_shell + '" "$@"', 'exec "$AGY_BINARY" "$@"', 'exit 0'):
                    _write(lin_wrapper, f"#!/bin/sh\n{bad}\n".encode())
                    self.assertEqual(manager.resolve("cli", lin_wrapper), lin_wrapper)
                    self.assertEqual(manager.gate_status(lin_wrapper, manager.CLI_GATE),
                                     manager.SHELL_WRAPPER_STATUS)

            # Both platforms block read-only unrecognized wrappers before write probe, backup, or signing
            cases = (
                ("darwin", brew_wrapper, brew_entry, manager.HOMEBREW_WRAPPER_STATUS, "is a Homebrew command wrapper"),
                ("linux", lin_wrapper, lin_wrapper, manager.SHELL_WRAPPER_STATUS, "is a shell wrapper script"),
            )
            for plat, wrapper, entry, status_text, warning_text in cases:
                with self.subTest(blocked_platform=plat):
                    original = b"#!/bin/sh\nexit 0\n"
                    _write(wrapper, original)
                    os.chmod(wrapper, 0o555)
                    try:
                        cli = dict(manager.SPEC["cli"], find=lambda e=entry: [e])
                        with (mock.patch.object(manager.sys, "platform", plat),
                              mock.patch.dict(manager.SPEC, {"cli": cli}),
                              mock.patch.object(manager, "is_locked") as probe,
                              mock.patch.object(manager, "make_backup") as backup,
                              mock.patch.object(manager, "_mac_sign_transaction") as sign,
                              contextlib.redirect_stdout(io.StringIO()) as out):
                            self.assertEqual(cli_state(), (entry, status_text))
                            self.assertEqual(manager.run("status", ["cli"], {}), 0)
                            self.assertEqual(manager.run("patch", ["cli"], {}), 1)
                        self.assertIn(f"status: {status_text}", out.getvalue())
                        self.assertIn(warning_text, out.getvalue())
                        probe.assert_not_called(); backup.assert_not_called(); sign.assert_not_called()
                        with open(wrapper, "rb") as f:
                            self.assertEqual(f.read(), original)
                    finally:
                        os.chmod(wrapper, 0o644)


class TransactionAndBackupTests(unittest.TestCase):
    @staticmethod
    def _shared_binary(arch="x64"):
        cli_funcs, cli_code, _, _ = _go_cli_fixture(arch)
        val_funcs, val_code, _, _ = _go_validator_fixture(arch)
        pad = (len(cli_code) + 0x1F) & ~0x1F
        val_base = pad
        code = cli_code.ljust(val_base, b"\x90" if arch == "x64" else b"\x00") + val_code
        funcs = list(cli_funcs) + [(n, s + val_base, e + val_base) for n, s, e in val_funcs]
        if arch == "arm64":
            return bytearray(_minimal_go_macho(funcs, code, cputype=0x0100000C))
        return bytearray(_minimal_go_pe(funcs, code, machine=0x8664))

    def test_binary_and_ide_patch_verify_rollback_and_restore(self):
        gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
        status = lambda p: manager.gate_status(p, gate)
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "fixture.exe")
            original = _minimal_pe(code=b"ORIG")
            _write(path, original)
            self.assertTrue(manager.gate_patch(path, gate, "Fixture"))
            self.assertEqual(status(path), "patched")
            self.assertTrue(manager.gate_patch(path, gate, "Fixture"))
            self.assertTrue(manager.restore_file(path, status))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original)

            # Restore refuses unrecognized backup
            live = _minimal_pe(code=b"DONE")
            _write(path, live)
            _write(path + manager.BAK, _minimal_pe(code=b"OTHER"))
            self.assertFalse(manager.restore_file(path, status))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), live)

            # Failed post-write verification rolls back on every platform (without mmap on darwin)
            bad_gate = manager.Gate(b"ORIG", b"DONE", b"FAIL")
            for plat in ("win32", "linux", "darwin"):
                mapping = (mock.patch.object(manager.mmap, "mmap", side_effect=AssertionError("unsafe mmap"))
                           if plat == "darwin" else contextlib.nullcontext())
                with self.subTest(rollback=plat), mock.patch.object(manager.sys, "platform", plat), mapping:
                    p2 = os.path.join(tmp, f"rb_{plat}.exe")
                    _write(p2, original)
                    self.assertFalse(manager.gate_patch(p2, bad_gate, "Fixture"))
                    with open(p2, "rb") as f:
                        self.assertEqual(f.read(), original)

            # IDE patch, idempotency, restore, and ambiguity checks
            ide_src = b"before;resetIsTierGCPTos(),this.account.isGoogleInternal;after"
            ide_path = os.path.join(tmp, "main.js")
            _write(ide_path, ide_src)
            with mock.patch.object(manager, "_ide_cache_dirs", return_value=[]):
                self.assertTrue(manager.ide_patch(ide_path))
                self.assertEqual(manager.ide_status(ide_path), "patched")
                self.assertTrue(manager.ide_patch(ide_path))
                self.assertTrue(manager.restore_file(ide_path, manager.ide_status))
            with open(ide_path, "rb") as f:
                self.assertEqual(f.read(), ide_src)
            orig_ide = b"resetIsTierGCPTos(),this.a.isGoogleInternal"
            for bad_ide in (orig_ide + b";" + orig_ide, orig_ide + b";" + manager.IDE_DONE):
                with self.assertRaises(manager.SignatureAmbiguous):
                    manager._ide_gate_state(bad_ide)

    def test_shared_cli_extension_pristine_backup_lifecycle(self):
        for arch in ("x64", "arm64"):
            for order in (("cli", "extension"), ("extension", "cli")):
                with (self.subTest(arch=arch, order=order), tempfile.TemporaryDirectory() as tmp,
                      contextlib.redirect_stdout(io.StringIO()) as out):
                    path = os.path.join(tmp, "agy.exe")
                    original = self._shared_binary(arch)
                    _write(path, original)
                    args = ["--path-cli", path, "--path-extension", path]
                    self.assertEqual(manager.main(["patch", *order, *args]), 0)
                    output = out.getvalue()
                    self.assertIn(f"eligibility screen off ({arch})", output)
                    self.assertIn(f"hasValidAuth=true ({arch})", output)
                    self.assertIn("backup -> agy.exe.agybak", output)
                    self.assertIn("backup ok -> agy.exe.agybak", output)
                    for target in order:
                        self.assertEqual(manager.SPEC[target]["status"](path), "patched")
                    with open(path + manager.BAK, "rb") as f:
                        self.assertEqual(f.read(), original)
                    self.assertEqual(manager.main(["restore", order[0], *args]), 0)
                    for target in order:
                        self.assertEqual(manager.SPEC[target]["status"](path), "unpatched")
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), original)

        # Updated unpatched binary refreshes stale backup even with identical size/mtime
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
            path = os.path.join(tmp, "agy.exe")
            original = self._shared_binary("x64")
            updated = original[:-1] + b"X"
            _write(path + manager.BAK, original)
            _write(path, updated)
            for fn in (path, path + manager.BAK):
                os.utime(fn, (1_000_000_000, 1_000_000_000))
            self.assertEqual(manager.run("patch", ["extension"], {"extension": path}), 0)
            self.assertIn("backup refreshed -> agy.exe.agybak", out.getvalue())
            with open(path + manager.BAK, "rb") as f:
                self.assertEqual(f.read(), updated)

            # Failed second gate rolls back to first-gate state and preserves pristine backup
            orig_scanner = manager.CLI_GATE_X64.scanner
            def bad_scanner(data, pcln, ranges):
                st, off, _ = orig_scanner(data, pcln, ranges)
                return st, off, b"\x90\x90\x90\x90"
            with mock.patch.object(manager.CLI_GATE_X64, "scanner", side_effect=bad_scanner):
                with open(path, "rb") as f:
                    after_ext = f.read()
                self.assertEqual(manager.run("patch", ["cli"], {"cli": path}), 1)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), after_ext)
                with open(path + manager.BAK, "rb") as f:
                    self.assertEqual(f.read(), updated)

    def test_macos_resigned_shared_binary_requires_exact_reproduction(self):
        original = bytes(self._shared_binary("arm64")) + b"vendor signature"
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              contextlib.redirect_stdout(io.StringIO())):
            path = os.path.join(tmp, "agy")
            _write(path, original)
            self.assertTrue(manager.gate_patch(path, manager.CLI_GATE, "CLI"))
            with open(path, "rb") as f:
                modified = f.read()
            bak = path + manager.BAK
            for signature in (b"adhoc", b"A" * len(b"vendor signature")):
                def sign(candidate):
                    self.assertNotIn(candidate, (path, bak))
                    with open(candidate, "rb") as f:
                        self.assertEqual(f.read(), modified)
                    _write(candidate, signed)

                signed = modified[:-len(b"vendor signature")] + signature
                _write(path, signed)
                with (self.subTest(size=len(signed)),
                      mock.patch.object(manager, "_mac_codesign_verify") as verify,
                      mock.patch.object(manager, "_mac_codesign", side_effect=sign)):
                    self.assertEqual(manager.make_backup(path, binary=True), bak)
                    verify.side_effect = OSError("invalid vendor signature")
                    self.assertFalse(manager._binary_backup_matches(path, bak))
                    verify.side_effect = None
                    _write(path, signed[:-1] + b"!")
                    with self.assertRaises(OSError):
                        manager.make_backup(path, binary=True)
                    with open(bak, "rb") as f:
                        self.assertEqual(f.read(), original)

    def test_shared_binary_rejects_invalid_backup_tampered_target_and_bad_arm64(self):
        # Missing, mismatched, or already-patched backup refused on second gate
        for kind in ("missing", "mismatched", "already_patched"):
            with (self.subTest(backup=kind), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy.exe")
                original = self._shared_binary("x64")
                _write(path, original)
                overrides = {"cli": path, "extension": path}
                self.assertEqual(manager.run("patch", ["cli"], overrides), 0)
                if kind == "missing":
                    os.unlink(path + manager.BAK)
                elif kind == "mismatched":
                    with open(path, "r+b") as f:
                        f.seek(-1, os.SEEK_END); f.write(b"X")
                with open(path, "rb") as f:
                    before = f.read()
                if kind == "already_patched":
                    _write(path + manager.BAK, before)
                self.assertEqual(manager.run("patch", ["extension"], overrides), 1)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), before)

        # Target mutated after backup is rejected before write
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = os.path.join(tmp, "agy.exe")
            val_funcs, val_code, _, _ = _go_validator_fixture("x64")
            original = _minimal_go_pe(val_funcs, val_code, machine=0x8664)
            _write(path, original)
            real_backup = manager.make_backup
            def tamper(*args, **kwargs):
                bak = real_backup(*args, **kwargs)
                with open(path, "r+b") as f:
                    f.seek(-1, os.SEEK_END); f.write(b"X")
                return bak
            with mock.patch.object(manager, "make_backup", side_effect=tamper):
                self.assertEqual(manager.run("patch", ["extension"], {"extension": path}), 1)
            with open(path + manager.BAK, "rb") as f:
                self.assertEqual(f.read(), original)

        # Unsupported or ambiguous ARM64 extension refused before write or backup
        val_x64_funcs, val_x64_code, _, _ = _go_validator_fixture("x64")
        val_arm_funcs, val_arm_code, _, val_arm_fix = _go_validator_fixture("arm64")
        patched_arm = val_arm_fix + val_arm_code[len(val_arm_fix):]
        val_sym = val_arm_funcs[0][0]
        bad_arm64_images = (
            _minimal_go_macho(val_x64_funcs, val_x64_code, cputype=0x0100000C),
            _minimal_go_macho([(val_sym, 0, len(val_arm_code) * 2)], val_arm_code * 2, cputype=0x0100000C),
            _minimal_go_macho([(val_sym, 0, len(val_arm_code) * 2)], val_arm_code + patched_arm, cputype=0x0100000C),
        )
        for idx, original in enumerate(bad_arm64_images):
            with (self.subTest(arm64_bad=idx), tempfile.TemporaryDirectory() as tmp,
                  contextlib.redirect_stdout(io.StringIO())):
                path = os.path.join(tmp, "agy")
                _write(path, original)
                self.assertEqual(manager.main(["patch", "extension", "--path-extension", path]), 1)
                self.assertFalse(os.path.exists(path + manager.BAK))
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_write_access_errors_and_macos_app_management_hint(self):
        sharing = PermissionError(errno.EACCES, "sharing violation")
        sharing.winerror = 32
        gate = manager.Gate(rb"ORIG", rb"DONE", b"DONE")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "language_server")
            original = _minimal_pe(code=b"ORIG")
            _write(path, original)
            for err, msg, in_use in (
                (PermissionError(errno.EACCES, "Permission denied"), "permission denied", False),
                (OSError(errno.ETXTBSY, "Text file busy"), "is in use", True),
                (OSError(errno.EROFS, "Read-only file system"), "cannot open", False),
                (sharing, "is in use", True),
            ):
                with (self.subTest(err=msg), contextlib.redirect_stdout(io.StringIO()) as out,
                      mock.patch("builtins.open", side_effect=err),
                      mock.patch.object(manager, "make_backup") as backup):
                    self.assertFalse(manager.gate_patch(path, gate, "App"))
                backup.assert_not_called()
                self.assertIn(msg, out.getvalue())
                self.assertEqual("close App" in out.getvalue(), in_use)

        with (mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.os, "geteuid", return_value=0, create=True),
              mock.patch.object(manager, "_mac_app_bundle", return_value="/Applications/Fixture.app"),
              mock.patch("builtins.open", side_effect=PermissionError(errno.EPERM, "Operation not permitted")),
              mock.patch.object(manager.tempfile, "mkstemp", side_effect=PermissionError(errno.EPERM, "dir denied")),
              mock.patch.object(manager, "make_backup") as backup,
              contextlib.redirect_stdout(io.StringIO()) as out):
            self.assertFalse(manager.gate_patch("/Applications/Fixture.app/Contents/MacOS/fixture", gate, "Fixture"))
        backup.assert_not_called()
        self.assertIn("Privacy & Security > App Management", out.getvalue())
        self.assertIn("sudo does not grant", out.getvalue())

    def test_macos_signed_inode_replacement_and_failure_preservation(self):
        gate = manager.Gate(rb"ORIG", rb"DONE", b"DONE", arch="arm64")
        status = lambda p: manager.gate_status(p, gate)
        real_open = open
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager.mmap, "mmap", side_effect=AssertionError("unsafe mmap")),
              contextlib.redirect_stdout(io.StringIO())):
            path = os.path.realpath(os.path.join(tmp, "language_server"))
            original = _minimal_macho(0x0100000C, code=b"ORIG")
            _write(path, original)
            os.chmod(path, 0o755)
            link = os.path.join(tmp, "linked-server")
            linked = _try_symlink(path, link)
            target = link if linked else path

            def deny_write(fn, mode="r", *args, **kwargs):
                if os.path.realpath(fn) == path and any(c in mode for c in "+wa"):
                    raise PermissionError(errno.EPERM, "Operation not permitted", path)
                return real_open(fn, mode, *args, **kwargs)

            inode = os.stat(path).st_ino
            with mock.patch("builtins.open", side_effect=deny_write):
                self.assertTrue(manager.gate_patch(target, gate, "Fixture"))
                self.assertEqual(status(target), "patched")
                self.assertNotEqual(os.stat(path).st_ino, inode)
                self.assertTrue(manager.restore_file(target, status))
                self.assertEqual(status(target), "unpatched")
            if linked:
                self.assertTrue(os.path.islink(link))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), original)

            # Staging/replace failure preserves original inode and leaves no temp files
            inode2 = os.stat(path).st_ino
            with mock.patch.object(manager.os, "replace", side_effect=PermissionError(errno.EPERM, "denied")):
                self.assertFalse(manager.gate_patch(path, gate, "Fixture"))
            self.assertEqual(os.stat(path).st_ino, inode2)
            self.assertFalse(any(n.startswith(".agy-write-") for n in os.listdir(tmp)))


class MacCodeSigningTests(unittest.TestCase):
    def test_electron_library_validation_guard_and_opt_in_rollback(self):
        # Preflight failures leave app completely untouched
        for failure in ("conflict", "entitlements", "flags", "team", "read"):
            with self.subTest(preflight=failure), tempfile.TemporaryDirectory() as tmp:
                app, main, signature, _, main_js = _mac_app(tmp, electron=True)
                _write(main_js, b"resetIsTierGCPTos(),this.account.isGoogleInternal")
                originals = {p: manager._mac_entry_digest(p) for p in (main, signature, main_js)}

                def cmd(args, check=True, fail=failure):
                    if fail == "read":
                        raise OSError("read failure")
                    if "--entitlements" in args:
                        xml = "<plist>" if fail == "entitlements" else plistlib.dumps({}).decode()
                        return manager.subprocess.CompletedProcess(args, 0, xml, "")
                    details = "" if fail == "team" else "TeamIdentifier=GOOGLE\n"
                    if fail != "flags":
                        details += "CodeDirectory flags=0x10000(runtime)\n"
                    return manager.subprocess.CompletedProcess(args, 0, "", details)

                with (mock.patch.object(manager, "_mac_command", side_effect=cmd),
                      mock.patch.object(manager, "_mac_sign_transaction") as sign,
                      contextlib.redirect_stdout(io.StringIO()) as out):
                    self.assertEqual(manager._mac_run_patch(["ide"], {"ide": main_js}), 1)
                sign.assert_not_called()
                for p, digest in originals.items():
                    self.assertEqual(manager._mac_entry_digest(p), digest)
                if failure == "conflict":
                    self.assertIn("--macos-disable-library-validation", out.getvalue())

        # Opt-in signing preserves entitlements, never uses --deep, restores, and rolls back on failure
        for failure in (None, "sign", "verify", "entitlements"):
            with self.subTest(opt_in=failure), tempfile.TemporaryDirectory() as tmp:
                app, main, signature, _, main_js = _mac_app(tmp, electron=True)
                _write(main_js, b"resetIsTierGCPTos(),this.account.isGoogleInternal")
                originals = {p: manager._mac_entry_digest(p) for p in (main, signature, main_js)}
                orig_ent = {"com.apple.security.cs.allow-jit": True}
                expected_ent = {**orig_ent, manager.MAC_DISABLE_LIBRARY_VALIDATION: True}

                def cmd2(args, check=True, fail=failure):
                    with open(main, "rb") as f:
                        signed = f.read() != b"vendor-main-signature"
                    if "--sign" in args:
                        self.assertNotIn("--deep", args)
                        self.assertIn("--preserve-metadata=identifier,flags,runtime", args)
                        with open(args[args.index("--entitlements") + 1], "rb") as f:
                            self.assertEqual(plistlib.load(f), expected_ent)
                        _write(main, b"ad-hoc-main"); _write(signature, b"ad-hoc-sig")
                        if fail == "sign":
                            raise OSError("sign failure")
                    elif "--verify" in args and signed and fail == "verify":
                        raise OSError("verify failure")
                    elif "--entitlements" in args:
                        ent = expected_ent if signed and fail != "entitlements" else orig_ent
                        return manager.subprocess.CompletedProcess(args, 0, plistlib.dumps(ent).decode(), "")
                    details = "CodeDirectory flags=0x10000(runtime)\n"
                    details += "Signature=adhoc\nTeamIdentifier=not set\n" if signed else "TeamIdentifier=GOOGLE\n"
                    return manager.subprocess.CompletedProcess(args, 0, "", details)

                with (mock.patch.object(manager.sys, "platform", "darwin"),
                      mock.patch.object(manager, "_mac_command", side_effect=cmd2),
                      mock.patch.object(manager, "_mac_remove_quarantine"),
                      contextlib.redirect_stdout(io.StringIO())):
                    rc = manager.main(["--macos-disable-library-validation", "--path-ide", main_js, "patch", "ide"])
                    self.assertEqual(rc, 0 if failure is None else 1)
                    if failure is None:
                        self.assertEqual(manager.ide_status(main_js), "patched")
                        self.assertEqual(manager.main(["--path-ide", main_js, "restore", "ide"]), 0)
                for p, digest in originals.items():
                    self.assertEqual(manager._mac_entry_digest(p), digest)

    def test_macos_signing_order_restore_and_failure_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            tmp = os.path.realpath(tmp)
            app, main, signature, language_server, main_js = _mac_app(tmp)
            agy = os.path.join(tmp, "agy")
            ext = os.path.join(tmp, "hub-agy")
            _write(agy, _minimal_macho(code=b"ORIG"))
            _write(ext, _minimal_macho())

            # Inside-out order: binaries first, shared bundle once
            calls = []
            with mock.patch.object(manager, "_mac_codesign", side_effect=lambda p, bundle=False: calls.append((p, bundle))):
                manager._mac_sign_transaction({"cli": agy, "app": language_server, "ide": main_js, "extension": ext})
            self.assertEqual(calls, [(agy, False), (language_server, False), (ext, False), (app, True)])

            # Signing failure restores every modified signature file
            def fail_bundle(path, bundle=False):
                if bundle:
                    _write(main, b"bad-main"); _write(signature, b"bad-sig")
                    raise OSError("sign failure")
                _write(path, b"bad-bin")
            with mock.patch.object(manager, "_mac_codesign", side_effect=fail_bundle), self.assertRaises(OSError):
                manager._mac_sign_transaction({"app": language_server})
            with open(main, "rb") as f:
                self.assertEqual(f.read(), b"vendor-main-signature")
            with open(signature, "rb") as f:
                self.assertEqual(f.read(), b"vendor-resource-envelope")

            # Restore returns persistent vendor bundle signature
            backup = app + manager.MAC_SIGNATURE_BAK
            os.makedirs(backup)
            manager._mac_write_signature_snapshot(app, backup)
            _write(main, b"ad-hoc-main"); _write(signature, b"ad-hoc-sig")
            with mock.patch.object(manager, "_mac_codesign_verify") as verify:
                manager._mac_restore_bundle_signature(app)
            verify.assert_called_once_with(app, bundle=True)
            with open(main, "rb") as f:
                self.assertEqual(f.read(), b"vendor-main-signature")

            # Patch signing failure rolls back newly patched binary gate
            gate = manager.Gate(b"ORIG", b"DONE", b"DONE")
            spec = {"name": "CLI", "find": lambda: [],
                    "status": lambda p: manager.gate_status(p, gate),
                    "patch": lambda p: manager.gate_patch(p, gate, "CLI")}
            orig_agy = _minimal_macho(code=b"ORIG")
            _write(agy, orig_agy)
            with (mock.patch.dict(manager.SPEC, {"cli": spec}),
                  mock.patch.object(manager, "_mac_sign_transaction", side_effect=OSError("sign failed"))):
                self.assertEqual(manager._mac_run_patch(["cli"], {"cli": agy}), 1)
            with open(agy, "rb") as f:
                self.assertEqual(f.read(), orig_agy)

        # macOS flow dispatched only on darwin
        for plat, called in (("linux", False), ("darwin", True)):
            with mock.patch.object(manager.sys, "platform", plat), mock.patch.object(manager, "_mac_run_patch", return_value=0) as mp:
                manager.run("patch", [], {})
                self.assertEqual(mp.called, called)

    def test_macos_quarantine_removal_and_rollback(self):
        attr = "com.apple.quarantine"
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            app, main, _, _, main_js = _mac_app(tmp)
            values = {app: b"root-val", main: b"nested-val"}
            removed = []
            with (mock.patch.object(manager.os, "listxattr", side_effect=lambda p, **k: [attr] if p in values else [], create=True),
                  mock.patch.object(manager.os, "getxattr", side_effect=lambda p, n, **k: values[p], create=True),
                  mock.patch.object(manager.os, "removexattr", side_effect=lambda p, n, **k: removed.append(p), create=True),
                  mock.patch.object(manager.os, "setxattr", create=True)):
                manager._mac_remove_quarantine({"ide": main_js})
            self.assertCountEqual(removed, [app, main])

            # Failure midway restores previously removed attributes
            paths = [os.path.realpath(os.path.join(tmp, n)) for n in ("one", "two")]
            for p in paths:
                _write(p, b"fixture")
            def op(action, path, attribute=None, data=None):
                if action == "list": return [attr]
                if action == "get": return b"\x00\xffval"
                if action == "remove" and path == paths[1]: raise OSError("denied")
            with mock.patch.object(manager, "_mac_xattr", side_effect=op) as xattr, self.assertRaises(OSError):
                manager._mac_remove_quarantine({"cli": paths[0], "app": paths[1]})
            self.assertEqual(xattr.call_args_list[-1], mock.call("set", paths[0], attr, b"\x00\xffval"))


class DesktopProfileTests(unittest.TestCase):
    @staticmethod
    def token_binary():
        # Real ARM64 2.19.1 constructor bytes with ADRP relocated for this minimal fixture.
        code = bytes.fromhex("03000090 63c83d91 a40380d2 e39306a9 e0230191 e10740b2 e20301aa 4791ac97 e18303a9")
        image = bytearray(_minimal_macho(0x0100000C, code=code))
        image.extend(b"\0" * (0x1000 - len(image)))
        struct.pack_into("<QQQQ", image, 32 + 24, 0, len(image), 0, len(image))
        struct.pack_into("<Q", image, 32 + 72 + 40, len(code))
        image[0xf72:0xf72 + 29] = b"jetski-standalone-oauth-token"
        return image

    @classmethod
    def fixture(cls, tmp):
        app, _, _, server, _ = _mac_app(tmp)
        _write(server, cls.token_binary())
        info = os.path.join(app, "Contents", "Info.plist")
        with open(info, "rb") as f:
            plist = plistlib.load(f)
        plist.update(CFBundleShortVersionString="2.19.1", CFBundleIdentifier="com.google.antigravity",
                     CFBundleName="Antigravity")
        with open(info, "wb") as f:
            plistlib.dump(plist, f)
        header = {"files": {"dist": {"files": {}}}}
        scripts = {
            "dist/main.js": "const lock = electron_1.app.requestSingleInstanceLock();",
            "dist/paths.js": "\n".join("path_1.default.join(os_1.default.homedir(), '.gemini', 'fixture');" for _ in range(5)),
            "dist/languageServer.js": "        // Point the LS at the main process' host bridge server.\n"
                                      "        env['AGY_BROWSER_ACTIVE_PORT_FILE'] = (0, paths_1.getActivePortFilePath)();",
            "dist/updater.js": "\n".join(f"function {n}() {{}}" for n in
                ("initAutoUpdater", "checkForUpdates", "quitAndInstall", "applyHostUpdate", "setAutoUpdateChecking")),
        }
        for name in scripts:
            header["files"]["dist"]["files"][name.split("/")[1]] = {"offset": "0", "size": 0}
        archive = os.path.join(app, "Contents", "Resources", "app.asar")
        manager._asar_write(archive, header, b"", scripts)
        return app, server, archive

    def test_profile_create_open_and_storage_isolation(self):
        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign") as sign):
            _, server, archive = self.fixture(tmp)
            with open(archive, "rb") as f:
                orig_asar = f.read()
            self.assertEqual(manager.desktop_profile_create("work", {"app": server}), 0)
            profile = manager._desktop_profile_path("work")
            copied_app = os.path.join(profile, "Antigravity.app")
            with open(os.path.join(copied_app, "Contents", "Info.plist"), "rb") as f:
                plist = plistlib.load(f)
            self.assertEqual(plist["CFBundleIdentifier"], "com.parsa.agy-profile.work")
            header, payload = manager._asar_read(os.path.join(copied_app, "Contents", "Resources", "app.asar"))
            self.assertNotIn("os_1.default.homedir()", manager._asar_content(header, payload, "dist/paths.js"))
            self.assertIn('"--gemini_dir"', manager._asar_content(header, payload, "dist/languageServer.js"))
            sign.assert_called_once()
            with open(archive, "rb") as f:
                self.assertEqual(f.read(), orig_asar)

            with mock.patch.object(manager.subprocess, "Popen") as launch:
                launch.return_value.wait.return_value = 0
                self.assertEqual(manager.desktop_profile_open("work"), 0)
                self.assertEqual(
                    os.path.realpath(launch.call_args.args[0][0]),
                    os.path.realpath(manager._mac_bundle_main(copied_app)),
                )
                self.assertEqual(launch.call_args.kwargs["umask"], 0o077)
                # Legacy un-namespaced profile is refused before launching
                _write(os.path.join(copied_app, "Contents", "Resources", "bin", "language_server"), self.token_binary())
                launch.reset_mock()
                with self.assertRaisesRegex(ValueError, "repair"):
                    manager.desktop_profile_open("work")
                launch.assert_not_called()

    def test_profile_validation_and_safety_guards(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles"))):
            # Invalid names and symlink escapes
            for bad_name in ("../escape", "", "Work", "/abs", "has space", "a" * 49):
                with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
                    manager._desktop_profile_path(bad_name)
            os.makedirs(manager._desktop_profiles_root())
            if _try_symlink(tmp, os.path.join(manager._desktop_profiles_root(), "work"), target_is_directory=True):
                with self.assertRaises(ValueError):
                    manager._desktop_profile_path("work")

        with (tempfile.TemporaryDirectory() as tmp,
              contextlib.redirect_stdout(io.StringIO()),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles"))):
            _, server, archive = self.fixture(tmp)
            # Failed signing never publishes profile
            with mock.patch.object(manager, "_desktop_profile_sign", side_effect=OSError("sign failed")):
                with self.assertRaises(OSError):
                    manager.desktop_profile_create("work", {"app": server})
            self.assertEqual(os.listdir(manager._desktop_profiles_root()), [])

            # Corrupted or unsupported ASAR rejected before copying
            header, payload = manager._asar_read(archive)
            damaged = bytearray(payload); damaged[0] ^= 1
            with self.assertRaises(ValueError):
                manager._asar_content(header, damaged, "dist/main.js")
            manager._asar_write(archive, header, payload, {"dist/main.js": "unsupported"})
            with mock.patch.object(manager.shutil, "copytree") as copy, self.assertRaises(ValueError):
                manager.desktop_profile_create("work", {"app": server})
            copy.assert_not_called()

        # Root refused
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(manager.os, "geteuid", return_value=0, create=True):
            self.assertEqual(manager.run_desktop_accounts(["list"]), 2)

    def test_profile_credential_namespacing_and_safe_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "server")
            _write(path, self.token_binary())
            profile = os.path.join(tmp, "work")
            manager._desktop_namespace_credentials(path, profile)
            manager._desktop_namespace_credentials(path, profile, check_only=True)
            with open(path, "rb") as f:
                self.assertEqual(f.read()[0xf72:0xf72 + 29], manager._desktop_token_name(profile) + b"\0")
            with self.assertRaises(ValueError):
                manager._desktop_namespace_credentials(path, os.path.join(tmp, "other"), check_only=True)

            for change in ("missing", "duplicate", "wrong_literal", "nonexecutable"):
                with self.subTest(change=change):
                    data = self.token_binary()
                    if change == "missing": data[0x200] = 0
                    elif change == "duplicate":
                        data[0x224:0x248] = data[0x200:0x224]
                        struct.pack_into("<Q", data, 32 + 72 + 40, 72)
                    elif change == "wrong_literal": data[0xf72] = 0
                    else: struct.pack_into("<Q", data, 32 + 72 + 40, 0)
                    p2 = os.path.join(tmp, f"bad_{change}")
                    _write(p2, data)
                    with self.assertRaises((ValueError, manager.SignatureNotFound, manager.SignatureAmbiguous)):
                        manager._desktop_namespace_credentials(p2, tmp)
                    with open(p2, "rb") as f:
                        self.assertEqual(f.read(), data)

    def test_profile_repair_and_restore_rollback(self):
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.object(manager, "_desktop_profiles_root", return_value=os.path.join(tmp, "profiles")),
              mock.patch.object(manager, "_desktop_profile_sign"),
              mock.patch.object(manager, "_mac_prepare_signature_backup"),
              contextlib.redirect_stdout(io.StringIO())):
            _, server, _ = self.fixture(tmp)
            val_funcs, val_code, _, val_fix = _go_validator_fixture("arm64")
            token_code = bytes.fromhex("03000090 63c83d91 a40380d2 e39306a9 e0230191 e10740b2 e20301aa 4791ac97 e18303a9")
            combined_code = token_code.ljust(0x40, b"\x00") + val_code
            val_off_in_text = 0x40
            funcs = [(val_funcs[0][0], val_off_in_text, val_off_in_text + len(val_code))]
            original = bytearray(_minimal_go_macho(funcs, combined_code, cputype=0x0100000C))
            if len(original) < 0x1000:
                original.extend(b"\0" * (0x1000 - len(original)))
            struct.pack_into("<QQQQ", original, 32 + 24, 0, len(original), 0, len(original))
            original[0xf72:0xf72 + 29] = b"jetski-standalone-oauth-token"
            patched = bytearray(original)
            patched[0x240:0x240 + len(val_fix)] = val_fix
            _write(server, patched)
            _write(server + manager.BAK, original)
            self.assertEqual(manager.desktop_profile_create("work", {"app": server}), 0)

            profile = manager._desktop_profile_path("work")
            copied = os.path.join(profile, "Antigravity.app", "Contents", "Resources", "bin", "language_server")
            with open(copied, "rb") as f:
                before = f.read()

            # Restore signing failure rolls back binary; retry succeeds & keeps credential isolation
            with mock.patch.object(manager, "_mac_sign_transaction", side_effect=OSError("sign failed")):
                self.assertEqual(manager.run("restore", ["app"], {"app": copied}), 1)
            with open(copied, "rb") as f:
                self.assertEqual(f.read(), before)
            with (mock.patch.object(manager, "_mac_sign_transaction") as sign,
                  mock.patch.object(manager, "_mac_restore_bundle_signature") as vendor_restore):
                self.assertEqual(manager.run("restore", ["app"], {"app": copied}), 0)
                sign.assert_called_once_with({"app": copied})
                vendor_restore.assert_not_called()
            self.assertEqual(manager.gate_status(copied, manager.APP_GATE), "unpatched")
            manager._desktop_namespace_credentials(copied, profile, check_only=True)

            # Unsafe external backup is refused on restore
            _write(copied + manager.BAK, original)
            self.assertFalse(manager.restore_file(copied))

            # Repair preserves user-data, namespaces backup, and rolls back on sign failure
            data = os.path.join(profile, "user-data"); os.makedirs(data, exist_ok=True)
            marker = os.path.join(data, "history"); _write(marker, b"private-history")
            with (mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")),
                  mock.patch.object(manager, "_desktop_profile_sign", side_effect=OSError("sign failed"))):
                with self.assertRaises(OSError):
                    manager.desktop_profile_repair("work")
            with open(marker, "rb") as f:
                self.assertEqual(f.read(), b"private-history")
            with mock.patch.object(manager.subprocess, "run", return_value=mock.Mock(stdout="")):
                self.assertEqual(manager.desktop_profile_repair("work"), 0)
            manager._desktop_namespace_credentials(copied + manager.BAK, profile, check_only=True)


class AccountAndUsageTests(unittest.TestCase):
    @staticmethod
    def _bundle(extra=None, **fields):
        token = {"access_token": "fixture-access", "refresh_token": "fixture-refresh",
                 "expiry": "2030-01-01T00:00:00Z"}
        token.update(fields)
        payload = {"token": token}
        if extra:
            payload.update(extra)
        return {"cred": base64.b64encode(json.dumps(payload).encode()).decode()}

    @staticmethod
    def _jwt(claims):
        head = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
        body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        return f"{head}.{body}.sig"

    @staticmethod
    def _ide_oauth(*payloads):
        encoded = [base64.urlsafe_b64encode(p).rstrip(b"=") for p in payloads]
        return base64.b64encode(b"\x00" + b"\x00".join(encoded) + b"\x00").decode()

    @staticmethod
    def _aicode_summary():
        return {"quotaSummary": {"groups": [
            {"displayName": "Gemini Models", "buckets": [
                {"bucketId": "gemini-weekly", "refreshWindowLabel": "weekly", "remainingFraction": .9, "resetTime": "2026-10-08T20:42:48Z"},
                {"bucketId": "gemini-5h", "refreshWindowLabel": "5h", "remainingFraction": .75, "resetTime": "2026-10-05T14:39:31Z"}]},
            {"displayName": "Claude and GPT models", "buckets": [
                {"bucketId": "3p-weekly", "refreshWindowLabel": "weekly", "remainingFraction": 1, "resetTime": "2026-10-12T10:54:57Z"},
                {"bucketId": "3p-5h", "refreshWindowLabel": "5h", "remainingFraction": 0, "resetTime": "2026-10-05T15:54:57Z"}]}]}}

    @staticmethod
    def _summary():
        return {"groups": [
            {"displayName": "Gemini Models", "buckets": [
                {"bucketId": "g-w", "window": "weekly", "remainingFraction": .9, "resetTime": "2026-10-08T20:42:48Z"},
                {"bucketId": "g-5", "window": "5h", "remainingFraction": .75, "resetTime": "2026-10-05T14:39:31Z"}]},
            {"displayName": "3P", "buckets": [
                {"bucketId": "3-w", "window": "weekly", "remainingFraction": 1, "resetTime": "2026-10-12T10:54:57Z"},
                {"bucketId": "3-5", "window": "5h", "remainingFraction": 0, "resetTime": "2026-10-05T15:54:57Z"}]}]}

    @staticmethod
    def _login_callback(result, events=None):
        class FakeCallback:
            redirect_uri = "http://127.0.0.1:41769/auth/callback"

            def __init__(self, port, state):
                type(self).state = state

            def start(self):
                if events is not None:
                    events.append("start")

            def wait(self, timeout, cancel=None):
                if cancel is not None and cancel.is_set():
                    return None, None
                return result

            def close(self):
                if events is not None:
                    events.append("close")

        return FakeCallback

    @staticmethod
    def _login_post(grant):
        def fake_post(url, data, token=None):
            form = urllib.parse.parse_qs(data.decode())
            if ((form["grant_type"], form["code"], form["client_id"]) != (["authorization_code"], ["4/fixture-code"], [manager._USAGE_OAUTH_ID])
                    or "code_verifier" not in form):
                raise AssertionError("unexpected token request")
            if isinstance(grant, Exception):
                raise grant
            return grant

        return fake_post

    def test_account_reads_and_ide_refresh_token(self):
        bundles = {"first": self._bundle(refresh_token="one"), "second": self._bundle(refresh_token="two")}
        live = json.dumps({"token": {"refresh_token": "one"}}).encode()
        with (mock.patch.object(manager, "profile_names", return_value=list(bundles)),
              mock.patch.object(manager, "profile_load", side_effect=lambda _, n: bundles[n]) as load,
              mock.patch.object(manager, "cred_read", return_value=live),
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(manager.acct_list("cli-app"), 0)
        self.assertEqual(load.call_count, 2)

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

        self.assertEqual(manager._ide_refresh_token(self._ide_oauth(b"w:1//fixture-refresh-token_123\xff")),
                         "1//fixture-refresh-token_123")
        self.assertIsNone(manager._ide_refresh_token(
            self._ide_oauth(b"a:1//fixture-refresh-token_one\xff", b"b:1//fixture-refresh-token_two\xff")))

        saved_jwt = self._bundle({"id_token": self._jwt({"email": "User@Example.com", "email_verified": True})},
                                 refresh_token="old-rt")
        saved_dup = self._bundle({"id_token_email": "user@example.com"}, refresh_token="dup-rt")
        saved_unverified = self._bundle({"id_token": self._jwt({"email": "user@example.com", "email_verified": False})},
                                        refresh_token="unv-rt")
        saved_bad_jwt = self._bundle({"id_token": "not-a-jwt"}, refresh_token="bad-rt")
        live_rotated = base64.b64decode(
            self._bundle({"id_token_email": "user@example.com"}, refresh_token="new-rt")["cred"]
        )
        match_cases = (
            ("rotated token matches unique jwt email", {"personal": saved_jwt}, live_rotated, "personal"),
            ("exact refresh token beats shared email", {"a": saved_jwt, "b": saved_dup},
             base64.b64decode(saved_dup["cred"]), "b"),
            ("ambiguous duplicate email stays unsaved", {"a": saved_jwt, "b": saved_dup}, live_rotated, None),
            ("unverified jwt email rejected", {"unv": saved_unverified}, live_rotated, None),
            ("malformed jwt rejected", {"bad": saved_bad_jwt}, live_rotated, None),
        )
        for case, profiles, raw_live, expected in match_cases:
            with self.subTest(case=case), mock.patch.object(manager, "cred_read", return_value=raw_live):
                self.assertEqual(manager.current_account("cli-app", profiles), expected)

    def test_cli_app_unified_credential_slots(self):
        legacy_raw = base64.b64decode(self._bundle(refresh_token="legacy-rt")["cred"])
        unified_raw = base64.b64decode(self._bundle(refresh_token="unified-rt")["cred"])
        with tempfile.TemporaryDirectory() as tmp:
            flag = os.path.join(tmp, "antigravity-unified-session")
            store: dict[str, tuple[bytes, str]] = {}

            def fake_read(target):
                entry = store.get(target)
                return entry[0] if entry else None

            def fake_write(target, blob, user):
                store[target] = (blob, user)

            def fake_delete(target):
                return store.pop(target, None) is not None

            with (mock.patch.object(manager, "_unified_session_flag_path", return_value=flag),
                  mock.patch.object(manager, "cred_read", side_effect=fake_read),
                  mock.patch.object(manager, "cred_write", side_effect=fake_write),
                  mock.patch.object(manager, "cred_delete", side_effect=fake_delete),
                  mock.patch.object(manager, "_accounts_busy", return_value=[]),
                  mock.patch.object(manager, "current_account", return_value=None),
                  contextlib.redirect_stdout(io.StringIO())):
                # Only unified credential exists (even if marker absent) -> snapshot finds it.
                store[manager.CRED_UNIFIED_TARGET] = (unified_raw, manager.CRED_UNIFIED_USER)
                snap_unified = manager._snapshot("cli-app")
                self.assertEqual(snap_unified.get("cred_target"), manager.CRED_UNIFIED_TARGET)
                self.assertEqual(base64.b64decode(snap_unified["cred"]), unified_raw)

                # Both slots exist -> marker selects active slot (mirroring slottedTokenStorage).
                store[manager.CRED_TARGET] = (legacy_raw, manager.CRED_USER)
                self.assertEqual(base64.b64decode(manager._snapshot("cli-app")["cred"]), legacy_raw)
                self.assertNotIn("cred_target", manager._snapshot("cli-app"))
                with open(flag, "wb"):
                    pass
                self.assertEqual(base64.b64decode(manager._snapshot("cli-app")["cred"]), unified_raw)

                # Apply legacy bundle (without cred_target, backwards-compatible) -> clears unified + marker.
                legacy_bundle = self._bundle(refresh_token="legacy-rt")
                manager._apply("cli-app", legacy_bundle)
                self.assertEqual(store, {manager.CRED_TARGET: (legacy_raw, manager.CRED_USER)})
                self.assertFalse(os.path.exists(flag))

                # Apply unified bundle -> writes unified slot, creates marker, removes legacy slot.
                manager._apply("cli-app", snap_unified)
                self.assertEqual(store, {manager.CRED_UNIFIED_TARGET: (unified_raw, manager.CRED_UNIFIED_USER)})
                self.assertTrue(os.path.exists(flag))

                # Unknown cred_target in bundle never writes to an arbitrary target.
                manager._apply("cli-app", {**legacy_bundle, "cred_target": "arbitrary:target"})
                self.assertEqual(list(store), [manager.CRED_TARGET])

                # Logout clears both slots and marker.
                store[manager.CRED_UNIFIED_TARGET] = (unified_raw, manager.CRED_UNIFIED_USER)
                with open(flag, "wb"):
                    pass
                self.assertEqual(manager.acct_logout("cli-app"), 0)
                self.assertEqual(store, {})
                self.assertFalse(os.path.exists(flag))

    def test_login_url_callback_and_paste(self):
        verifier, challenge = manager._login_pkce()
        self.assertEqual(challenge, base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode())
        url = manager._login_auth_url("http://127.0.0.1:41769/auth/callback", "state-123", challenge)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.assertEqual(url.split("?")[0], "https://accounts.google.com/o/oauth2/v2/auth")
        self.assertEqual(query["scope"].split(" "), list(manager._LOGIN_SCOPES))
        self.assertEqual([query[name] for name in ("client_id", "redirect_uri", "response_type", "access_type",
                                                   "prompt", "state", "code_challenge", "code_challenge_method")],
                         [manager._USAGE_OAUTH_ID, "http://127.0.0.1:41769/auth/callback", "code", "offline",
                          "consent", "state-123", challenge, "S256"])
        self.assertIn(manager._USAGE_AICODE_SCOPE, manager._LOGIN_SCOPES)

        # A real loopback round trip: other paths and a wrong state are ignored.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def get(base, suffix):
            try:
                with opener.open(base + suffix, timeout=5) as response:
                    return response.status, response.read(), response.headers
            except urllib.error.HTTPError as exc:
                with exc:
                    return exc.code, exc.read(), exc.headers

        for reply, expected in (("error=access_denied", (None, "access_denied")),
                                ("code=4%2Ffixture-code", ("4/fixture-code", None))):
            with self.subTest(reply=reply):
                callback = manager._LoginCallback(0, "state-123")
                callback.start()
                try:
                    base = callback.redirect_uri.rsplit(manager._LOGIN_CALLBACK_PATH, 1)[0]
                    self.assertEqual(get(base, "/favicon.ico")[0], 404)
                    self.assertEqual(get(base, manager._LOGIN_CALLBACK_PATH + "?state=other&code=stolen")[0], 400)
                    self.assertEqual(get(base, manager._LOGIN_CALLBACK_PATH + "?state=state-123")[0], 400)
                    self.assertEqual(callback.wait(0.05), (None, None))
                    status, body, headers = get(base, manager._LOGIN_CALLBACK_PATH + "?state=state-123&" + reply)
                    self.assertEqual(status, 200)
                    self.assertEqual(headers.get("Cache-Control"), "no-store")
                    self.assertEqual(b"Signed in. " in body, expected[0] is not None)
                    self.assertEqual(callback.wait(1), expected)
                finally:
                    callback.close()

        import threading

        cancel = threading.Event()
        callback = manager._LoginCallback(0, "state-cancel")
        callback.start()
        try:
            timer = threading.Timer(0.05, cancel.set)
            timer.start()
            started = time.monotonic()
            self.assertEqual(callback.wait(5, cancel=cancel), (None, None))
            self.assertLess(time.monotonic() - started, 1.0)
            timer.join()
        finally:
            callback.close()

        # Closing a bound listener that was never started must not block.
        manager._LoginCallback(0, "state-unused").close()

        pasted = "http://127.0.0.1:41769/auth/callback?state=state-123&code=4%2Ffixture-code"
        self.assertEqual(manager._login_paste('"' + pasted + '"', "state-123"), ("4/fixture-code", None))
        self.assertEqual(manager._login_paste("/auth/callback?code=4%2Ffixture-code&state=state-123", "state-123"),
                         ("4/fixture-code", None))
        self.assertEqual(manager._login_paste("state=state-123&code=4%2Ffixture-code", "state-123"),
                         ("4/fixture-code", None))
        self.assertEqual(
            manager._login_paste("state=state-123&error=access_denied&code=ignored", "state-123"),
            (None, "access_denied"),
        )
        self.assertEqual(manager._login_paste("4/fixture-code", "state-123"), ("4/fixture-code", None))
        self.assertEqual(manager._login_paste("4%2Ffixture-code", "state-123"), ("4/fixture-code", None))
        self.assertEqual(manager._login_paste("bad%20code", "state-123"), (None, None))
        self.assertEqual(manager._login_paste("http://127.0.0.1:41769/auth/callback", "state-123"), (None, None))
        self.assertEqual(manager._login_paste("/auth/callback", "state-123"), (None, None))
        self.assertEqual(manager._login_paste(pasted, "other-state"), (None, "state_mismatch"))
        self.assertEqual(manager._login_paste("", "state-123"), (None, None))

    def test_login_stores_classic_credential(self):
        grant = {"access_token": "fixture-access-new", "refresh_token": "fixture-refresh-new",
                 "scope": " ".join(manager._LOGIN_SCOPES),
                 "id_token": self._jwt({"email": "Someone@Example.com", "email_verified": True})}
        pasted = "http://127.0.0.1:41769/auth/callback?state={state}&code=4%2Ffixture-code"
        cases = (  # name, replacement, exit code, live logins left untouched
            ("signed in", {}, 0, False),
            ("headless paste", {"callback": (None, None), "paste": pasted, "browser": False}, 0, False),
            ("headless cancelled", {"callback": (None, None), "paste": "", "browser": False,
                                    "expect_text": "login cancelled"}, 1, True),
            ("headless eof", {"callback": (None, None), "browser": False,
                              "expect_text": "login cancelled"}, 1, True),
            ("browser interrupt", {"browser_exc": KeyboardInterrupt, "expect_text": "login cancelled"}, 1, True),
            ("headless invalid paste", {"callback": (None, None), "paste": "http://127.0.0.1:41769/auth/callback",
                                        "browser": False}, 1, True),
            ("access denied", {"callback": (None, "access_denied")}, 1, True),
            ("no callback", {"callback": (None, None)}, 1, True),
            ("exchange rejected", {"grant": manager._UsageHTTPError(400)}, 1, True),
            ("no refresh token", {"grant": {"access_token": "fixture-access-new"}}, 1, True),
            ("missing aicode scope", {"grant": {**grant, "scope": "openid email"}}, 1, True),
            ("apps busy", {"busy": ["App"]}, 1, True),
            ("busy before write", {"busy_seq": [[], ["App"]]}, 1, True),
        )
        for case, replacement, expected, untouched in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                flag = os.path.join(tmp, "antigravity-unified-session")
                store = {manager.CRED_UNIFIED_TARGET: (b"unified", manager.CRED_UNIFIED_USER)}

                def fake_read(target):
                    entry = store.get(target)
                    return entry[0] if entry else None

                def fake_write(target, blob, user):
                    store[target] = (blob, user)

                def fake_delete(target):
                    return store.pop(target, None) is not None

                def fake_input(prompt):
                    if "paste" not in replacement:
                        raise EOFError
                    return replacement["paste"].format(state=fake_callback.state)

                with open(flag, "wb"):
                    pass
                out = io.StringIO()
                events: list[str] = []
                fake_callback = self._login_callback(
                    replacement.get("callback", ("4/fixture-code", None)), events
                )

                def fake_open(_url):
                    events.append("open")
                    if "browser_exc" in replacement:
                        raise replacement["browser_exc"]
                    return True

                busy_patch = (
                    mock.patch.object(manager, "_accounts_busy", side_effect=replacement["busy_seq"])
                    if "busy_seq" in replacement
                    else mock.patch.object(manager, "_accounts_busy", return_value=replacement.get("busy", []))
                )
                with (mock.patch.object(manager, "_login_storage", return_value="credman"),
                      mock.patch.object(manager, "_unified_session_flag_path", return_value=flag),
                      mock.patch.object(manager, "cred_read", side_effect=fake_read),
                      mock.patch.object(manager, "cred_write", side_effect=fake_write),
                      mock.patch.object(manager, "cred_delete", side_effect=fake_delete),
                      busy_patch,
                      mock.patch.object(manager, "current_account", return_value="personal"),
                      mock.patch.object(manager, "_usage_live_bundle", return_value=self._bundle()),
                      mock.patch.object(manager, "_sync_current_profile") as sync,
                      mock.patch.object(manager, "_LoginCallback", fake_callback),
                      mock.patch.object(manager, "_usage_post", self._login_post(replacement.get("grant", grant))),
                      mock.patch("webbrowser.open", side_effect=fake_open) as browser,
                      mock.patch("builtins.input", side_effect=fake_input),
                      mock.patch.object(manager.sys, "stdin", mock.Mock(isatty=lambda: True)),
                      contextlib.redirect_stdout(out)):
                    self.assertEqual(
                        manager.acct_login("cli-app", open_browser=replacement.get("browser", True)),
                        expected,
                    )
                if not replacement.get("busy"):
                    self.assertEqual(events[0], "start")
                    self.assertEqual(events[-1], "close")
                    if replacement.get("browser", True):
                        self.assertEqual(events, ["start", "open", "close"])
                text = out.getvalue()
                if "expect_text" in replacement:
                    self.assertIn(replacement["expect_text"], text)
                if untouched:
                    self.assertEqual(store, {manager.CRED_UNIFIED_TARGET: (b"unified", manager.CRED_UNIFIED_USER)})
                    self.assertTrue(os.path.exists(flag))
                    sync.assert_not_called()
                else:
                    self.assertEqual(browser.call_count, 1 if replacement.get("browser", True) else 0)
                    # Headless with a terminal asks for the paste at once instead of waiting.
                    self.assertEqual("waiting up to" in text, replacement.get("browser", True))
                    sync.assert_called_once_with("cli-app", "personal", "before login")
                    self.assertEqual(list(store), [manager.CRED_TARGET])
                    stored = json.loads(store[manager.CRED_TARGET][0])
                    self.assertEqual((store[manager.CRED_TARGET][1], stored["auth_method"],
                                      stored["id_token_email"], "unified" in stored),
                                     (manager.CRED_USER, "consumer", "someone@example.com", False))
                    expiry = manager._usage_timestamp(stored["token"].pop("expiry"))
                    self.assertLess(time.time(), expiry)
                    self.assertLessEqual(expiry, time.time() + 3600)
                    self.assertEqual(stored["token"], {"access_token": "fixture-access-new", "token_type": "Bearer",
                                                       "refresh_token": "fixture-refresh-new", "expires_in": 3599})
                    self.assertFalse(os.path.exists(flag))
                    self.assertIn("so***@example.com", text)
                for secret in ("fixture-access-new", "fixture-refresh-new", "fixture-code"):
                    self.assertNotIn(secret, text)

        for bad_exp in (True, 0, -5, 10**12):
            blob, _ = manager._login_credential({**grant, "expires_in": bad_exp})
            self.assertEqual(json.loads(blob)["token"]["expires_in"], 3599)

        with (mock.patch.object(manager.os, "name", "nt"),
              mock.patch.object(manager, "_accounts_busy", return_value=[]),
              mock.patch.object(manager, "_login_storage", return_value="credman"),
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(manager.acct_login("ide"), 2)
            self.assertEqual(manager.acct_login("cli-app", port=70000), 2)
            self.assertEqual(manager.acct_login("cli-app", timeout=0), 2)
            self.assertEqual(manager.run_accounts(["ide", "login"]), 2)
            self.assertEqual(manager.run_accounts(["cli-app", "login", "extra"]), 1)
            self.assertEqual(manager.run_accounts(["cli-app", "bogus"]), 2)
        for bad_argv in (
            ["status", "--no-browser"],
            ["accounts", "ide", "list", "--port", "41769"],
            ["accounts", "cli-app", "login", "--port", "70000"],
            ["accounts", "cli-app", "login", "--timeout", "0"],
        ):
            with self.subTest(bad_argv=bad_argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    manager.main(bad_argv)
                self.assertEqual(ctx.exception.code, 2)
        for plat, snippet in (("linux", "accounts cli-app login"), ("darwin", "accounts app")):
            out = io.StringIO()
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", plat),
                  contextlib.redirect_stdout(out)):
                self.assertEqual(manager.run_accounts(["cli-app", "current"]), 2)
            self.assertIn(snippet, out.getvalue())

        cancelled_calls: list[bool] = []
        fake_question = mock.Mock()
        session = manager._TuiAskSession(
            mock.Mock(output=None), fake_question, {}, on_cancel=lambda: cancelled_calls.append(True)
        )
        session.loading["display"] = mock.Mock()
        session._exit_or_run(mock.Mock(), exception=KeyboardInterrupt)
        self.assertEqual(cancelled_calls, [True])
        self.assertNotIn("cancelled", session.loading)

    def test_file_login_rolls_back_partial_replacement(self):
        replace = os.replace
        for failure in ("backup", "install", "first login", "shared flag", "restore"):
            with (self.subTest(failure=failure), tempfile.TemporaryDirectory() as home,
                  mock.patch.object(manager.os.path, "expanduser", return_value=home)):
                app, cli = manager._login_paths()
                originals = {manager._unified_session_flag_path(): b""}
                for idx, slot in enumerate((app, cli)):
                    os.makedirs(os.path.dirname(slot["token"]), exist_ok=True)
                    for key, path in slot.items():
                        if failure != "first login" or key != "token":
                            originals[path] = f"old {idx} {key}".encode()
                for path, data in originals.items():
                    _write(path, data)

                def flaky_replace(src, dst):
                    if failure == "backup" and src == cli["token"]:
                        raise OSError("backup failed")
                    if failure == "restore" and dst == cli["flag"]:
                        raise OSError("restore failed")
                    if (failure in ("install", "first login", "restore")
                            and dst == cli["token"] and src.endswith(".tmp")):
                        raise OSError("install failed")
                    return replace(src, dst)

                remove = OSError("flag failed") if failure == "shared flag" else os.remove
                with (mock.patch.object(manager.os, "replace", side_effect=flaky_replace),
                      mock.patch.object(manager.os, "remove", side_effect=remove),
                      self.assertRaises(OSError) as caught):
                    manager._login_store_file(b"fixture")

                files = {os.path.join(root, name) for root, _, names in os.walk(home) for name in names}
                if failure == "restore":
                    self.assertIn("rollback", str(caught.exception))
                    self.assertEqual(str(caught.exception.__cause__), "install failed")
                    backup, = (path for path in files if path.startswith(cli["flag"] + manager.BAK))
                    originals[backup] = originals.pop(cli["flag"])
                self.assertEqual(files, set(originals))
                for path, expected in originals.items():
                    with open(path, "rb") as handle:
                        self.assertEqual(handle.read(), expected)

    def test_login_writes_file_slot_on_linux(self):
        grant = {"access_token": "fixture-access-new", "refresh_token": "fixture-refresh-new"}
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            slots = (
                manager._login_file_slot(os.path.join(home, ".gemini", manager._LOGIN_TOKEN_FILE)),
                manager._login_file_slot(
                    os.path.join(home, ".gemini", manager._LOGIN_CLI_DIR, manager._LOGIN_CLI_TOKEN_FILE)
                ),
            )
            with mock.patch.object(manager.os.path, "expanduser", return_value=home):
                self.assertEqual(manager._login_paths(), slots)
            for idx, paths in enumerate(slots):
                os.makedirs(os.path.dirname(paths["token"]), exist_ok=True)
                for name, path in paths.items():
                    _write(path, f"old {idx} {name}".encode())
            # Write failure on either slot keeps all existing files intact and removes all temp files.
            for fail_on in (1, 2):
                with self.subTest(fsync_fail_slot=fail_on):
                    calls = {"n": 0}

                    def flaky_fsync(_fd):
                        calls["n"] += 1
                        if calls["n"] == fail_on:
                            raise OSError("disk full")

                    with (mock.patch.object(manager, "_login_paths", return_value=slots),
                          mock.patch.object(manager.os, "fsync", side_effect=flaky_fsync)):
                        with self.assertRaises(OSError):
                            manager._login_store_file(b'{"token":{}}')
                    for idx, paths in enumerate(slots):
                        with open(paths["token"], "rb") as handle:
                            self.assertEqual(handle.read(), f"old {idx} token".encode())
                        folder = os.path.dirname(paths["token"])
                        self.assertFalse(any(entry.endswith(".tmp") for entry in os.listdir(folder)))

            out = io.StringIO()
            shared_flag = os.path.join(tmp, "flag")
            _write(shared_flag, b"")
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager, "_login_storage", return_value="file"),
                  mock.patch.object(manager, "_login_paths", return_value=slots),
                  mock.patch.object(manager, "_unified_session_flag_path", return_value=shared_flag),
                  mock.patch.object(manager, "_accounts_busy", return_value=[]),
                  mock.patch.object(manager, "_usage_live_bundle") as live,
                  mock.patch.object(manager, "_LoginCallback", self._login_callback(("4/fixture-code", None))),
                  mock.patch.object(manager, "_usage_post", self._login_post(grant)),
                  mock.patch("webbrowser.open") as browser,
                  contextlib.redirect_stdout(out)):
                self.assertEqual(
                    manager.run_accounts(["cli-app", "login"], login={"open_browser": False}), 0
                )
            browser.assert_not_called()
            live.assert_not_called()
            self.assertFalse(os.path.exists(shared_flag))
            for idx, paths in enumerate(slots):
                with open(paths["token"], "rb") as handle:
                    stored = json.load(handle)
                self.assertEqual(stored["token"]["refresh_token"], "fixture-refresh-new")
                self.assertNotIn("id_token_email", stored)
                folder = os.path.dirname(paths["token"])
                names = os.listdir(folder)
                for name, path in paths.items():
                    backups = [entry for entry in names
                               if entry.startswith(os.path.basename(path) + manager.BAK + "-")]
                    self.assertEqual(len(backups), 1, (idx, name))
                    with open(os.path.join(folder, backups[0]), "rb") as handle:
                        self.assertEqual(handle.read(), f"old {idx} {name}".encode())
                self.assertFalse(any(entry.endswith(".tmp") for entry in names))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(paths["token"]).st_mode), 0o600)
                self.assertIn(paths["token"], out.getvalue())
            for secret in ("fixture-access-new", "fixture-refresh-new", "fixture-code"):
                self.assertNotIn(secret, out.getvalue())

            # Linux read-only system binary must not be misclassified as busy; running /proc match must be.
            # Resolve macOS /var aliases before mocking /proc readlink calls.
            fake_bin = os.path.join(os.path.realpath(tmp), "language_server")
            _write(fake_bin, b"bin")
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", "linux"),
                  mock.patch.object(manager.os, "listdir", return_value=["1", "42"]),
                  mock.patch.object(manager.os, "readlink", side_effect=[PermissionError, "/usr/bin/other"])):
                self.assertFalse(manager._is_binary_running(fake_bin))
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", "linux"),
                  mock.patch.object(manager.os, "listdir", return_value=["42"]),
                  mock.patch.object(manager.os, "readlink", return_value=os.path.realpath(fake_bin))):
                self.assertTrue(manager._is_binary_running(fake_bin))
            with (mock.patch.object(manager.os, "name", "posix"),
                  mock.patch.object(manager.sys, "platform", "linux"),
                  mock.patch.object(manager.os, "listdir", side_effect=OSError("no proc")),
                  mock.patch("builtins.open", side_effect=PermissionError(errno.EACCES, "denied"))):
                self.assertFalse(manager._is_binary_running(fake_bin))

    def test_login_writes_keychain_slot_on_macos(self):
        grant = {
            "access_token": "fixture-access-new",
            "refresh_token": "fixture-refresh-new",
            "id_token": self._jwt({"email": "someone@example.com", "email_verified": True}),
        }
        with (mock.patch.object(manager.os, "name", "posix"),
              mock.patch.object(manager.sys, "platform", "darwin"),
              mock.patch.dict(manager.os.environ, {}, clear=True)):
            self.assertEqual(manager._login_storage(), "keychain")
            manager.os.environ["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"
            self.assertEqual(manager._login_storage(), "file")

        with tempfile.TemporaryDirectory() as tmp:
            flag = os.path.join(tmp, "antigravity-unified-session")
            for del_rc, del_err in ((0, ""), (44, "security: The specified item could not be found in the keychain.")):
                with self.subTest(delete_returncode=del_rc):
                    _write(flag, b"")
                    calls: list[tuple[list[str], str | None]] = []

                    def fake_run(cmd, **kwargs):
                        calls.append((list(cmd), kwargs.get("input")))
                        if cmd[:2] == [manager._MAC_SECURITY, "-i"]:
                            return manager.subprocess.CompletedProcess(cmd, 0, "", "")
                        return manager.subprocess.CompletedProcess(cmd, del_rc, "", del_err)

                    out = io.StringIO()
                    with (mock.patch.object(manager.os, "name", "posix"),
                          mock.patch.object(manager.sys, "platform", "darwin"),
                          mock.patch.dict(manager.os.environ, {}, clear=True),
                          mock.patch.object(manager, "_unified_session_flag_path", return_value=flag),
                          mock.patch.object(manager, "_accounts_busy", return_value=[]),
                          mock.patch.object(manager, "_LoginCallback", self._login_callback(("4/fixture-code", None))),
                          mock.patch.object(manager, "_usage_post", self._login_post(grant)),
                          mock.patch.object(manager.subprocess, "run", side_effect=fake_run),
                          mock.patch("webbrowser.open"),
                          contextlib.redirect_stdout(out)):
                        self.assertEqual(manager.run_accounts(["cli-app", "login"]), 0)

                    self.assertEqual(len(calls), 2)
                    self.assertEqual(calls[0][0], [manager._MAC_SECURITY, "-i"])
                    line = calls[0][1]
                    self.assertIsNotNone(line)
                    self.assertTrue(line.endswith("\n"))
                    parts = line.strip().split()
                    self.assertEqual(
                        parts[:6],
                        ["add-generic-password", "-U", "-s", manager.CRED_SERVICE, "-a", manager.CRED_USER],
                    )
                    self.assertEqual(parts[6], "-w")
                    self.assertTrue(parts[7].startswith(manager._MAC_KEYRING_B64_PREFIX))
                    stored = json.loads(base64.b64decode(parts[7][len(manager._MAC_KEYRING_B64_PREFIX):]))
                    self.assertEqual((stored["auth_method"], stored["id_token_email"], "unified" in stored),
                                     ("consumer", "someone@example.com", False))
                    self.assertEqual(stored["token"]["refresh_token"], "fixture-refresh-new")
                    self.assertEqual(
                        calls[1][0],
                        [manager._MAC_SECURITY, "delete-generic-password",
                         "-s", manager.CRED_SERVICE, "-a", manager.CRED_UNIFIED_USER],
                    )
                    self.assertFalse(os.path.exists(flag))
                    text = out.getvalue()
                    self.assertIn("macOS Keychain", text)
                    self.assertIn("so***@example.com", text)
                    for secret in ("fixture-access-new", "fixture-refresh-new", "fixture-code"):
                        self.assertNotIn(secret, text)

            # Error paths: oversized payload, write failure, unexpected delete failure; never leak stderr/secrets.
            with mock.patch.object(manager.subprocess, "run") as run_mock:
                with self.assertRaises(manager.UsageError):
                    manager._login_store_keychain(b"x" * 3500)
                run_mock.assert_not_called()

            for label, side_effect in (
                ("add failed", [manager.subprocess.CompletedProcess([], 36, "", "secret-leak-marker")]),
                ("delete failed", [
                    manager.subprocess.CompletedProcess([], 0, "", ""),
                    manager.subprocess.CompletedProcess([], 36, "", "secret-leak-marker"),
                ]),
                ("security missing", OSError("missing")),
            ):
                with self.subTest(error=label):
                    _write(flag, b"")
                    with (mock.patch.object(manager, "_unified_session_flag_path", return_value=flag),
                          mock.patch.object(manager.subprocess, "run", side_effect=side_effect)):
                        with self.assertRaises(manager.UsageError) as ctx:
                            manager._login_store_keychain(b'{"token":{"refresh_token":"secret-leak-marker"}}')
                    self.assertNotIn("secret-leak-marker", str(ctx.exception))
                    self.assertTrue(os.path.exists(flag))

            # macOS busy detection matches running path via ps without falling back to write-lock probing.
            fake_bin = os.path.join(tmp, "language_server")
            _write(fake_bin, b"bin")
            real_bin = os.path.realpath(fake_bin)
            for ps_out, ps_rc, expected in (
                (f"  123 {real_bin}\n  456 /usr/bin/other\n", 0, True),
                ("  456 /usr/bin/other\n", 0, False),
                ("", 1, False),
            ):
                with (self.subTest(ps_rc=ps_rc, expected=expected),
                      mock.patch.object(manager.os, "name", "posix"),
                      mock.patch.object(manager.sys, "platform", "darwin"),
                      mock.patch.object(manager.subprocess, "run",
                                        return_value=manager.subprocess.CompletedProcess([], ps_rc, ps_out, "")),
                      mock.patch.object(manager, "is_locked", side_effect=AssertionError("must not probe lock"))):
                    self.assertEqual(manager._is_binary_running(fake_bin), expected)

    def test_quota_schema_deduplication_and_platform_guard(self):
        for resp in (self._aicode_summary(), self._summary(), {"response": self._summary()}):
            groups = manager._parse_usage(resp)
            self.assertEqual([g["windows"][w]["fraction"] for g in groups for w in ("5h", "weekly")], [.75, .9, 0, 1])
        for bad_val in (None, True, "0.5", float("nan"), -.1, 1.1):
            group = manager._parse_usage({"groups": [{"buckets": [{"window": "5h", "remainingFraction": bad_val}]}]})[0]
            self.assertEqual(manager._usage_cells(group["windows"]["5h"], 0), ("no data", "not reported"))
        for bad_resp in ({}, {"groups": None}, []):
            with self.assertRaises(manager.UsageError):
                manager._parse_usage(bad_resp)

        cli = self._bundle({"id_token": self._jwt({"email": "user@example.com", "email_verified": True})},
                           refresh_token="old-rt")
        live_cli = self._bundle({"id_token_email": "User@Example.com"},
                                access_token="live-access", refresh_token="new-rt")
        raw_cli = base64.b64decode(live_cli["cred"])
        with (mock.patch.object(manager, "profile_bundles", return_value={"personal": cli}) as load,
              mock.patch.object(manager, "cred_read", return_value=raw_cli),
              mock.patch.object(manager, "_profile_usage", return_value=[]) as fetch):
            res = manager._check_usage("cli-app")
        self.assertEqual(set(res), {"personal"})
        self.assertTrue(res["personal"]["active"])
        fetch.assert_called_once(); load.assert_called_once_with("cli-app")
        self.assertEqual(fetch.call_args.args[1]["cred"], live_cli["cred"])

        with mock.patch.object(manager.os, "name", "posix"), mock.patch.object(manager, "profile_bundles") as load:
            self.assertEqual(manager._startup_usage(), {})
            load.assert_not_called()

    def test_oauth_refresh_and_safe_failures(self):
        ide = {"ide": {manager.IDE_KEYS[0]: manager._enc(self._ide_oauth(b"w:1//fixture-refresh_123\xff"))}}
        refreshed = {"access_token": "fixture-new-access"}
        unified_expired = {
            **self._bundle(expiry="2000-01-01T00:00:00Z"),
            "cred_target": manager.CRED_UNIFIED_TARGET,
        }
        unified_403 = {**self._bundle(), "cred_target": manager.CRED_UNIFIED_TARGET}
        cases = (
            ("expired CLI", "cli-app", self._bundle(expiry="2000-01-01T00:00:00Z"), [refreshed, self._summary()], False),
            ("expired unified CLI", "cli-app", unified_expired, [refreshed, self._summary()], False),
            ("unified CLI 403 downscope", "cli-app", unified_403, [manager._UsageHTTPError(403), refreshed, self._summary()], False),
            ("saved IDE", "ide", ide, [refreshed, self._summary()], False),
            ("401 retry", "cli-app", self._bundle(), [manager._UsageHTTPError(401), refreshed, self._summary()], False),
            ("403 fail", "cli-app", self._bundle(), [manager._UsageHTTPError(403)], True),
            ("401 repeated", "cli-app", self._bundle(), [manager._UsageHTTPError(401), refreshed, manager._UsageHTTPError(401)], True),
        )
        with (mock.patch.object(manager, "cred_write", side_effect=AssertionError("unexpected write")),
              mock.patch.object(manager, "profile_save", side_effect=AssertionError("unexpected save")),
              mock.patch.object(manager, "ide_write", side_effect=AssertionError("unexpected write")),
              mock.patch.object(manager, "_unified_oauth_client",
                                return_value=("fixture-unified-id", "fixture-unified-secret"))):
            for name, target, bundle, responses, failed in cases:
                with self.subTest(case=name), mock.patch.object(manager, "_usage_post", side_effect=responses) as post:
                    before = json.dumps(bundle)
                    if failed:
                        with self.assertRaises(manager.UsageError):
                            manager._profile_usage(target, bundle)
                    else:
                        self.assertEqual(len(manager._profile_usage(target, bundle)), 2)
                        self.assertEqual(post.call_args, mock.call(manager._USAGE_URL, {}, "fixture-new-access"))
                        if bundle.get("cred_target") == manager.CRED_UNIFIED_TARGET:
                            oauth_calls = [c for c in post.call_args_list if c.args[0] == manager._USAGE_OAUTH_URL]
                            self.assertEqual(len(oauth_calls), 1)
                            body = oauth_calls[0].args[1].decode("ascii")
                            self.assertIn("client_id=fixture-unified-id", body)
                            self.assertIn("scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Faicode", body)
                    self.assertEqual(json.dumps(bundle), before)
            with (mock.patch.object(manager, "_unified_oauth_client", return_value=None),
                  mock.patch.object(manager, "_usage_post") as post,
                  self.assertRaises(manager.UsageError)):
                manager._profile_usage("cli-app", unified_expired)
                post.assert_not_called()
            for bad in ({}, {"cred": "bad!"}, self._bundle(access_token="bad\nheader", refresh_token=None)):
                with mock.patch.object(manager, "_usage_post") as post, self.assertRaises(manager.UsageError):
                    manager._profile_usage("cli-app", bad)
                    post.assert_not_called()

    def test_http_transport_and_secret_redaction(self):
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = b'{"groups":[]}'
        with mock.patch.object(manager.urllib.request, "build_opener", return_value=opener) as build:
            self.assertEqual(manager._usage_post(manager._USAGE_URL, {}, "fixture-access"), {"groups": []})
            req = opener.open.call_args.args[0]
            self.assertEqual((req.get_method(), req.get_header("Authorization")), ("POST", "Bearer fixture-access"))
            self.assertIn("aidev_client", req.get_header("User-agent"))
            self.assertIsInstance(build.call_args.args[0], manager._UsageNoRedirect)
        self.assertIsNone(manager._UsageNoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com"))

        marker = "fixture-private-marker"
        for resp in (manager.urllib.error.URLError(marker),
                     manager.urllib.error.HTTPError(manager._USAGE_URL, 401, marker, {}, io.BytesIO(marker.encode())),
                     b"not JSON", b"x" * (manager._USAGE_MAX_RESPONSE + 1)):
            op = mock.MagicMock()
            if isinstance(resp, Exception): op.open.side_effect = resp
            else: op.open.return_value.__enter__.return_value.read.return_value = resp
            with mock.patch.object(manager.urllib.request, "build_opener", return_value=op):
                with self.assertRaises(manager.UsageError) as caught:
                    manager._usage_post(manager._USAGE_URL, {}, marker)
                self.assertNotIn(marker, str(caught.exception))

        out = io.StringIO()
        good = self._bundle()
        with (mock.patch.object(manager, "profile_names", return_value=["good"]),
              mock.patch.object(manager, "profile_load", return_value=good),
              mock.patch.object(manager, "_usage_live_bundle", return_value=None),
              mock.patch.object(manager, "current_account", return_value=None),
              mock.patch.object(manager, "_profile_usage", return_value=manager._parse_usage(self._summary())),
              contextlib.redirect_stdout(out)):
            self.assertEqual(manager.acct_usage("cli-app", None), 0)
        self.assertIn("75.0%", out.getvalue())
        for secret in ("fixture-access", "fixture-refresh"):
            self.assertNotIn(secret, out.getvalue())

    def test_nonblocking_startup_quota_loader(self):
        import sys, threading

        started, release = threading.Event(), threading.Event()
        def slow_fetch():
            started.set()
            release.wait(2)
            return {"cli-app": {"nikita": {"groups": [], "error": None, "checked_at": 1}}, "_errors": []}

        loader = manager._QuotaLoader(slow_fetch)
        self.assertTrue(loader.start("Loading account quotas…"))
        self.assertTrue(started.wait(2))
        self.assertFalse(loader.start("Duplicate"))
        usage = {}
        self.assertFalse(loader.apply_to(usage))
        loader.discard_stale()
        release.set()
        for _ in range(50):
            if not loader.loading:
                break
            threading.Event().wait(0.01)
        self.assertFalse(loader.apply_to(usage))

        err_loader = manager._QuotaLoader(lambda: (_ for _ in ()).throw(RuntimeError("secret-token")))
        self.assertTrue(err_loader.start())
        for _ in range(100):
            if err_loader.has_pending():
                break
            threading.Event().wait(0.01)
        self.assertTrue(err_loader.apply_to(usage))
        self.assertEqual(usage, {"_errors": ["could not refresh account quotas"]})

        # Interactive menu opens immediately while startup quotas are still in flight.
        q_started, q_release = threading.Event(), threading.Event()
        loaded_usage = {"cli-app": {"nikita": {"groups": [], "error": None, "checked_at": 1}}, "_errors": []}
        def gated_usage():
            q_started.set()
            q_release.wait(2)
            return loaded_usage

        panels, rendered_usage = [], []
        console = mock.MagicMock()
        fake_q = mock.MagicMock()
        fake_rich_spinner = mock.MagicMock(Spinner=lambda *a, **k: ("spinner", k.get("text")))
        fake_rich_text = mock.MagicMock(Text=lambda text="", **k: text)

        def fake_ask(_console, _question, operations=None, on_poll=None):
            self.assertTrue(q_started.wait(2))
            self.assertFalse(q_release.is_set())
            self.assertIsNotNone(on_poll)
            self.assertEqual(panels, [("spinner", "Loading account quotas…")])
            self.assertTrue(on_poll())
            console.invalidate_cache.assert_called()
            q_release.set()
            for _ in range(100):
                if not on_poll():
                    break
                threading.Event().wait(0.01)
            self.assertEqual(rendered_usage, [loaded_usage["cli-app"]])
            return "quit"

        with (mock.patch.dict(sys.modules, {
                "questionary": fake_q,
                "rich.spinner": fake_rich_spinner,
                "rich.text": fake_rich_text,
              }),
              mock.patch.object(manager.os, "name", "nt"),
              mock.patch.object(manager, "_startup_usage", side_effect=gated_usage),
              mock.patch.object(manager, "_tui_run", return_value=({}, {})),
              mock.patch.object(manager, "_render"),
              mock.patch.object(manager, "_render_usage_panel", side_effect=lambda _, body: panels.append(body)),
              mock.patch.object(manager, "_render_usage", side_effect=lambda _, rows, *a: rendered_usage.append(dict(rows))),
              mock.patch.object(manager, "_tui_ask", side_effect=fake_ask)):
            self.assertEqual(manager._interactive(console, {}), 0)


if __name__ == "__main__":
    unittest.main()
