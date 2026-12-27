# SPDX-License-Identifier: Apache-2.0
"""Check Windows release imports without executing or extracting a PE image."""
from pathlib import Path
import re
import struct


MAX_PE_BYTES = 128 * 1024 * 1024
REDIST = re.compile(r"(?:vcruntime|msvcp|msvcr|concrt|vcomp|vcamp)[0-9]", re.IGNORECASE)


def runtime_imports(data: bytes) -> list[str]:
    def unpack(fmt, offset):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(data):
            raise ValueError("Truncated Windows import metadata")
        return struct.unpack_from(fmt, data, offset)

    if not 64 <= len(data) <= MAX_PE_BYTES or data[:2] != b"MZ":
        raise ValueError("Expected a bounded Windows executable")
    pe, = unpack("<I", 60)
    if not 64 <= pe <= 1024 * 1024 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Invalid Windows executable signature")
    section_count, = unpack("<H", pe + 6)
    optional_bytes, = unpack("<H", pe + 20)
    optional = pe + 24
    magic, = unpack("<H", optional)
    if magic != 0x20B or not 1 <= section_count <= 96 or optional_bytes < 112 + 14 * 8:
        raise ValueError("Expected a complete PE32+ optional header")
    directories, = unpack("<I", optional + 108)
    if directories < 14:
        raise ValueError("Missing Windows import directories")
    sections = []
    for index in range(section_count):
        start = optional + optional_bytes + index * 40
        _, rva, size, offset = unpack("<IIII", start + 8)
        if offset + size > len(data):
            raise ValueError("Windows section extends beyond its executable")
        if size:
            sections.append((rva, size, offset))

    def locate(rva, length):
        matches = [(offset + rva - base, offset + size) for base, size, offset in sections
                   if base <= rva and rva + length <= base + size]
        if len(matches) != 1:
            raise ValueError("Windows import points outside a unique file-backed section")
        return matches[0]

    def dll_name(rva):
        start, limit = locate(rva, 1)
        end = data.find(b"\0", start, min(limit, start + 256))
        if end == -1:
            raise ValueError("Unterminated Windows DLL import")
        try:
            name = data[start:end].decode("ascii").lower()
        except UnicodeDecodeError:
            raise ValueError("Invalid Windows DLL import name") from None
        if not re.fullmatch(r"[a-z0-9_.-]+\.dll", name):
            raise ValueError("Invalid Windows DLL import name")
        return name

    names = set()
    for directory, stride, name_index in [(1, 20, 3), (13, 32, 1)]:
        rva, size = unpack("<II", optional + 112 + directory * 8)
        if rva == size == 0:
            continue
        if not rva or size < stride or size // stride > 256:
            raise ValueError("Invalid or oversized Windows import directory")
        start, _ = locate(rva, size)
        for index in range(size // stride):
            fields = unpack("<" + "I" * (stride // 4), start + index * stride)
            if not any(fields):
                break
            if directory == 13 and fields[0] != 1:
                raise ValueError("Unsupported Windows delay-import addressing")
            names.add(dll_name(fields[name_index]))
        else:
            raise ValueError("Windows import directory has no terminator")
    return sorted(names)


def verify(data: bytes) -> list[str]:
    imports = runtime_imports(data)
    if any(REDIST.match(name) for name in imports):
        raise ValueError("Windows release requires a separate Visual C++ runtime; rebuild with static CRT")
    return imports


def verify_binary(path: Path) -> list[str]:
    if path.stat().st_size > MAX_PE_BYTES:
        raise ValueError("Windows executable exceeds the import verification bound")
    return verify(path.read_bytes())
