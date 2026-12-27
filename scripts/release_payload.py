# SPDX-License-Identifier: Apache-2.0
"""Inspect portable release payloads without extracting files onto the host."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile

import release_windows


MAX_MEMBER_BYTES = 512 * 1024 * 1024
PRIVATE_STATE = {".git", ".env", "identity.key", "config.keystore.enc", "config.encrypted",
                 "agent_install_registry.json", "agent_frontends_registry.json", "private-fixture.json"}
LEGAL = {"LICENSE": "LICENSE", "NOTICE": "NOTICE", "THIRD-PARTY-NOTICES.md": "THIRD-PARTY-NOTICES.md",
         "licenses/dimpl/LICENSE-MIT.txt": "vendor/dimpl/LICENSE-MIT.txt",
         "licenses/dimpl/LICENSE-APACHE.txt": "vendor/dimpl/LICENSE-APACHE.txt",
         "licenses/dependencies.json": "docs/launch/dependencies.json"}
LEGAL["licenses/cargo-notices.zip"] = "licenses/cargo-notices.zip"


def member_hashes(name, stream):
    if name.lower().endswith(".exe"):
        data = stream.read(release_windows.MAX_PE_BYTES + 1)
        release_windows.verify(data)
        digest = hashlib.sha256(data).hexdigest()
        return digest, digest
    is_text_notice = any(not key.endswith(".zip") and (name == key or name.endswith("/" + key)) for key in LEGAL)
    if is_text_notice:
        data = stream.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ValueError("A textual legal resource exceeds the verification bound")
        return hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return digest, digest


def member_name(name: str) -> str:
    path = PurePosixPath(name)
    if (path.is_absolute() or ".." in path.parts or "\\" in name
            or any(":" in part for part in path.parts)):
        raise ValueError("Unsafe path in a portable release archive")
    if any(part.lower() in PRIVATE_STATE for part in path.parts):
        raise ValueError("Runtime or private state must not be distributed")
    return str(path)


def tar_members(archive):
    for item in archive:
        name = member_name(item.name)
        if item.isdir():
            continue
        if not item.isfile() or not 0 <= item.size <= MAX_MEMBER_BYTES:
            raise ValueError("Unsupported or oversized portable archive member")
        with archive.extractfile(item) as stream:
            digest, canonical = member_hashes(name, stream)
            yield name, digest, item.mode, canonical


def members(path: Path):
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                name = member_name(item.filename)
                if item.is_dir():
                    continue
                mode = item.external_attr >> 16
                if stat.S_ISLNK(mode) or not 0 <= item.file_size <= MAX_MEMBER_BYTES:
                    raise ValueError("Unsupported or oversized ZIP member")
                with archive.open(item) as stream:
                    digest, canonical = member_hashes(name, stream)
                    yield name, digest, mode, canonical
    elif path.name.endswith(".deb"):
        with path.open("rb") as stream:
            if stream.read(8) != b"!<arch>\n":
                raise ValueError("Invalid Debian archive")
            data = None
            while header := stream.read(60):
                if len(header) != 60 or header[58:] != b"`\n":
                    raise ValueError("Invalid Debian member header")
                name = header[:16].decode("ascii").strip().rstrip("/")
                size = int(header[48:58])
                if not 0 <= size <= MAX_MEMBER_BYTES:
                    raise ValueError("Debian member is oversized")
                if name.startswith("data.tar"):
                    if data is not None:
                        raise ValueError("Duplicate Debian data archive")
                    data = stream.read(size)
                    if len(data) != size:
                        raise ValueError("Truncated Debian data archive")
                else:
                    stream.seek(size, 1)
                stream.seek(size % 2, 1)
            if data is None:
                raise ValueError("Debian archive has no payload")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            yield from tar_members(archive)
    else:
        with tarfile.open(path, "r:*") as archive:
            yield from tar_members(archive)


def verify(path: Path, expected_binaries: dict[str, str], legal_root: Path, system: str) -> None:
    """Require each tested executable and legal resource in its expected location."""
    contents = {}
    for name, digest, mode, canonical in members(path):
        if name in contents:
            raise ValueError("Duplicate member in a release archive")
        contents[name] = (digest, mode, canonical)
    if path.name.endswith(".deb"):
        executable_prefix = "usr/bin/"
        legal_prefix = "usr/share/doc/autoyou-connect/"
    elif system == "macos" and path.name.endswith(".zip"):
        executable_prefix = "AutoYou Connect.app/Contents/MacOS/"
        legal_prefix = "AutoYou Connect.app/Contents/Resources/"
    elif system == "linux":
        roots = {PurePosixPath(name).parts[0] for name in contents}
        if len(roots) != 1:
            raise ValueError("Linux portable archive must have one product directory")
        executable_prefix = legal_prefix = next(iter(roots)) + "/"
    else:
        executable_prefix = legal_prefix = ""
    for name, expected in expected_binaries.items():
        actual = contents.get(executable_prefix + name)
        if actual is None or actual[0] != expected:
            raise ValueError("A packaged executable differs from the natively tested binary")
        if system != "windows" and not actual[1] & 0o111:
            raise ValueError("A packaged native binary is not executable")
    for name, source in LEGAL.items():
        data = (legal_root / source).read_bytes()
        if not name.endswith(".zip"):
            data = data.replace(b"\r\n", b"\n")
        expected = hashlib.sha256(data).hexdigest()
        actual = contents.get(legal_prefix + name)
        if actual is None or actual[2] != expected:
            raise ValueError("A required license or dependency notice is missing or altered")
