#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify a real runtime image and its separate, network-isolated smoke image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

import release
import release_payload


ISOLATION = ["--network", "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=128m",
             "--tmpfs", "/data:rw,nosuid,nodev,mode=1777,size=16m",
             "--env", "AUTOYOU_TEST_ROOT=/tmp/ayc-container-check", "--hostname", "synthetic-container"]


def docker(*args: str, timeout: int = 60) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Docker logs can contain invitation links. Keep raw subprocess output
        # local; never include it in a public qualification error or report.
        raise RuntimeError(f"Docker {args[0]} failed with exit {result.returncode}")
    return result.stdout


def verify(image: str, smoke_image: str, root: Path = release.ROOT) -> dict:
    metadata = json.loads(docker("image", "inspect", image))[0]
    config = metadata["Config"]
    if config.get("User") != "connect" or config.get("StopSignal") != "SIGINT":
        raise ValueError("The runtime must use the unprivileged connect user and graceful SIGINT shutdown")
    if config.get("Entrypoint") != ["autoyou-connect"]:
        raise ValueError("The runtime entrypoint is not the Connect CLI")
    if any(arg == "--security" or arg.startswith("--security=") for arg in config.get("Cmd", [])):
        raise ValueError("The default container command must preserve the stored security policy")
    expected_version = "autoyou-connect " + release.version(root)
    checks = ["unprivileged_runtime", "graceful_stop_signal", "preserve_policy_default_command"]
    docker("run", "--rm", *ISOLATION, "--entrypoint", "/usr/bin/test", image, "!", "-e", "/usr/bin/python3")
    checks.append("harness_absent_from_runtime")
    with tempfile.TemporaryDirectory(prefix="ayc-container-check-") as temporary:
        folder = Path(temporary)
        container = docker("create", *ISOLATION, image, "--version").strip()
        try:
            if docker("start", "--attach", container).strip() != expected_version:
                raise ValueError("The runtime executable version does not match the source")
            state = json.loads(docker("inspect", container))[0]["State"]
            if state["ExitCode"] != 0:
                raise ValueError("The runtime version command failed")
            checks.append("runtime_version")
            binary = folder / "autoyou-connect"
            docker("cp", f"{container}:/usr/local/bin/autoyou-connect", str(binary))
            system, architecture = release.binary_identity(binary)
            if system != "linux" or architecture != {"amd64": "x64", "arm64": "arm64"}.get(metadata["Architecture"]):
                raise ValueError("The executable architecture does not match the container image")
            with binary.open("rb") as stream:
                binary_hash = hashlib.file_digest(stream, "sha256").hexdigest()
            checks.append("runtime_executable_identity")
            notices = folder / "notices"
            docker("cp", f"{container}:/usr/share/doc/autoyou-connect", str(notices))
            for name, source in release_payload.LEGAL.items():
                actual = notices / name
                if not actual.is_file() or actual.is_symlink():
                    raise ValueError("A required redistribution resource is absent from the runtime")
                with actual.open("rb") as stream:
                    actual_hash = release_payload.member_hashes(name, stream)[1]
                with (root / source).open("rb") as stream:
                    expected_hash = release_payload.member_hashes(name, stream)[1]
                if actual_hash != expected_hash:
                    raise ValueError("A runtime redistribution resource differs from the source")
            checks.append("complete_redistribution_notices")
        finally:
            docker("rm", container)

        # The actual host must stay alive with closed stdin, then exit cleanly
        # under Docker's configured stop signal. No persistent volume is used.
        container = docker("run", "--detach", *ISOLATION, image, "host", "--name", "SyntheticContainer",
                           "--space", "--security", "link", "--network", "loopback",
                           "--dashboard", "off", "--no-browser").strip()
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                state = json.loads(docker("inspect", container))[0]["State"]
                if not state["Running"]:
                    raise ValueError("The detached host exited before it was stopped")
                if " is ready. Device ID: " in docker("logs", container):
                    break
                time.sleep(0.2)
            else:
                raise ValueError("The detached host did not become ready")
            time.sleep(1)
            if not json.loads(docker("inspect", container))[0]["State"]["Running"]:
                raise ValueError("The headless host stopped after stdin EOF")
            docker("stop", "--time", "10", container)
            if json.loads(docker("inspect", container))[0]["State"]["ExitCode"] != 0:
                raise ValueError("The headless host did not shut down cleanly")
            checks.append("detached_host_and_clean_shutdown")
        finally:
            docker("rm", "--force", container)

        container = docker("create", *ISOLATION, smoke_image).strip()
        try:
            smoke = json.loads(docker("start", "--attach", container, timeout=180))
            if json.loads(docker("inspect", container))[0]["State"]["ExitCode"] != 0:
                raise ValueError("The isolated protocol smoke exited unsuccessfully")
        finally:
            docker("rm", "--force", container)
        required = {"binary_version", "mcp_initialization", "nine_mcp_tools", "profile_writer_lock", "loopback_origin_guard",
                    "invite_pairing", "http_app_forwarding", "websocket_upgrade_and_echo", "bidirectional_chat",
                    "disconnect", "eof_shutdown"}
        if (smoke.get("result") != "passed" or smoke.get("binary_sha256") != binary_hash
                or smoke.get("version") != expected_version or not required.issubset(smoke.get("checks", []))):
            raise ValueError("The isolated smoke does not qualify the actual runtime executable")
        checks.extend(smoke["checks"])
        return {"result": "passed", "image_id": metadata["Id"], "image_bytes": metadata["Size"],
                "os": system, "architecture": architecture, "binary_sha256": binary_hash,
                "binary_bytes": binary.stat().st_size, "version": smoke["version"], "checks": checks,
                "scope": "Unprivileged Linux container, read-only filesystem, temporary profiles, no external network; no GUI or physical devices"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--smoke-image", required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = json.dumps(verify(args.image, args.smoke_image), indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
