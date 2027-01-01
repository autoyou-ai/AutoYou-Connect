#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Launch the shipped desktop UI with a disposable profile and verify native IPC."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


@contextmanager
def isolated_profile():
    # A WebKit or WebView2 child can finish a cache write or release EBWebView\lockfile
    # just after the app exits. Retry only those transient races, and let persistent
    # cleanup failures fail the job.
    profile = tempfile.TemporaryDirectory(prefix="ayc-desktop-smoke-")
    try:
        yield profile.name
    finally:
        for attempt in range(20):
            try:
                profile.cleanup()
                break
            except OSError as error:
                transient = error.errno in (errno.ENOTEMPTY, errno.EACCES) or getattr(error, "winerror", None) == 32
                if not transient or attempt == 19:
                    raise
                time.sleep(0.15 * (attempt + 1))


def smoke(binary: Path, timeout: int = 90) -> dict:
    binary = binary.resolve(strict=True)
    with isolated_profile() as temporary:
        root = Path(temporary)
        state = root / "me.autoyou.connect"
        state.mkdir()
        (state / "ui.json").write_text(json.dumps({"onboarded": True, "role": "both", "network": "loopback"}), encoding="utf-8")
        env = dict(os.environ, AUTOYOU_TEST_ROOT=str(root), AUTOYOU_CONNECT_DESKTOP_SMOKE="1",
                   COMPUTERNAME="SyntheticDesktop", HOSTNAME="synthetic-desktop",
                   XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"), XDG_CACHE_HOME=str(root / "cache"))
        with tempfile.TemporaryFile() as log:
            process = subprocess.Popen([str(binary)], stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
                raise RuntimeError("The native UI did not finish initialization before the desktop smoke timeout") from None
            if code != 0:
                log.seek(0)
                detail = log.read(8192).decode("utf-8", errors="replace")
                raise RuntimeError(f"Desktop smoke failed with exit {code}: {detail}")
        report = json.loads((root / "desktop-smoke.json").read_text(encoding="utf-8"))
        if report.get("result") != "passed" or not report.get("ui_ready") or not report.get("main_window"):
            raise RuntimeError("The desktop did not report a ready native window and initialized UI")
    with binary.open("rb") as stream:
        report["binary_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    report["binary"] = str(binary)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    report = json.dumps(smoke(args.binary, args.timeout), indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
