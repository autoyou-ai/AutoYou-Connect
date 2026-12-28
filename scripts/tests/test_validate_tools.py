# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import validate


class BuildTools(unittest.TestCase):
    def test_missing_tools_are_all_named_before_building(self):
        with patch.object(validate.shutil, "which", return_value=None), patch.object(validate.sys, "platform", "linux"):
            with self.assertRaises(SystemExit) as stopped:
                validate.check_build_tools()
        for text in ("rustup.rs", "build-essential", "libdbus-1-dev", "libwebkit2gtk-4.1-dev"):
            self.assertIn(text, str(stopped.exception))


if __name__ == "__main__":
    unittest.main()
