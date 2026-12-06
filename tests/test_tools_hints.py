"""Harness hint / classification tests. No API calls and no exploit execution."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tools


class HarnessHintTests(unittest.TestCase):
    def test_hex_leaked_flag_is_detected(self):
        leak = "Hello, 0x68636e65627b4844.0x5f6273667b6b725f.0x6b6f5f62.0x7fffdeadbeef"
        hint = tools._encoded_flag_hint(leak)
        self.assertIsNotNone(hint)
        self.assertIn("DH{bench", hint)
        self.assertIsNone(tools._encoded_flag_hint("0x4011d6 0x7ffd12345678"))

    def test_undefined_pwntools_names_are_rejected_before_running(self):
        code = ("from pwn import ELF, process\n"
                "def start(o): pass\ndef build_payload(elf): return p64(1)\n"
                "def exploit(io, elf, payload): pass\ndef main(): pass\n"
                "if __name__ == '__main__':\n    main()\n")
        report = tools._inspect_exploit(code, "exploit.py")
        self.assertTrue(any("p64" in error for error in report["errors"]))
        star = code.replace("from pwn import ELF, process", "from pwn import *")
        self.assertFalse(tools._inspect_exploit(star, "exploit.py")["errors"])
        local = "p64 = lambda v: v\n" + code
        self.assertFalse(tools._inspect_exploit(local, "exploit.py")["errors"])

    def test_template_mentions_alignment_and_star_import(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / "chall").write_bytes(b"\x7fELF" + bytes(60))
            with patch.object(tools, "WORKSPACE", workspace):
                template = tools.get_exploit_template("chall")
        self.assertIn("from pwn import *", template)
        self.assertIn("find_gadget", template)



if __name__ == "__main__":
    unittest.main()
