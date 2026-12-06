"""Hex-leaked flag hint also covers bare %lx output (no 0x prefix)."""
import unittest

import tools


class HexHintTests(unittest.TestCase):
    def test_bare_hex_words_trigger_hint(self):
        self.assertIsNotNone(tools._encoded_flag_hint("Hello, 68636e65627b4844.5f6273667b6b725f"))

    def test_prefixed_hex_words_still_trigger_hint(self):
        self.assertIsNotNone(tools._encoded_flag_hint("Hello, 0x68636e65627b4844.0x5f6273667b6b725f"))

    def test_ordinary_output_does_not_trigger_hint(self):
        self.assertIsNone(tools._encoded_flag_hint("deadbeef 401136 Hello world"))


if __name__ == "__main__":
    unittest.main()
