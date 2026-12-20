import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validate", ROOT / "tools/validate.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.entry = json.loads((ROOT / "examples/entry.json").read_text())

    def test_example_metadata(self):
        v.validate_entry(self.entry)

    def test_rejects_other_publisher(self):
        self.entry["image_url"] = "https://github.com/other/project/releases/download/v1/app.bin"
        with self.assertRaises(ValueError):
            v.validate_entry(self.entry)

    def test_rejects_unaligned_offset(self):
        self.entry["allowed_offsets"] = ["0x10001"]
        with self.assertRaises(ValueError):
            v.validate_entry(self.entry)

    def test_downloaded_image_and_partition(self):
        image = bytearray(256)
        image[0:2] = b"\xe9\x01"
        struct.pack_into("<H", image, 12, 9)
        struct.pack_into("<I", image, 28, 64)
        image[32:36] = bytes.fromhex("3254cdab")
        checksum = 0xef
        for value in image[32:96]:
            checksum ^= value
        image[111] = checksum
        entry = bytearray(32)
        entry[0:2] = b"\xaa\x50"
        struct.pack_into("<II", entry, 4, 0x10000, 0x100000)
        table = bytes(entry) + b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(entry).digest()
        self.entry.update(image_sha256=v.digest(image), partition_sha256=v.digest(table),
                          partition_entries_sha256=v.digest(entry))
        with patch.object(v, "download", side_effect=[image, table]):
            v.validate_entry(self.entry, fetch=True)
        with patch.object(v, "download", side_effect=[image, table[:-1] + b"x"]):
            with self.assertRaises(ValueError):
                v.validate_entry(self.entry, fetch=True)


if __name__ == "__main__":
    unittest.main()
