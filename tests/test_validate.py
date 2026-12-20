import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validate", ROOT / "tools/validate.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
spec = importlib.util.spec_from_file_location("prepare", ROOT / "tools/prepare.py")
p = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {"validate": v}):
    spec.loader.exec_module(p)


def make_table(*parts, size=3072):
    rows = b"".join(struct.pack("<2sBBII20x", b"\xaa\x50", *part) for part in parts)
    return (rows + b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(rows).digest()).ljust(size, b"\xff")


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

    def make_image(self):
        image = bytearray(112)
        image[0:2] = b"\xe9\x01"
        struct.pack_into("<H", image, 12, 9)
        struct.pack_into("<I", image, 28, 64)
        image[32:36] = bytes.fromhex("3254cdab")
        checksum = 0xef
        for value in image[32:96]:
            checksum ^= value
        image[111] = checksum
        return image

    def test_downloaded_image_and_partition(self):
        image = self.make_image()
        table = make_table((0, 0, 0x10000, 0x100000))
        self.entry = p.prepare_entry(self.entry, image, table)
        self.assertEqual(self.entry["partition_entries_sha256"], v.digest(table[:32]))
        with patch.object(v, "download", side_effect=[image, table]):
            v.validate_entry(self.entry, fetch=True)
        with patch.object(v, "download", side_effect=[image, table[:-1] + b"x"]):
            with self.assertRaises(ValueError):
                v.validate_entry(self.entry, fetch=True)

    def test_unsafe_source_urls(self):
        repo = self.entry["repository"]
        for key, value in [
            ("repository", "https://username@github.com/OWNER/PROJECT"),
            ("documentation", "https://github.com/OTHER/PROJECT#readme"),
            ("documentation", repo + "/%2e%2e/other"),
            ("image_url", repo + "/releases/download/v1.0/%2fapp"),
            ("image_url", repo + "/releases/download/v1.0/app?other"),
            ("partition_url", repo + "/releases/download/v2.0/partitions.bin"),
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                v.validate_entry({**self.entry, key: value})

    def test_review_is_bound_to_image(self):
        for key in ("hardware_test_url", "publisher_verification_url"):
            review = {key: "https://github.com/a/b/issues/42", "hardware_test_board": self.entry["board"]}
            self.entry["review"] = review
            with self.assertRaises(ValueError):
                v.validate_entry(self.entry)
            review["image_sha256"] = "1" * 64
            with self.assertRaises(ValueError):
                v.validate_entry(self.entry)
            review["image_sha256"] = self.entry["image_sha256"]
            v.validate_entry(self.entry)

    def test_bounds_and_duplicate_fields(self):
        for raw in (b" " * (v.INDEX_LIMIT + 1), b'{"schema_version":1,"firmware":[],"firmware":[]}',
                    json.dumps({"schema_version": 1, "firmware": [{}] * 1001}).encode()):
            with self.assertRaises(ValueError):
                v.validate_index(raw)

    def test_revoke_before_download(self):
        index = dict(schema_version=1, firmware=[self.entry])
        self.assertEqual(v.validate_index(json.dumps(index).encode()), 1)
        for hashes in (["0" * 64], ["x"], "1" * 64, ["1" * 64] * 2):
            with patch.object(v, "download") as download, self.assertRaises(ValueError):
                v.validate_index(json.dumps(dict(index, revoked=hashes)).encode(), fetch=True)
            download.assert_not_called()

    def test_image_header_and_trailer(self):
        for offset, value in [(3, 0x30), (12, 5), (23, 2), (23, 1), (32, 0), (111, 0)]:
            image = self.make_image()
            image[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                v.validate_image(image, "ESP32-S3", 0x400000)
        image = self.make_image()
        image[23] = 1
        image.extend(hashlib.sha256(image).digest())
        v.validate_image(image, "ESP32-S3", 0x400000)
        with self.assertRaises(ValueError):
            v.validate_image(image + b"\x00", "ESP32-S3", 0x400000)
        image[-1] ^= 1
        with self.assertRaises(ValueError):
            v.validate_image(image, "ESP32-S3", 0x400000)

    def test_prepare_checks_full_partition_table(self):
        app = (0, 0x10, 0x10000, 0x100000)
        table = make_table(app, size=4096)
        p.prepare_entry(self.entry, self.make_image(), table)
        damaged = bytearray(table)
        damaged[48] ^= 1
        for case in (damaged, table[:-1], table[:64], table[:-1] + b"x",
                     make_table((0, 0x20, 0x10000, 0x100000)),
                     make_table((1, 0, 0x10000, 0x100000)),
                     make_table((1, 2, 0x8000, 0x1000), app),
                     make_table((1, 2, 0x9001, 0x1000), app),
                     make_table((0, 0, 0x10000, 0x100001)),
                     make_table(app, (0, 0x11, 0x111000, 0x100000)),
                     make_table(app, (0, 0x11, 0x100000, 0x100000))):
            with self.assertRaises(ValueError):
                p.prepare_entry(self.entry, self.make_image(), case)
        with self.assertRaises(ValueError):
            v.validate_table(table, 0x400000, ["0x10000"], 0x100001)
        with self.assertRaises(ValueError):
            p.prepare_entry(self.entry, self.make_image() + b"x", table)


if __name__ == "__main__":
    unittest.main()
