import argparse
import hashlib
import json
import re
import struct
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
         "github-releases.githubusercontent.com"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def asset_url(url, repo):
    p = urllib.parse.urlsplit(url)
    check(p.scheme == "https" and p.netloc == "github.com" and not p.query and not p.fragment
          and p.path.startswith("/" + repo + "/releases/download/"), "Expected source GitHub release asset")


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlsplit(newurl)
        check(p.scheme == "https" and p.netloc in HOSTS, "Untrusted redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, limit):
    opener = urllib.request.build_opener(Redirect())
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "esp32-community-validator"}), timeout=60) as res:
        data = res.read(limit + 1)
    check(len(data) <= limit, "Asset exceeds size limit")
    return data


def validate_image(image, chip):
    check(len(image) >= 64 and image[0] == 0xe9 and 1 <= image[1] <= 16, "Invalid ESP image header")
    check(struct.unpack_from("<H", image, 12)[0] == {"ESP32-C3": 5, "ESP32-S3": 9}[chip], "Chip mismatch")
    check(image[32:36] == bytes.fromhex("3254cdab"), "Expected an application image")
    pos, checksum = 24, 0xef
    for _ in range(image[1]):
        check(pos + 8 <= len(image), "Truncated segment header")
        length = struct.unpack_from("<I", image, pos + 4)[0]
        pos += 8
        check(length <= len(image) - pos, "Truncated segment")
        for value in image[pos:pos+length]:
            checksum ^= value
        pos += length
    at = ((pos + 16) // 16) * 16 - 1
    check(at < len(image) and image[at] == checksum, "Image checksum mismatch")
    if image[23]:
        check(at + 33 <= len(image) and hashlib.sha256(image[:at+1]).digest() == image[at+1:at+33],
              "Appended image hash mismatch")


def validate_entry(e, fetch=False):
    for key in ("id", "name", "version", "creator", "description", "license", "board"):
        check(isinstance(e.get(key), str) and 0 < len(e[key]) <= 500, "Invalid " + key)
    check(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", e["id"]), "Invalid id")
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", e["repository"])
    check(match, "Invalid repository")
    repo = "/".join(match.groups())
    doc = urllib.parse.urlsplit(e["documentation"])
    check(doc.scheme == "https" and doc.netloc == "github.com", "Invalid documentation")
    for key in ("image_sha256", "partition_sha256", "partition_entries_sha256"):
        check(isinstance(e.get(key), str) and re.fullmatch(r"[0-9a-f]{64}", e[key]), "Invalid " + key)
    check(e["chip"] in ("ESP32-C3", "ESP32-S3"), "Unsupported chip")
    size = e["flash_bytes"]
    check(type(size) is int and 0x100000 <= size <= 0x2000000 and size % 4096 == 0, "Invalid flash size")
    offsets = e["allowed_offsets"]
    check(isinstance(offsets, list) and 1 <= len(offsets) <= 16 and len(set(offsets)) == len(offsets), "Invalid offsets")
    for o in offsets:
        check(isinstance(o, str) and re.fullmatch(r"0x[0-9a-fA-F]+", o)
              and 0x10000 <= int(o, 16) < size and int(o, 16) % 0x10000 == 0, "Invalid offset")
    check(isinstance(e["requirements"], list) and all(isinstance(x, str) and len(x) <= 200
          for x in e["requirements"]), "Invalid requirements")
    review = e.get("review", {})
    check(isinstance(review, dict), "Invalid review")
    for key in ("hardware_test_url", "publisher_verification_url"):
        if key in review:
            url = urllib.parse.urlsplit(review[key])
            check(url.scheme == "https" and url.netloc == "github.com", "Invalid review evidence URL")
    if "hardware_test_url" in review:
        check(review.get("hardware_test_board") == e["board"], "Hardware test board must match entry")
    asset_url(e["image_url"], repo)
    asset_url(e["partition_url"], repo)
    if not fetch:
        return
    image = download(e["image_url"], min(size, 16 * 1024 * 1024))
    check(digest(image) == e["image_sha256"], "Image hash mismatch")
    validate_image(image, e["chip"])
    table = download(e["partition_url"], 4096)
    check(digest(table) == e["partition_sha256"], "Partition file hash mismatch")
    pos, slots, ranges = 0, {}, []
    while pos + 32 <= len(table) and table[pos:pos+2] == b"\xaa\x50":
        typ = table[pos+2]
        start, length = struct.unpack_from("<II", table, pos+4)
        check(start >= 0x9000 and length > 0 and start + length <= size, "Invalid partition bounds")
        check(not any(start < b and start+length > a for a, b in ranges), "Overlapping partitions")
        ranges.append((start, start+length))
        if typ == 0:
            slots[start] = length
        pos += 32
    check(pos > 0 and pos + 32 <= len(table) and table[pos:pos+2] == b"\xeb\xeb", "Missing partition checksum marker")
    check(table[pos+16:pos+32] == hashlib.md5(table[:pos]).digest(), "Invalid partition MD5")
    check(digest(table[:pos]) == e["partition_entries_sha256"], "Partition fingerprint mismatch")
    check(all(slots.get(int(o, 16), 0) >= len(image) for o in offsets), "Image does not fit permitted app slots")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
    check(index["schema_version"] == 1 and isinstance(index["firmware"], list), "Unsupported index")
    ids = set()
    for entry in index["firmware"]:
        validate_entry(entry, args.download)
        check(entry["id"] not in ids, "Duplicate id")
        ids.add(entry["id"])
    print(f"Validated {len(ids)} entries")


if __name__ == "__main__":
    main()
