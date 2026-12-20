import argparse
import hashlib
import json
import re
import struct
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX_LIMIT = 1024 * 1024
IMAGE_LIMIT = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
         "github-releases.githubusercontent.com"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def github_path(url):
    check(isinstance(url, str) and url.startswith("https://github.com/") and
          re.fullmatch(r"[!-~]{1,2048}", url) and "\\" not in url, "Invalid GitHub URL")
    path = urllib.parse.urlsplit(url).path
    check(not re.search(r"%(?![a-fA-F0-9]{2})", path), "Invalid URL encoding")
    parts = path[1:].split("/")
    for part in parts:
        value = urllib.parse.unquote(part, errors="strict")
        check(value not in ("", ".", "..") and not re.search(r"[/\\%\x00-\x1f\x7f]", value),
              "Invalid GitHub path component")
    return parts


def asset_url(url, repo):
    parts = github_path(url)
    check("?" not in url and "#" not in url and len(parts) == 6 and
          parts[:4] == repo + ["releases", "download"], "Expected source GitHub release asset")
    return parts[4]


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


def validate_image(image, chip, flash_bytes):
    check(64 <= len(image) <= min(IMAGE_LIMIT, flash_bytes) and image[0] == 0xe9 and
          1 <= image[1] <= 16 and image[23] in (0, 1), "Invalid ESP image header")
    check(0x100000 << (image[3] >> 4) <= flash_bytes, "Image header exceeds target flash")
    check(struct.unpack_from("<H", image, 12)[0] == {"ESP32-C3": 5, "ESP32-S3": 9}[chip], "Chip mismatch")
    check(struct.unpack_from("<I", image, 28)[0] >= 4 and image[32:36] == bytes.fromhex("3254cdab"),
          "Expected an application image")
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
    check(len(image) == at + 1 + 32 * image[23], "Unexpected image trailer")
    if image[23]:
        check(at + 33 <= len(image) and hashlib.sha256(image[:at+1]).digest() == image[at+1:at+33],
              "Appended image hash mismatch")


def validate_metadata(e):
    check(isinstance(e, dict), "Invalid entry")
    for key in ("id", "name", "version", "creator", "description", "license", "board"):
        check(isinstance(e.get(key), str) and e[key].strip() and len(e[key]) <= 500, "Invalid " + key)
    check(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", e["id"]), "Invalid id")
    repo = github_path(e.get("repository"))
    check(len(repo) == 2 and re.fullmatch(r"[A-Za-z0-9-]+", repo[0]) and
          re.fullmatch(r"[A-Za-z0-9_.-]+", repo[1]) and
          e["repository"] == "https://github.com/" + "/".join(repo), "Invalid repository")
    check(github_path(e.get("documentation"))[:2] == repo, "Documentation must use the source repository")
    for key in ("image_sha256", "partition_sha256"):
        check(isinstance(e.get(key), str) and SHA256.fullmatch(e[key]), "Invalid " + key)
    check(e.get("chip") in ("ESP32-C3", "ESP32-S3"), "Unsupported chip")
    size = e.get("flash_bytes")
    check(type(size) is int and 0x100000 <= size <= 0x2000000 and size % 4096 == 0, "Invalid flash size")
    offsets = e.get("allowed_offsets")
    check(isinstance(offsets, list) and 1 <= len(offsets) <= 16, "Invalid offsets")
    for o in offsets:
        check(isinstance(o, str) and re.fullmatch(r"0x[0-9a-fA-F]+", o)
              and 0x10000 <= int(o, 16) < size and int(o, 16) % 0x10000 == 0, "Invalid offset")
    check(len({int(o, 16) for o in offsets}) == len(offsets), "Duplicate offset")
    check(isinstance(e.get("requirements"), list) and all(isinstance(x, str) and len(x) <= 200
          for x in e["requirements"]), "Invalid requirements")
    review = e.get("review", {})
    check(isinstance(review, dict), "Invalid review")
    for key in ("hardware_test_url", "publisher_verification_url"):
        if key in review:
            check(len(github_path(review[key])) >= 3, "Invalid review evidence URL")
            check(review.get("image_sha256") == e["image_sha256"], "Review must match this exact image")
    if "hardware_test_url" in review:
        check(review.get("hardware_test_board") == e["board"], "Hardware test board must match entry")
    tag = asset_url(e.get("image_url"), repo)
    check(asset_url(e.get("partition_url"), repo) == tag and e["image_url"] != e["partition_url"],
          "Expected distinct assets from one release")


def validate_entry(e, fetch=False):
    validate_metadata(e)
    fingerprint = e.get("partition_entries_sha256")
    check(isinstance(fingerprint, str) and SHA256.fullmatch(fingerprint), "Invalid partition_entries_sha256")
    if not fetch:
        return
    size = e["flash_bytes"]
    image = download(e["image_url"], min(size, IMAGE_LIMIT))
    check(digest(image) == e["image_sha256"], "Image hash mismatch")
    validate_image(image, e["chip"], size)
    table = download(e["partition_url"], 4096)
    check(digest(table) == e["partition_sha256"], "Partition file hash mismatch")
    check(validate_table(table, size, e["allowed_offsets"], len(image)) == fingerprint,
          "Partition fingerprint mismatch")


def validate_table(table, size, offsets, image_size):
    check(len(table) in (3072, 4096), "Partition table must contain 3072 or 4096 bytes")
    pos, slots, last_end = 0, {}, 0x9000
    while pos < 3072 and table[pos:pos+2] == b"\xaa\x50":
        typ, subtype = table[pos+2:pos+4]
        start, length = struct.unpack_from("<II", table, pos+4)
        check(start >= last_end and length > 0 and start + length <= size and
              start % 4096 == length % 4096 == 0, "Invalid partition order, alignment or size")
        last_end = start + length
        if typ == 0:
            check((subtype == 0 or 0x10 <= subtype <= 0x1f) and start % 0x10000 == 0,
                  "Invalid application subtype or alignment")
            slots[start] = length
        pos += 32
    check(0 < pos < 3072 and table[pos:pos+16] == b"\xeb\xeb" + b"\xff"*14, "Missing partition checksum marker")
    check(table[pos+16:pos+32] == hashlib.md5(table[:pos]).digest(), "Invalid partition MD5")
    check(all(b == 0xff for b in table[pos+32:]), "Invalid partition padding")
    check(all(slots.get(int(o, 16), 0) >= image_size for o in offsets), "Image does not fit permitted app slots")
    return digest(table[:pos])


def unique_fields(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def validate_index(raw, fetch=False):
    check(len(raw) <= INDEX_LIMIT, "Catalog exceeds 1 MiB")
    index = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    check(isinstance(index, dict) and type(index.get("schema_version")) is int and
          index["schema_version"] == 1 and isinstance(index.get("firmware"), list), "Unsupported index")
    check(len(index["firmware"]) <= 1000, "Catalog exceeds 1000 entries")
    revoked = index.get("revoked", [])
    check(isinstance(revoked, list) and all(isinstance(h, str) and SHA256.fullmatch(h) for h in revoked)
          and len(set(revoked)) == len(revoked), "Invalid revocation list")
    ids = set()
    for entry in index["firmware"]:
        validate_entry(entry)
        check(entry["image_sha256"] not in revoked, "Revoked image in active catalog")
        check(entry["id"] not in ids, "Duplicate id")
        ids.add(entry["id"])
    if fetch:
        for entry in index["firmware"]:
            validate_entry(entry, fetch=True)
    return len(ids)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    with (ROOT / "index.json").open("rb") as stream:
        count = validate_index(stream.read(INDEX_LIMIT + 1), args.download)
    print(f"Validated {count} entries")


if __name__ == "__main__":
    main()
