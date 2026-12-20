"""Prepare a catalog entry from local build outputs and a published release URL."""
import argparse
import json
from pathlib import Path
from validate import digest, validate_entry, validate_image


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--partitions", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    entry = json.loads(args.metadata.read_text(encoding="utf-8"))
    image, table = args.image.read_bytes(), args.partitions.read_bytes()
    validate_image(image, entry["chip"])
    end = 0
    while end + 32 <= len(table) and table[end:end+2] == b"\xaa\x50":
        end += 32
    if not end or end + 32 > len(table) or table[end:end+2] != b"\xeb\xeb":
        raise ValueError("Missing partition checksum marker")
    entry.update(image_sha256=digest(image), partition_sha256=digest(table),
                 partition_entries_sha256=digest(table[:end]))
    validate_entry(entry)
    args.output.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
