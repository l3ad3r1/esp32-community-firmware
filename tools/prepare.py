"""Prepare a catalog entry from local build outputs and a published release URL."""
import argparse
import json
from pathlib import Path
from validate import (IMAGE_LIMIT, INDEX_LIMIT, check, digest, unique_fields, validate_image,
                      validate_metadata, validate_table)


def bounded_read(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    check(len(data) <= limit, f"{path.name} exceeds size limit")
    return data


def prepare_entry(metadata, image, table):
    check(isinstance(metadata, dict), "Invalid metadata")
    entry = dict(metadata, image_sha256=digest(image), partition_sha256=digest(table))
    validate_metadata(entry)
    validate_image(image, entry["chip"], entry["flash_bytes"])
    entry["partition_entries_sha256"] = validate_table(
        table, entry["flash_bytes"], entry["allowed_offsets"], len(image))
    return entry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--partitions", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    metadata = json.loads(bounded_read(args.metadata, INDEX_LIMIT).decode("utf-8"), object_pairs_hook=unique_fields)
    entry = prepare_entry(metadata, bounded_read(args.image, IMAGE_LIMIT), bounded_read(args.partitions, 4096))
    args.output.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
