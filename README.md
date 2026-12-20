# ESP32 Community Firmware

Shared public catalog for ESP32 Flasher Workbench and Bit Pirate Companion. Entries link to versioned releases from their original publishers.

## Submit firmware

Open a [firmware submission](https://github.com/l3ad3r1/esp32-community-firmware/issues/new?template=firmware.yml), or fork this repository and add an entry to `index.json` in a pull request. Include source, license, hardware requirements, installation instructions, the app image and matching partition table. See [the example](examples/entry.json).

Run `python tools/validate.py --download` before submitting. Maintainers review submissions before merging. Updated apps load a signed catalog after maintainer approval and validation.

## Build and prepare a release

For PlatformIO projects, run `pio run -e <environment>`. The app and partition table are normally in `.pio/build/<environment>/firmware.bin` and `partitions.bin`. The [example workflow](examples/platformio-build.yml) can build these in your own GitHub repository.

Publish both files in a versioned GitHub release from your source repository. Copy [the metadata example](examples/entry.json), replace every placeholder and set the two release URLs. Then generate the hashes with

```sh
python tools/prepare.py --metadata my-metadata.json --image firmware.bin --partitions partitions.bin --output my-entry.json
```

Add the resulting object to the `firmware` array in `index.json` and open a pull request. Include the build instructions, exact board configuration and license. Other build systems can supply the same two artifacts.

## Validation

CI checks metadata, release URLs, image hashes and chip IDs, partition fingerprints and permitted app offsets. These checks cannot establish that firmware is safe or boots. Test the named board separately. The partition fingerprint is SHA-256 of the 32-byte entries before the partition table MD5 marker.

Apps must verify the connected chip, flash size, installed table and slot, back up flash and verify writes. Each creator retains their rights and license.

Maintainers may add a `review` object with `hardware_test_board`, `hardware_test_url` and/or `publisher_verification_url` after checking the evidence. Include image_sha256 in every review. Contributors should provide evidence in the pull request. Reviewers must remove unsupported claims. These labels describe the recorded review, and do not guarantee that firmware will boot.

## Credits

Built for [ESP Flasher](https://github.com/Dzarda7/esp-flasher-android) by Jaroslav Burian and [ESP32 Bit Pirate](https://github.com/geo-tp/ESP32-Bit-Pirate) by geo-tp. Each entry links to its creator and source.

## Publication

Review the metadata, artifacts and evidence. After validation passes on main, the designated Windows signer runs pwsh tools/sign.ps1 from a clean trusted checkout. The non-exportable ECDSA key lives in the signer’s Windows user key store. Never put the private key in CI. Upload the resulting catalog.sig to a new GitHub release tagged catalog-<timestamp> on the checked commit and mark it latest. Keep old releases for audit. Renew within 90 days. New apps reject expired or older-than-cached snapshots. Loss of the key requires a new public key distributed through an app update.

To withdraw an image, remove its entry, add its lowercase SHA-256 to the revoked list and sign a new release. Prior app versions consume the legacy index and should be upgraded. Revocation cannot recall previously exported files. The old S3 Workbench binary was delisted because it includes a builder-specific filesystem path.
