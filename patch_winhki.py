#!/usr/bin/env python3
"""Create patched analysis copies of WinHKI 1.3e, WinHKI 1.84 and WinHKI 1.2f.

The patched binaries are written to a separate output directory; files under
``orig/`` are only read and never modified.

Patches:
  winhki13e.exe (WinHKI V1.3e Freeware)
    - Allow HKI2/HKI3 (and other restricted compression types) to be selected
      by skipping the registration/reset block in TfrmAdd_rgComprAlgClick.
    - Map HKI2 (radio index 1) to CompressionAlgorithm=2 (PPMd), while HKI1
      still maps to 1 and HKI3 keeps the default 0 (deflate).
    - Skip the random 1-in-10 "Please register WinHKI!" dialog at the start of
      TfrmAdd_btnOKClick.
    - Skip the signature registration warning in TfrmAdd_btnOKClick.
    - Make the Signature-tab Register button (TfrmAdd_Button4Click) a no-op,
      since the freeware build only contains a registration message there.

  winhki12f_unpacked.exe (reconstructed WinHKI V1.2f Freeware)
    - Allow HKI2/HKI3 selection by skipping the registration/reset block in
      TfrmAdd_rgComprAlgClick.
    - Map HKI1/HKI2/HKI3 to compression algorithms 1/2/0 (bzip2/PPMd/deflate).
    - Skip both random 1-in-5 registration nags (TfrmAdd_btnOKClick and
      Tfrm2add_btnOKClick).
    - Skip both signature registration warnings (TfrmAdd_btnOKClick and
      Tfrm2add_btnOKClick).
    - Make both Signature-tab Register buttons (TfrmAdd_Button4Click and
      Tfrm2add_Button4Click) no-ops.

  WinHKI.exe (WinHKI V1.84)
    - Point the initial license-status string at the existing
      "Company License" literal so all StrLen(off_679C7C) checks see a
      licensed/Pro build.
"""

import argparse
import hashlib
import os
import shutil
import sys
import tempfile


class Patch:
    def __init__(self, name, offset, expected_hex, replacement_hex):
        self.name = name
        self.offset = offset
        self.expected = bytes.fromhex(expected_hex)
        self.replacement = bytes.fromhex(replacement_hex)


PATCHES = {
    "winhki13e.exe": [
        Patch(
            "allow HKI2/HKI3 selection (TfrmAdd_rgComprAlgClick)",
            0x136155,
            "8b45fc8b80",
            "e997010000",
        ),
        Patch(
            "map HKI2 to PPMd / CompressionAlgorithm=2 (TfrmAdd_btnOKClick)",
            0x1320D8,
            "83e801730cb201",
            "83f802730c4092",
        ),
        Patch(
            "remove random 1-in-10 registration nag (TfrmAdd_btnOKClick)",
            0x13044C,
            "e82318edff",
            "e921010000",
        ),
        Patch(
            "remove signature registration warning (TfrmAdd_btnOKClick)",
            0x1316EA,
            "8b45fc8b80",
            "e91e010000",
        ),
        Patch(
            "stub signature Register button (TfrmAdd_Button4Click)",
            0x136A48,
            "558bec",
            "31c0c3",
        ),
    ],
    "winhki12f_unpacked.exe": [
        Patch(
            "allow HKI2/HKI3 selection (TfrmAdd_rgComprAlgClick)",
            0x105FA7,
            "8b45fc8b80",
            "e9b2000000",
        ),
        Patch(
            "map HKI1/HKI2 to bzip2/PPMd, keep HKI3 deflate (TfrmAdd_btnOKClick)",
            0x103CA6,
            "83e801730cb201",
            "83f802730c4092",
        ),
        Patch(
            "remove random 1-in-5 registration nag (TfrmAdd_btnOKClick)",
            0x10358D,
            "753d",
            "eb3d",
        ),
        Patch(
            "remove random 1-in-5 registration nag (Tfrm2add_btnOKClick)",
            0x0F1611,
            "753d",
            "eb3d",
        ),
        Patch(
            "remove signature registration warning (TfrmAdd_btnOKClick)",
            0x1036E5,
            "753d",
            "eb3d",
        ),
        Patch(
            "remove signature registration warning (Tfrm2add_btnOKClick)",
            0x0F1769,
            "753d",
            "eb3d",
        ),
        Patch(
            "stub signature Register button (TfrmAdd_Button4Click)",
            0x106328,
            "558bec",
            "31c0c3",
        ),
        Patch(
            "stub signature Register button (Tfrm2add_Button4Click)",
            0x0F3C2C,
            "558bec",
            "31c0c3",
        ),
    ],
    "WinHKI.exe": [
        Patch(
            "set initial license string to Company License",
            0x278A7C,
            "d46b6400",
            "a4076500",
        ),
    ],
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_binary(src_path, dst_path, patches):
    if not os.path.isfile(src_path):
        raise FileNotFoundError(src_path)
    with open(src_path, "rb") as f:
        data = bytearray(f.read())

    for patch in patches:
        end = patch.offset + len(patch.expected)
        actual = bytes(data[patch.offset:end])
        if actual != patch.expected:
            raise ValueError(
                "%s: unexpected bytes at 0x%X for %r: got %s, expected %s"
                % (
                    src_path,
                    patch.offset,
                    patch.name,
                    actual.hex(),
                    patch.expected.hex(),
                )
            )
        data[patch.offset:end] = patch.replacement

    with open(dst_path, "wb") as f:
        f.write(data)

    print("Patched %s -> %s" % (src_path, dst_path))
    for patch in patches:
        print(
            "  [0x%06X] %s: %s -> %s"
            % (
                patch.offset,
                patch.name,
                patch.expected.hex(),
                patch.replacement.hex(),
            )
        )
    print("  sha256 %s" % sha256_file(dst_path))


def main(argv=None):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-dir",
        default=os.path.join(script_dir, "orig"),
        help="directory containing the original WinHKI executables (default: orig/)",
    )
    parser.add_argument(
        "--output-dir",
        default=os.path.join(tempfile.gettempdir(), "winhki-patched"),
        help="directory for patched copies (default: <temp>/winhki-patched)",
    )
    parser.add_argument(
        "--no-sfx-stub",
        action="store_true",
        help="do not copy hki12f.sfx to hki.sfx next to the patched 1.3e binary",
    )
    args = parser.parse_args(argv)

    source_dir = os.path.abspath(args.source_dir)
    output_dir = os.path.abspath(args.output_dir)
    os.makedirs(output_dir, exist_ok=True)

    for exe_name, patches in PATCHES.items():
        src_path = os.path.join(source_dir, exe_name)
        dst_name = exe_name
        if exe_name == "winhki12f_unpacked.exe":
            alt_path = os.path.join(source_dir, "patched", exe_name)
            if not os.path.isfile(src_path) and os.path.isfile(alt_path):
                src_path = alt_path
            dst_name = "winhki12f_unlocked.exe"
        if exe_name == "winhki12f_unpacked.exe" and not os.path.isfile(src_path):
            print("Note: %s not found; skipped 1.2f patches" % src_path)
            continue
        patch_binary(
            src_path,
            os.path.join(output_dir, dst_name),
            patches,
        )

    if not args.no_sfx_stub:
        stub_src = os.path.join(source_dir, "hki12f.sfx")
        stub_dst = os.path.join(output_dir, "hki.sfx")
        if os.path.isfile(stub_src):
            shutil.copyfile(stub_src, stub_dst)
            print("Copied %s -> %s" % (stub_src, stub_dst))
        else:
            print("Note: %s not found; SFX creation from 1.3e was not enabled" % stub_src)

    print("Original files were not modified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
