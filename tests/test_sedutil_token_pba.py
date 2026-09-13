"""Tests for sedutil_token_pba.py against fully synthetic PBA images.

No sedutil code, binaries, or images are used. The synthetic image is a
minimal GPT disk with a FAT16 ESP containing /EFI/boot/rootfs.cpio.xz whose
cpio archive holds a fake /sbin/linuxpba, which is everything the
personalizer requires of a base image.
"""

import gzip
import io
import lzma
import os
import stat
import struct
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sedutil_token_pba as stp

SECTOR = 512
REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "pba" / "S99PBA.sh"


def lfn_entries(long_name: str) -> bytes:
    """Build on-disk FAT long-filename directory entries (highest sequence first)."""
    units = [ord(c) for c in long_name] + [0x0000]
    while len(units) % 13:
        units.append(0xFFFF)
    count = len(units) // 13
    out = b""
    for seq in range(count, 0, -1):
        chunk = units[(seq - 1) * 13:seq * 13]
        payload = b"".join(struct.pack("<H", u) for u in chunk)
        e = bytearray(32)
        e[0] = seq | (0x40 if seq == count else 0)
        e[11] = 0x0F
        e[1:11] = payload[0:10]
        e[14:26] = payload[10:22]
        e[28:32] = payload[22:26]
        out += bytes(e)
    return out


def dir_entry(short8: bytes, ext3: bytes, attr: int, cluster: int, size: int) -> bytes:
    e = bytearray(32)
    e[0:8] = short8
    e[8:11] = ext3
    e[11] = attr
    e[20:22] = struct.pack("<H", (cluster >> 16) & 0xFFFF)
    e[26:28] = struct.pack("<H", cluster & 0xFFFF)
    e[28:32] = struct.pack("<I", size)
    return bytes(e)


# The stock ChubbyAnt S99PBA.sh, byte-identical across build variants since 2017.
STOCK_S99 = b"#!/bin/sh\nclear\n/sbin/linuxpba 2>/tmp/pbaerror.log\n"


def build_rootfs_xz(include_linuxpba: bool = True, include_s99: bool = True,
                    s99_body: bytes = STOCK_S99, more_entries: tuple = ()) -> bytes:
    entries: list[stp.CpioEntry] = []

    def add(name: str, data: bytes, mode: int) -> None:
        fields = [0] * 13
        fields[0] = len(entries) + 1
        fields[1] = mode
        fields[4] = 1
        entries.append(stp.CpioEntry(name=name, fields=fields, data=data))

    add("sbin", b"", stat.S_IFDIR | 0o755)
    if include_linuxpba:
        add("sbin/linuxpba", b"\x7fELF fake linuxpba for tests\n", stat.S_IFREG | 0o755)
    add("etc", b"", stat.S_IFDIR | 0o755)
    add("etc/init.d", b"", stat.S_IFDIR | 0o755)
    if include_s99:
        add("etc/init.d/S99PBA.sh", s99_body, stat.S_IFREG | 0o755)
    for name, data, mode in more_entries:
        add(name, data, mode)
    add("TRAILER!!!", b"", 0)
    cpio = stp.CpioNewc(entries).to_bytes()
    return lzma.compress(cpio, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)


def build_synthetic_pba(rootfs_xz: bytes, kernel: bytes = b"") -> bytes:
    # FAT16 requires >= 4085 clusters; 4200 one-sector clusters keeps the
    # image around 2 MiB while leaving plenty of free space for growth.
    spc, rsv, nfats, root_entries, spf, data_clusters = 1, 1, 1, 64, 17, 4200
    root_secs = (root_entries * 32 + SECTOR - 1) // SECTOR
    totsec = rsv + nfats * spf + root_secs + data_clusters
    part_first_lba = 34
    part_last_lba = part_first_lba + totsec - 1
    img = bytearray((part_last_lba + 1) * SECTOR)

    img[510:512] = b"\x55\xaa"  # protective MBR signature

    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    hdr[56:72] = uuid.uuid4().bytes_le
    hdr[72:80] = struct.pack("<Q", 2)   # partition array LBA
    hdr[80:84] = struct.pack("<I", 8)   # entry count
    hdr[84:88] = struct.pack("<I", 128)  # entry size
    img[SECTOR:SECTOR + 92] = hdr

    e = bytearray(128)
    e[0:16] = stp.EFI_PARTITION_TYPE.bytes_le
    e[16:32] = uuid.uuid4().bytes_le
    e[32:40] = struct.pack("<Q", part_first_lba)
    e[40:48] = struct.pack("<Q", part_last_lba)
    e[56:128] = "EFI System".encode("utf-16le").ljust(72, b"\x00")
    img[2 * SECTOR:2 * SECTOR + 128] = e

    part_off = part_first_lba * SECTOR
    bs = bytearray(SECTOR)
    bs[11:13] = struct.pack("<H", SECTOR)
    bs[13] = spc
    bs[14:16] = struct.pack("<H", rsv)
    bs[16] = nfats
    bs[17:19] = struct.pack("<H", root_entries)
    bs[19:21] = struct.pack("<H", totsec)
    bs[22:24] = struct.pack("<H", spf)
    bs[510:512] = b"\x55\xaa"
    img[part_off:part_off + SECTOR] = bs

    fat_off = part_off + rsv * SECTOR

    def set_fat(c: int, v: int) -> None:
        img[fat_off + 2 * c:fat_off + 2 * c + 2] = struct.pack("<H", v)

    set_fat(0, 0xFFF8)
    set_fat(1, 0xFFFF)
    set_fat(2, 0xFFFF)  # /EFI directory
    set_fat(3, 0xFFFF)  # /EFI/boot directory

    root_off = part_off + (rsv + nfats * spf) * SECTOR
    data_off = root_off + root_secs * SECTOR

    def clus_off(c: int) -> int:
        return data_off + (c - 2) * spc * SECTOR

    img[root_off:root_off + 32] = dir_entry(b"EFI     ", b"   ", 0x10, 2, 0)
    img[clus_off(2):clus_off(2) + 32] = dir_entry(b"BOOT    ", b"   ", 0x10, 3, 0)

    file_clusters = max(1, -(-len(rootfs_xz) // (spc * SECTOR)))
    chain = list(range(4, 4 + file_clusters))
    for i, c in enumerate(chain):
        set_fat(c, chain[i + 1] if i + 1 < len(chain) else 0xFFFF)
    boot_dir = lfn_entries("rootfs.cpio.xz") + dir_entry(b"ROOTFS~1", b"XZ ", 0x20, 4, len(rootfs_xz))
    padded = rootfs_xz + b"\x00" * (file_clusters * spc * SECTOR - len(rootfs_xz))
    img[clus_off(4):clus_off(4) + len(padded)] = padded
    if kernel:
        # A kernel image, for --slim-rootfs to read its build config from.
        # A plain 8.3 name is enough: path lookups are case-insensitive.
        kstart = 4 + file_clusters
        kclusters = max(1, -(-len(kernel) // (spc * SECTOR)))
        kchain = list(range(kstart, kstart + kclusters))
        for i, c in enumerate(kchain):
            set_fat(c, kchain[i + 1] if i + 1 < len(kchain) else 0xFFFF)
        boot_dir += dir_entry(b"BZIMAGE ", b"   ", 0x20, kstart, len(kernel))
        kpadded = kernel + b"\x00" * (kclusters * spc * SECTOR - len(kernel))
        img[clus_off(kstart):clus_off(kstart) + len(kpadded)] = kpadded
    img[clus_off(3):clus_off(3) + len(boot_dir)] = boot_dir
    return bytes(img)


class ShareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name)

    def test_roundtrip(self):
        password = stp.validate_password("Correct Horse 42!")
        machine, unlock = stp.create_share_files(password, self.out)
        info = stp.verify_share_pair(machine, unlock)
        self.assertEqual(info["password_length"], len(password))

    def test_share_alone_is_not_password(self):
        password = stp.validate_password("hunter2hunter2")
        machine, unlock = stp.create_share_files(password, self.out)
        for share in (machine, unlock):
            self.assertNotIn(b"hunter2", share.read_bytes())

    def test_tampered_share_fails(self):
        password = stp.validate_password("pw123456")
        machine, unlock = stp.create_share_files(password, self.out)
        data = bytearray(unlock.read_bytes())
        data[stp.HEADER_LEN] ^= 0xFF  # corrupt record magic
        unlock.write_bytes(bytes(data))
        with self.assertRaises(stp.ToolError):
            stp.verify_share_pair(machine, unlock)

    def test_mismatched_machine_ids_fail(self):
        password = stp.validate_password("pw123456")
        machine, unlock = stp.create_share_files(password, self.out)
        other = self.out / "other"
        stp.create_share_files(password, other)
        with self.assertRaises(stp.ToolError):
            stp.verify_share_pair(machine, other / "UNLOCK.BIN")

    def test_unlock_out_keeps_shares_apart(self):
        password = stp.validate_password("RedirectTest99")
        build = self.out / "build"
        usb = self.out / "usbroot"
        usb.mkdir()
        machine, unlock = stp.create_share_files(
            password, build, unlock_out=usb / "SEDUTIL" / "UNLOCK.BIN")
        self.assertEqual(unlock, usb / "SEDUTIL" / "UNLOCK.BIN")
        self.assertFalse((build / "UNLOCK.BIN").exists())
        info = stp.verify_share_pair(machine, unlock)
        self.assertEqual(info["password_length"], len(password))

    def test_password_validation(self):
        with self.assertRaises(stp.ToolError):
            stp.validate_password("pässword")  # non-ASCII
        with self.assertRaises(stp.ToolError):
            stp.validate_password("")
        with self.assertRaises(stp.ToolError):
            stp.validate_password("x" * (stp.MAX_PASSWORD + 1))
        with self.assertRaises(stp.ToolError):
            stp.validate_password("tab\there")


class UsbFilesystemCheckTests(unittest.TestCase):
    """Mocks get_volume_filesystem so this doesn't depend on any real drive
    letter's actual filesystem -- exercises check_usb_filesystem's logic
    only."""

    def test_ntfs_rejected(self):
        with patch.object(stp, "get_volume_filesystem", return_value="NTFS"):
            with self.assertRaises(stp.ToolError):
                stp.check_usb_filesystem(Path("D:/"))

    def test_exfat_rejected(self):
        with patch.object(stp, "get_volume_filesystem", return_value="exFAT"):
            with self.assertRaises(stp.ToolError):
                stp.check_usb_filesystem(Path("D:/"))

    def test_fat32_accepted(self):
        with patch.object(stp, "get_volume_filesystem", return_value="FAT32"):
            stp.check_usb_filesystem(Path("D:/"))  # must not raise

    def test_fat16_accepted(self):
        with patch.object(stp, "get_volume_filesystem", return_value="FAT"):
            stp.check_usb_filesystem(Path("D:/"))  # must not raise

    def test_unknown_filesystem_not_blocked(self):
        # get_volume_filesystem returns None when it can't determine the
        # filesystem (not Windows, or the API call failed) -- best-effort,
        # must not block the caller in that case.
        with patch.object(stp, "get_volume_filesystem", return_value=None):
            stp.check_usb_filesystem(Path("D:/"))  # must not raise


class CpioTests(unittest.TestCase):
    def test_read_write_roundtrip(self):
        xz = build_rootfs_xz()
        cpio = lzma.decompress(xz)
        archive = stp.CpioNewc.read(cpio)
        self.assertTrue(archive.has("sbin/linuxpba"))
        reread = stp.CpioNewc.read(archive.to_bytes())
        self.assertEqual([e.name for e in reread.entries], [e.name for e in archive.entries])

    def test_upsert_and_ensure_dir(self):
        archive = stp.CpioNewc.read(lzma.decompress(build_rootfs_xz()))
        archive.ensure_dir("etc/sedutil")
        archive.upsert_file("sbin/sedtoken", b"payload", stat.S_IFREG | 0o755)
        archive.upsert_file("sbin/sedtoken", b"payload2", stat.S_IFREG | 0o755)  # overwrite
        reread = stp.CpioNewc.read(archive.to_bytes())
        entry = reread.find("sbin/sedtoken")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.data, b"payload2")
        self.assertEqual(reread.entries[-1].name, "TRAILER!!!")


class TransformTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        password = stp.validate_password("SyntheticTestPw1")
        self.machine, self.unlock = stp.create_share_files(password, self.dir)
        # Incompressible payload larger than the original rootfs forces the
        # FAT replacer down its cluster-growth path.
        self.sedtoken = self.dir / "sedtoken.bin"
        self.sedtoken.write_bytes(b"\x7fELF" + os.urandom(150_000))
        self.input_img = self.dir / "base.img"
        self.input_img.write_bytes(build_synthetic_pba(build_rootfs_xz()))

    def transform(self, input_path: Path):
        return stp.transform_image(
            input_path=input_path,
            machine_share_path=self.machine,
            sedtoken_path=self.sedtoken,
            script_path=SCRIPT_PATH,
            output=self.dir / "personalized",
            force=True,
        )

    def test_transform_and_verify(self):
        raw_out, gz_out, report_path, report = self.transform(self.input_img)
        self.assertTrue(report["guid_preserved"])
        self.assertEqual(report["input_size"], report["output_size"])
        self.assertTrue(report_path.exists())

        info = stp.inspect_image(raw_out, self.machine)
        for key in ("has_linuxpba", "has_sedtoken", "has_machine_share", "has_s99"):
            self.assertTrue(info[key], key)
        self.assertTrue(info["embedded_machine_share_matches_supplied"])
        self.assertFalse(info["s99_contains_old_temp_password_path"])
        self.assertEqual(info["sedtoken_sha256"], stp.sha256_file(self.sedtoken))

        # gz output decompresses to the raw output
        self.assertEqual(gzip.decompress(gz_out.read_bytes()), raw_out.read_bytes())

    def test_free_space_is_zeroed(self):
        # Plant junk in free clusters of the input, as if an earlier build had
        # left its old rootfs there. Use the last free clusters so the growing
        # rootfs doesn't allocate over them and they are still free afterward.
        raw = bytearray(self.input_img.read_bytes())
        fs = stp.Fat16Image(raw, stp.parse_gpt(bytes(raw)).first_lba * SECTOR)
        free = [c for c in range(2, fs.num_clusters + 2) if fs.get_next(c) == 0]
        planted = free[-50:]
        for c in planted:
            raw[fs.clus_off(c):fs.clus_off(c) + fs.cluster_size] = bytes([0xA5]) * fs.cluster_size
        dirty = self.dir / "dirty.img"
        dirty.write_bytes(bytes(raw))

        raw_out, _, _, report = self.transform(dirty)
        self.assertEqual(report["esp_free_bytes_zeroed"], len(planted) * fs.cluster_size)
        out = bytearray(raw_out.read_bytes())
        ofs = stp.Fat16Image(out, stp.parse_gpt(bytes(out)).first_lba * SECTOR)
        zero = bytes(ofs.cluster_size)
        for c in range(2, ofs.num_clusters + 2):
            if ofs.get_next(c) == 0:
                self.assertEqual(bytes(out[ofs.clus_off(c):ofs.clus_off(c) + ofs.cluster_size]), zero, c)

    def test_gzip_input(self):
        gz_in = self.dir / "base.img.gz"
        gz_in.write_bytes(gzip.compress(self.input_img.read_bytes()))
        raw_out, _, _, report = self.transform(gz_in)
        self.assertTrue(report["input_was_gzip"])
        self.assertTrue(stp.inspect_image(raw_out)["has_sedtoken"])

    def test_guids_preserved_exactly(self):
        before = stp.parse_gpt(self.input_img.read_bytes())
        raw_out, _, _, _ = self.transform(self.input_img)
        after = stp.parse_gpt(raw_out.read_bytes())
        self.assertEqual(before.disk_guid, after.disk_guid)
        self.assertEqual(before.first_part_unique_guid, after.first_part_unique_guid)

    def test_make_all_usb_end_to_end(self):
        usb = self.dir / "usb"
        usb.mkdir()
        outdir = self.dir / "ma-out"
        old_stdin = sys.stdin
        sys.stdin = io.StringIO("EndToEnd42!\n")
        try:
            rc = stp.main([
                "make-all",
                "--input", str(self.input_img),
                "--sedtoken", str(self.sedtoken),
                "--script", str(SCRIPT_PATH),
                "--out", str(outdir),
                "--usb", str(usb),
                "--password-stdin",
            ])
        finally:
            sys.stdin = old_stdin
        self.assertEqual(rc, 0)
        self.assertFalse((outdir / "UNLOCK.BIN").exists())
        token = usb / "SEDUTIL" / "UNLOCK.BIN"
        self.assertTrue(token.exists())
        info = stp.inspect_image(outdir / "sedutil-token-personalized.img", outdir / "machine-share.bin")
        self.assertTrue(info["embedded_machine_share_matches_supplied"])
        stp.verify_share_pair(outdir / "machine-share.bin", token)

    def test_missing_linuxpba_refused(self):
        bad = self.dir / "bad.img"
        bad.write_bytes(build_synthetic_pba(build_rootfs_xz(include_linuxpba=False)))
        with self.assertRaises(stp.ToolError):
            self.transform(bad)

    def test_missing_s99_refused(self):
        # No S99PBA.sh in the input (e.g. a rescue image) — must be refused,
        # since the tool replaces that script rather than creating it.
        bad = self.dir / "no-s99.img"
        bad.write_bytes(build_synthetic_pba(build_rootfs_xz(include_s99=False)))
        with self.assertRaises(stp.ToolError):
            self.transform(bad)

    def test_non_esp_partition_rejected(self):
        img = bytearray(build_synthetic_pba(build_rootfs_xz()))
        # Corrupt the first partition's type GUID away from the ESP type.
        e_off = 2 * SECTOR
        img[e_off:e_off + 16] = uuid.uuid4().bytes_le
        bad = self.dir / "notesp.img"
        bad.write_bytes(bytes(img))
        with self.assertRaises(stp.ToolError):
            self.transform(bad)

    def test_original_s99_recorded_in_report(self):
        _, _, _, report = self.transform(self.input_img)
        self.assertEqual(report["orig_s99_size"], len(STOCK_S99))
        self.assertEqual(report["orig_s99_sha256"], stp.sha256_bytes(STOCK_S99))

    def test_rootfs_too_big_for_esp_refused(self):
        # An incompressible sedtoken larger than the whole ~2 MiB synthetic ESP
        # makes the rebuilt rootfs impossible to fit: the build must fail and
        # write no output at all.
        self.sedtoken.write_bytes(b"\x7fELF" + os.urandom(3 * 1024 * 1024))
        with self.assertRaisesRegex(stp.ToolError, "Not enough free FAT clusters"):
            self.transform(self.input_img)
        self.assertEqual(sorted(p.name for p in self.dir.glob("personalized*")), [])

    def test_refuses_overwrite_without_force(self):
        self.transform(self.input_img)
        with self.assertRaises(stp.ToolError):
            stp.transform_image(
                input_path=self.input_img,
                machine_share_path=self.machine,
                sedtoken_path=self.sedtoken,
                script_path=SCRIPT_PATH,
                output=self.dir / "personalized",
                force=False,
            )


class Fat16GuardTests(unittest.TestCase):
    def base(self) -> tuple[bytearray, int]:
        return bytearray(build_synthetic_pba(build_rootfs_xz())), 34 * SECTOR

    def test_fat12_sized_volume_rejected(self):
        img, part_off = self.base()
        # Shrink the sector count so the cluster count drops below the FAT16
        # minimum; the parser must refuse rather than misread FAT12 chains.
        img[part_off + 19:part_off + 21] = struct.pack("<H", 1 + 17 + 4 + 1000)
        with self.assertRaises(stp.ToolError):
            stp.Fat16Image(img, part_off)

    def test_fat32_sized_volume_rejected(self):
        img, part_off = self.base()
        # Push the cluster count into FAT32 territory (>=65525) via the 32-bit
        # total-sector field; must be rejected, not misparsed as FAT16.
        img[part_off + 19:part_off + 21] = struct.pack("<H", 0)
        img[part_off + 32:part_off + 36] = struct.pack("<I", 70000)
        with self.assertRaises(stp.ToolError):
            stp.Fat16Image(img, part_off)

    def test_volume_exceeding_image_rejected(self):
        img, part_off = self.base()
        # totsec claims more sectors than the image actually contains; the
        # constructor must reject rather than allow out-of-image access.
        img[part_off + 19:part_off + 21] = struct.pack("<H", 4300)
        with self.assertRaises(stp.ToolError):
            stp.Fat16Image(img, part_off)

    def test_replace_file_space_boundary(self):
        # The new rootfs may use its old clusters plus every free one: exactly
        # that much fits, one byte more is refused before the FAT is touched.
        img, part_off = self.base()
        fs = stp.Fat16Image(img, part_off)
        old = len(fs.chain(int(fs.find_path(stp.ROOTFS_PATH)["cluster"])))
        free = sum(1 for c in range(2, fs.num_clusters + 2) if fs.get_next(c) == 0)
        limit = (old + free) * fs.cluster_size

        too_big = bytearray(img)
        with self.assertRaises(stp.ToolError):
            stp.Fat16Image(too_big, part_off).replace_file(stp.ROOTFS_PATH, bytes(limit + 1))
        self.assertEqual(too_big, img)

        data = os.urandom(limit)
        fs.replace_file(stp.ROOTFS_PATH, data)
        self.assertEqual(fs.read_file(stp.ROOTFS_PATH), data)

    def test_chain_rejects_bad_cluster(self):
        img, part_off = self.base()
        fs = stp.Fat16Image(img, part_off)
        fs.set_next_all(50, 0xFFF7)  # bad-cluster marker mid-chain
        with self.assertRaises(stp.ToolError):
            fs.chain(50)

    def test_chain_rejects_cycle(self):
        img, part_off = self.base()
        fs = stp.Fat16Image(img, part_off)
        fs.set_next_all(60, 61)
        fs.set_next_all(61, 60)  # cycle
        with self.assertRaises(stp.ToolError):
            fs.chain(60)

    def test_fragmented_directory_offset(self):
        # The directory-entry write must follow the directory's cluster chain,
        # not assume the clusters are physically contiguous.
        img, part_off = self.base()
        fs = stp.Fat16Image(img, part_off)
        c1, c2 = 100, 200  # a two-cluster, non-adjacent directory chain
        fs.set_next_all(c1, c2)
        fs.set_next_all(c2, 0xFFFF)
        entry = {"dir_start": c1, "dir_off": fs.cluster_size + 64}
        off = fs.dir_entry_disk_offset(entry)
        self.assertEqual(off, fs.clus_off(c2) + 64)
        # The old contiguous assumption would have landed here instead:
        self.assertNotEqual(off, fs.clus_off(c1) + fs.cluster_size + 64)


if __name__ == "__main__":
    unittest.main()
