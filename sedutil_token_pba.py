#!/usr/bin/env python3
"""
sedutil_token_pba.py - Windows-first sedutil PBA USB-token personalizer.

Requires Python 3.12+ and uses only the Python standard library.

Supported PBA shape:
  - raw GPT/UEFI sedutil PBA image, optionally gzip-compressed
  - first GPT partition is a FAT16-style EFI System Partition
  - ESP contains /EFI/boot/rootfs.cpio.xz
  - rootfs is a cpio newc archive containing /sbin/linuxpba

This tool never modifies the input image in place. It writes a new .img and .img.gz.
"""

from __future__ import annotations

import argparse
import binascii
import bz2
import ctypes
import dataclasses
import getpass
import gzip
import hashlib
import lzma
import math
import os
import shutil
import stat
import struct
import sys
import time
import uuid
import zlib
from pathlib import Path
from typing import Iterable, Optional

PY_MIN = (3, 12)

# Keep in lockstep with the git release tag (vX.Y.Z) -- bump this in the same
# commit that gets tagged for release.
__version__ = "1.1.0"
TOOL_NAME = "sedutil-token-pba"

SHARE_LEN = 512
HEADER_LEN = 32
FILE_LEN = HEADER_LEN + SHARE_LEN
RECORD_HEADER_LEN = 32
MAX_PASSWORD = 256
FILE_MAGIC = b"SEDSHR1\0"
RECORD_MAGIC = b"SEDPWD1\0"
GZIP_MAGIC = b"\x1f\x8b"
XZ_MAGIC = bytes.fromhex("fd377a585a00")
SECTOR = 512
EFI_PARTITION_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
ROOTFS_PATH = "/EFI/boot/rootfs.cpio.xz"
# --slim-rootfs is a denylist. It removes kernel modules only for hardware a
# sedutil PBA has no software to use, and keeps everything else: every
# storage controller, USB, input, filesystem, crypto and network driver. The
# trimmed image can then differ from the stock one only in hardware the PBA
# could never use, whatever else the base image does -- even an image that
# auto-loads every driver it finds keeps its disk controller and keyboard.
# A category is dropped only while the image contains none of the programs
# that would use that hardware, and anything a kept module depends on is kept
# even inside these directories (see slim_kernel_modules).
SLIM_ROOTFS_DROP_CATEGORIES = (
    # (label, module directories under lib/modules/<version>/, programs that use it)
    ("webcams/TV/video capture", ("kernel/drivers/media/",), ("v4l2-ctl", "ffmpeg", "mplayer", "mpv")),
    ("WiFi", ("kernel/drivers/net/wireless/", "kernel/net/mac80211/", "kernel/net/wireless/"),
     ("wpa_supplicant", "iw", "iwconfig", "hostapd")),
    ("Bluetooth", ("kernel/drivers/bluetooth/", "kernel/net/bluetooth/"),
     ("bluetoothd", "bluetoothctl", "hciconfig", "hcitool")),
    ("sound", ("kernel/sound/",), ("aplay", "alsactl", "amixer", "speaker-test", "pulseaudio")),
    ("sensors", ("kernel/drivers/hwmon/",), ("sensors", "fancontrol")),
)
# Graphics drivers are dropped only when the kernel draws its console with a
# built-in firmware framebuffer -- how the PBA's screen works under UEFI --
# and the image has no display server; otherwise the screen might need them.
SLIM_ROOTFS_GRAPHICS_DIRS = ("kernel/drivers/gpu/",)
SLIM_ROOTFS_CONSOLE_BUILTINS = ("FB_EFI", "FRAMEBUFFER_CONSOLE")
SLIM_ROOTFS_DISPLAY_SERVERS = ("Xorg", "Xfbdev", "weston")
PROGRAM_DIRS = ("bin/", "sbin/", "usr/bin/", "usr/sbin/", "usr/local/bin/", "usr/local/sbin/")
KERNEL_PATH = "/EFI/boot/bzImage"
KERNEL_PAYLOAD_LIMIT = 256 * 1024 * 1024
KERNEL_MODULE_SUFFIXES = (".ko", ".ko.xz", ".ko.gz", ".ko.zst")


class ToolError(RuntimeError):
    pass


def fail(msg: str) -> None:
    raise ToolError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_gzip_file(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(2) == GZIP_MAGIC


def read_input_image(path: Path) -> tuple[bytes, bool]:
    data = path.read_bytes()
    if data.startswith(GZIP_MAGIC):
        return gzip.decompress(data), True
    return data, False


def gzip_write_reproducible(path: Path, data: bytes, compresslevel: int = 6) -> None:
    # mtime=0 gives deterministic gzip output for same data/path-independent header.
    with path.open("wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, compresslevel=compresslevel, mtime=0) as gz:
            gz.write(data)


def display_guid(raw16: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw16))


def make_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def normalize_cpio_name(name: str) -> str:
    name = name.replace("\\", "/")
    while name.startswith("/"):
        name = name[1:]
    if name.startswith("./"):
        name = name[2:]
    return name or "."


def get_password_from_args(args: argparse.Namespace) -> str:
    sources = [bool(getattr(args, "password", None)), bool(getattr(args, "password_stdin", False))]
    if sum(sources) > 1:
        fail("Use only one password source: prompt, --password, or --password-stdin.")

    if getattr(args, "password", None):
        print("WARNING: --password can expose the password in shell history/process lists. Prefer prompt input.", file=sys.stderr)
        return args.password

    if getattr(args, "password_stdin", False):
        pw = sys.stdin.readline()
        if pw.endswith("\n"):
            pw = pw[:-1]
        if pw.endswith("\r"):
            pw = pw[:-1]
        return pw

    pw1 = getpass.getpass("Existing sedutil password: ")
    if not getattr(args, "no_confirm", False):
        pw2 = getpass.getpass("Confirm sedutil password: ")
        if pw1 != pw2:
            fail("Passwords did not match.")
    return pw1


def validate_password(pw: str) -> bytes:
    try:
        data = pw.encode("ascii")
    except UnicodeEncodeError:
        fail("Password must be printable US-ASCII for this v1 share format.")
    if not 1 <= len(data) <= MAX_PASSWORD:
        fail(f"Password must be 1..{MAX_PASSWORD} bytes.")
    for b in data:
        if b < 0x20 or b > 0x7E:
            fail("Password contains a character outside printable ASCII 0x20..0x7E.")
    return data


def create_share_files(password: bytes, out_dir: Path, force: bool = False, unlock_out: Optional[Path] = None) -> tuple[Path, Path]:
    """Write the two shares. With unlock_out (e.g. a token USB path), UNLOCK.BIN
    is written only there, so both shares never coexist in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    machine_path = out_dir / "machine-share.bin"
    unlock_path = unlock_out if unlock_out is not None else out_dir / "UNLOCK.BIN"
    for p in (machine_path, unlock_path):
        if p.exists() and not force:
            fail(f"Refusing to overwrite existing file: {p} (use --force)")
    make_parent(unlock_path)

    machine_id = os.urandom(16)
    machine_payload = os.urandom(SHARE_LEN)

    record = bytearray(SHARE_LEN)
    record[0:8] = RECORD_MAGIC
    record[8] = 1
    record[10:12] = struct.pack("<H", len(password))
    record[RECORD_HEADER_LEN:RECORD_HEADER_LEN + len(password)] = password

    token_payload = bytes(a ^ b for a, b in zip(machine_payload, record))

    header = bytearray(HEADER_LEN)
    header[0:8] = FILE_MAGIC
    header[8] = 1
    header[16:32] = machine_id

    machine_bytes = bytes(header) + machine_payload
    unlock_bytes = bytes(header) + token_payload
    machine_path.write_bytes(machine_bytes)
    unlock_path.write_bytes(unlock_bytes)
    if machine_path.read_bytes() != machine_bytes or unlock_path.read_bytes() != unlock_bytes:
        fail("Written share files did not verify byte-for-byte.")

    # Best-effort local permission tightening on POSIX. On Windows this is harmless/no-op-ish.
    try:
        os.chmod(machine_path, 0o600)
        os.chmod(unlock_path, 0o600)
    except OSError:
        pass

    # Reduce lifetime of raw password/record in this process as much as Python reasonably allows.
    for i in range(len(record)):
        record[i] = 0

    return machine_path, unlock_path


def read_share(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != FILE_LEN:
        fail(f"{path} must be exactly {FILE_LEN} bytes; got {len(data)}.")
    if data[:8] != FILE_MAGIC or data[8] != 1:
        fail(f"{path} is not a v1 SEDSHR1 share file.")
    return data


def verify_share_pair(machine_path: Path, unlock_path: Path) -> dict[str, object]:
    m = read_share(machine_path)
    u = read_share(unlock_path)
    if m[16:32] != u[16:32]:
        fail("machine-share.bin and UNLOCK.BIN machine IDs do not match.")
    record = bytes(m[HEADER_LEN + i] ^ u[HEADER_LEN + i] for i in range(SHARE_LEN))
    if record[:8] != RECORD_MAGIC or record[8] != 1:
        fail("Shares combine, but reconstructed record header is invalid.")
    pwlen = struct.unpack("<H", record[10:12])[0]
    if pwlen == 0 or pwlen > MAX_PASSWORD or RECORD_HEADER_LEN + pwlen > SHARE_LEN:
        fail("Shares combine, but reconstructed password length is invalid.")
    printable = all(0x20 <= b <= 0x7E for b in record[RECORD_HEADER_LEN:RECORD_HEADER_LEN + pwlen])
    if not printable:
        fail("Shares combine, but reconstructed password contains non-printable bytes.")
    return {
        "machine_id_hex": m[16:32].hex(),
        "password_length": pwlen,
        "machine_sha256": sha256_bytes(m),
        "unlock_sha256": sha256_bytes(u),
    }


@dataclasses.dataclass
class GptInfo:
    disk_guid: str
    first_part_type_guid: str
    first_part_unique_guid: str
    first_lba: int
    last_lba: int
    part_name: str


def parse_gpt(raw: bytes) -> GptInfo:
    if len(raw) < 34 * SECTOR:
        fail("Image is too small to contain a GPT.")
    hdr = raw[SECTOR:SECTOR + 92]
    if hdr[:8] != b"EFI PART":
        fail("GPT header not found at LBA 1.")
    part_lba = struct.unpack("<Q", hdr[72:80])[0]
    num_entries = struct.unpack("<I", hdr[80:84])[0]
    entry_size = struct.unpack("<I", hdr[84:88])[0]
    if entry_size < 128 or num_entries == 0:
        fail("Unsupported GPT partition-entry layout.")
    off = part_lba * SECTOR
    if off + entry_size > len(raw):
        fail("GPT partition array is outside image.")
    e = raw[off:off + entry_size]
    if e[:16] == b"\0" * 16:
        fail("First GPT partition is empty.")
    first_lba = struct.unpack("<Q", e[32:40])[0]
    last_lba = struct.unpack("<Q", e[40:48])[0]
    if first_lba <= 0 or last_lba < first_lba or (last_lba + 1) * SECTOR > len(raw):
        fail("First GPT partition extents are invalid for this image.")
    try:
        name = e[56:128].decode("utf-16le").rstrip("\x00")
    except UnicodeDecodeError:
        name = ""
    return GptInfo(
        disk_guid=display_guid(hdr[56:72]),
        first_part_type_guid=display_guid(e[0:16]),
        first_part_unique_guid=display_guid(e[16:32]),
        first_lba=first_lba,
        last_lba=last_lba,
        part_name=name,
    )


class Fat16Image:
    """Narrow FAT16 reader/replacer for the sedutil UEFI PBA ESP."""

    def __init__(self, image: bytearray, part_off: int):
        self.image = image
        self.part_off = part_off
        b = bytes(image[part_off:part_off + SECTOR])
        if b[510:512] != b"\x55\xaa":
            fail("FAT boot-sector signature not found at EFI partition offset.")
        self.bps = struct.unpack("<H", b[11:13])[0]
        self.spc = b[13]
        self.rsv = struct.unpack("<H", b[14:16])[0]
        self.nfats = b[16]
        self.root_entries = struct.unpack("<H", b[17:19])[0]
        self.totsec = struct.unpack("<H", b[19:21])[0] or struct.unpack("<I", b[32:36])[0]
        self.spf = struct.unpack("<H", b[22:24])[0]
        if self.bps != 512 or self.spc == 0 or self.spf == 0 or self.root_entries == 0:
            fail("Only FAT16-style PBA ESP images are supported by this tool.")
        self.fat_off = part_off + self.rsv * self.bps
        self.root_off = part_off + (self.rsv + self.nfats * self.spf) * self.bps
        self.root_size = ((self.root_entries * 32 + self.bps - 1) // self.bps) * self.bps
        self.data_off = self.root_off + self.root_size
        self.cluster_size = self.spc * self.bps
        self.data_secs = self.totsec - (self.rsv + self.nfats * self.spf + self.root_size // self.bps)
        self.num_clusters = self.data_secs // self.spc
        # FAT type is defined by cluster count: <4085 is FAT12 (packed 1.5-byte
        # entries this 2-byte reader can't parse), >=65525 is FAT32 (different
        # BPB and root-directory layout). Only FAT16 is supported.
        if not 4085 <= self.num_clusters < 65525:
            fail(f"ESP has {self.num_clusters} clusters; only FAT16 (4085..65524) PBA ESP images are supported.")
        # A malformed BPB must not be able to steer reads or writes outside the
        # image, and the FAT must be large enough to map every cluster. (The FAT
        # volume may legitimately overhang the GPT partition slightly — real
        # PBA images do, by a few unused sectors — so that is not checked.)
        volume_bytes = self.totsec * self.bps
        if part_off + volume_bytes > len(self.image):
            fail("FAT volume extends beyond the end of the image (malformed BPB).")
        if self.spf * self.bps < (self.num_clusters + 2) * 2:
            fail("FAT is too small to map all clusters (malformed BPB).")

    @property
    def max_cluster(self) -> int:
        return self.num_clusters + 1

    def clus_off(self, c: int) -> int:
        return self.data_off + (c - 2) * self.cluster_size

    def get_next(self, c: int) -> int:
        off = self.fat_off + c * 2
        return struct.unpack("<H", self.image[off:off + 2])[0]

    def set_next_all(self, c: int, val: int) -> None:
        for i in range(self.nfats):
            off = self.fat_off + i * self.spf * self.bps + c * 2
            self.image[off:off + 2] = struct.pack("<H", val)

    def chain(self, start: int) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        c = start
        # A first cluster of 0 denotes an empty file: no chain.
        if c == 0:
            return out
        while True:
            if c >= 0xFFF8:            # normal end-of-chain marker
                break
            if c == 0xFFF7:
                fail("FAT chain references a bad cluster (0xFFF7); refusing (corrupt filesystem).")
            if 0xFFF0 <= c <= 0xFFF6 or c < 2 or c > self.max_cluster:
                fail(f"FAT chain references invalid cluster 0x{c:04x}; refusing (corrupt filesystem).")
            if c in seen:
                fail("Cycle detected in FAT cluster chain; refusing (corrupt filesystem).")
            out.append(c)
            seen.add(c)
            c = self.get_next(c)
        return out

    def read_dir_raw(self, start: Optional[int] = None) -> bytes:
        if start is None:
            return bytes(self.image[self.root_off:self.root_off + self.root_size])
        chunks = []
        for c in self.chain(start):
            off = self.clus_off(c)
            chunks.append(bytes(self.image[off:off + self.cluster_size]))
        return b"".join(chunks)

    def parse_dir(self, start: Optional[int] = None) -> list[dict[str, object]]:
        raw = self.read_dir_raw(start)
        entries: list[dict[str, object]] = []
        lfns: list[str] = []
        for off in range(0, len(raw), 32):
            e = raw[off:off + 32]
            if len(e) < 32 or e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfns = []
                continue
            attr = e[11]
            if attr == 0x0F:
                chars = e[1:11] + e[14:26] + e[28:32]
                try:
                    s = chars.decode("utf-16le").split("\x00")[0].replace("\uffff", "")
                except UnicodeDecodeError:
                    s = ""
                lfns.insert(0, s)
                continue
            name = e[:8].decode("ascii", "replace").rstrip()
            ext = e[8:11].decode("ascii", "replace").rstrip()
            short = name + (("." + ext) if ext else "")
            lfn = "".join(lfns) if lfns else short
            lfns = []
            cl = (struct.unpack("<H", e[20:22])[0] << 16) | struct.unpack("<H", e[26:28])[0]
            size = struct.unpack("<I", e[28:32])[0]
            entries.append({"name": lfn, "short": short, "attr": attr, "cluster": cl, "size": size, "dir_off": off, "dir_start": start})
        return entries

    def find_path(self, path: str) -> dict[str, object]:
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        start: Optional[int] = None
        cur: Optional[dict[str, object]] = None
        for idx, p in enumerate(parts):
            matches = [e for e in self.parse_dir(start) if str(e["name"]).lower() == p.lower() or str(e["short"]).lower() == p.lower()]
            if not matches:
                fail(f"FAT path not found in PBA image: {path}")
            cur = matches[0]
            if idx != len(parts) - 1:
                if not (int(cur["attr"]) & 0x10):
                    fail(f"Path component {p!r} is not a directory in the PBA image.")
                start = int(cur["cluster"])
        assert cur is not None
        return cur

    def read_file(self, path: str) -> bytes:
        e = self.find_path(path)
        data = bytearray()
        for c in self.chain(int(e["cluster"])):
            off = self.clus_off(c)
            data += self.image[off:off + self.cluster_size]
        return bytes(data[:int(e["size"])])

    def read_fat(self) -> bytes:
        return bytes(self.image[self.fat_off:self.fat_off + self.spf * self.bps])

    def dir_entry_disk_offset(self, e: dict[str, object]) -> int:
        # e["dir_off"] is an offset into the directory's *concatenated* cluster
        # chain. The root directory is one contiguous region; a subdirectory
        # can be fragmented, so map the logical offset back through its actual
        # cluster chain rather than assuming physical contiguity.
        logical = int(e["dir_off"])
        if e["dir_start"] is None:
            return self.root_off + logical
        dchain = self.chain(int(e["dir_start"]))
        chain_index, within = divmod(logical, self.cluster_size)
        if chain_index >= len(dchain):
            fail("Directory entry offset lies outside its directory cluster chain.")
        return self.clus_off(dchain[chain_index]) + within

    def zero_free_clusters(self) -> int:
        """Overwrite every cluster the FAT marks free with zeros, and return
        how many bytes of them still held data.

        replace_file releases clusters when a smaller file replaces a larger
        one, but only unlinks them: their old bytes stay put. From a stock
        base image that is just stock rootfs data, but re-personalizing an
        already-personalized image would leave the previous build's rootfs
        -- its share included -- sitting in the free space.
        Zeroing all free space, not just what this build released, also
        clears anything an earlier build left behind, and lets .img.gz
        compress the empty space away."""
        zero = bytes(self.cluster_size)
        held = 0
        for c in range(2, self.num_clusters + 2):
            if self.get_next(c) == 0:
                off = self.clus_off(c)
                if self.image[off:off + self.cluster_size] != zero:
                    self.image[off:off + self.cluster_size] = zero
                    held += self.cluster_size
        return held

    def replace_file(self, path: str, data: bytes) -> None:
        e = self.find_path(path)
        chain = self.chain(int(e["cluster"]))
        need = math.ceil(len(data) / self.cluster_size) or 1
        if need > len(chain):
            fat = self.read_fat()
            used: set[int] = set()
            for c in range(2, self.num_clusters + 2):
                val = struct.unpack("<H", fat[c * 2:c * 2 + 2])[0]
                if val != 0:
                    used.add(c)
            free = [c for c in range(2, self.num_clusters + 2) if c not in used]
            add = free[:need - len(chain)]
            if len(add) < need - len(chain):
                fail("Not enough free FAT clusters to replace rootfs.cpio.xz in this PBA image.")
            chain += add
        for i, c in enumerate(chain):
            if i < need:
                val = chain[i + 1] if i + 1 < need else 0xFFFF
            else:
                val = 0
            self.set_next_all(c, val)
        used_chain = chain[:need]
        padded = data + b"\0" * (len(used_chain) * self.cluster_size - len(data))
        for idx, c in enumerate(used_chain):
            off = self.clus_off(c)
            self.image[off:off + self.cluster_size] = padded[idx * self.cluster_size:(idx + 1) * self.cluster_size]
        dir_off = self.dir_entry_disk_offset(e)
        self.image[dir_off + 28:dir_off + 32] = struct.pack("<I", len(data))


@dataclasses.dataclass
class CpioEntry:
    name: str
    fields: list[int]
    data: bytes

    @property
    def mode(self) -> int:
        return self.fields[1]

    @mode.setter
    def mode(self, value: int) -> None:
        self.fields[1] = value

    @property
    def filesize(self) -> int:
        return self.fields[6]

    @filesize.setter
    def filesize(self, value: int) -> None:
        self.fields[6] = value

    @property
    def namesize(self) -> int:
        return self.fields[11]

    @namesize.setter
    def namesize(self, value: int) -> None:
        self.fields[11] = value


class CpioNewc:
    def __init__(self, entries: list[CpioEntry]):
        self.entries = entries

    @staticmethod
    def _align4(pos: int) -> int:
        return (pos + 3) & ~3

    @classmethod
    def read(cls, data: bytes) -> "CpioNewc":
        entries: list[CpioEntry] = []
        pos = 0
        while True:
            if pos + 110 > len(data):
                fail("Truncated cpio newc archive.")
            hdr = data[pos:pos + 110]
            pos += 110
            if hdr[:6] != b"070701":
                fail(f"Unsupported cpio archive: expected newc magic at offset {pos - 110}.")
            fields = []
            for i in range(13):
                raw = hdr[6 + i * 8:6 + (i + 1) * 8]
                try:
                    fields.append(int(raw.decode("ascii"), 16))
                except ValueError:
                    fail("Invalid hex field in cpio header.")
            namesize = fields[11]
            filesize = fields[6]
            if namesize <= 0 or pos + namesize > len(data):
                fail("Invalid cpio entry name size.")
            name_raw = data[pos:pos + namesize]
            pos += namesize
            pos = cls._align4(pos)
            name = name_raw[:-1].decode("utf-8", "surrogateescape") if name_raw.endswith(b"\0") else name_raw.decode("utf-8", "surrogateescape")
            if pos + filesize > len(data):
                fail(f"Truncated cpio data for {name!r}.")
            payload = data[pos:pos + filesize]
            pos += filesize
            pos = cls._align4(pos)
            entries.append(CpioEntry(name=name, fields=fields, data=payload))
            if name == "TRAILER!!!":
                break
        return cls(entries)

    def find(self, name: str) -> Optional[CpioEntry]:
        want = normalize_cpio_name(name)
        for e in self.entries:
            if normalize_cpio_name(e.name) == want:
                return e
        return None

    def has(self, name: str) -> bool:
        return self.find(name) is not None

    def max_inode(self) -> int:
        if not self.entries:
            return 1000
        return max(e.fields[0] for e in self.entries)

    def _before_trailer_index(self) -> int:
        for i, e in enumerate(self.entries):
            if e.name == "TRAILER!!!":
                return i
        fail("cpio archive has no TRAILER!!! entry.")

    def upsert_file(self, name: str, data: bytes, mode: int) -> None:
        norm = normalize_cpio_name(name)
        existing = self.find(norm)
        if existing:
            existing.data = data
            existing.mode = mode
            existing.filesize = len(data)
            existing.namesize = len(existing.name.encode("utf-8", "surrogateescape")) + 1
            existing.fields[5] = int(time.time())
            return
        fields = [0] * 13
        fields[0] = self.max_inode() + 1
        fields[1] = mode
        fields[2] = 0
        fields[3] = 0
        fields[4] = 1
        fields[5] = int(time.time())
        fields[6] = len(data)
        fields[11] = len(norm.encode("utf-8")) + 1
        self.entries.insert(self._before_trailer_index(), CpioEntry(norm, fields, data))

    def ensure_dir(self, name: str, mode: int = stat.S_IFDIR | 0o755) -> None:
        norm = normalize_cpio_name(name)
        existing = self.find(norm)
        if existing:
            existing.mode = mode
            return
        fields = [0] * 13
        fields[0] = self.max_inode() + 1
        fields[1] = mode
        fields[2] = 0
        fields[3] = 0
        fields[4] = 2
        fields[5] = int(time.time())
        fields[6] = 0
        fields[11] = len(norm.encode("utf-8")) + 1
        self.entries.insert(self._before_trailer_index(), CpioEntry(norm, fields, b""))

    @staticmethod
    def _write_entry(e: CpioEntry) -> bytes:
        name_bytes = e.name.encode("utf-8", "surrogateescape") + b"\0"
        fields = list(e.fields)
        fields[6] = len(e.data)
        fields[11] = len(name_bytes)
        header = b"070701" + b"".join(f"{v & 0xFFFFFFFF:08x}".encode("ascii") for v in fields)
        out = bytearray(header)
        out += name_bytes
        while len(out) % 4:
            out.append(0)
        out += e.data
        while len(out) % 4:
            out.append(0)
        return bytes(out)

    def to_bytes(self) -> bytes:
        return b"".join(self._write_entry(e) for e in self.entries)


def output_paths(output: Path) -> tuple[Path, Path]:
    s = str(output)
    if s.lower().endswith(".img.gz"):
        raw = Path(s[:-3])
        gz = output
    elif s.lower().endswith(".img"):
        raw = output
        gz = Path(s + ".gz")
    else:
        raw = Path(s + ".img")
        gz = Path(s + ".img.gz")
    return raw, gz


def decompress_rootfs(blob: bytes) -> tuple[bytes, str]:
    """Return (cpio bytes, "xz" or "gzip") for a rootfs.cpio.xz file.

    The PBA kernel identifies initramfs compression by content, not by file
    name, so rootfs.cpio.xz legitimately holds gzip data in images built with
    --slim-rootfs. Everything that reads the rootfs goes through here so such
    an image can still be verified and personalized again."""
    if blob.startswith(XZ_MAGIC):
        try:
            return lzma.decompress(blob), "xz"
        except lzma.LZMAError as ex:
            fail(f"Could not decompress rootfs.cpio.xz (xz): {ex}")
    if blob.startswith(GZIP_MAGIC):
        try:
            return gzip.decompress(blob), "gzip"
        except (OSError, EOFError, zlib.error) as ex:
            fail(f"Could not decompress rootfs.cpio.xz (gzip): {ex}")
    fail("rootfs.cpio.xz holds neither xz nor gzip data; this does not look like a sedutil PBA rootfs.")


def _is_kernel_module(name: str) -> bool:
    return name.endswith(KERNEL_MODULE_SUFFIXES)


def _kernel_module_name(path: str) -> str:
    """modprobe-style module name: basename without its suffix, with '-' and
    '_' treated as the same character, as the kernel and modprobe do."""
    base = path.rsplit("/", 1)[-1]
    for suffix in KERNEL_MODULE_SUFFIXES:
        if base.endswith(suffix):
            base = base[:-len(suffix)]
            break
    return base.replace("-", "_")


def slim_kernel_modules(archive: CpioNewc, drop_dirs: tuple[str, ...]) -> tuple[dict[str, object], list[tuple[str, str, int]], dict[str, str]]:
    """Remove the kernel modules under drop_dirs, except any that a remaining
    module needs according to the image's own modules.dep or modules.softdep.
    Returns (summary counts, every removed module as (version dir, path,
    size), {kept-back module: the remaining module that needs it}).

    Following the dependency files matters because the denylisted categories
    hold libraries other drivers use: on the pinned base image, four
    video-capture helpers (videobuf2) stay because modules outside
    drivers/media depend on them. The index files (modules.dep,
    modules.alias, ...) are left byte-identical to the base image; a request
    for a removed module fails exactly as one for a module the image never
    shipped would.

    Without a modules.dep there is no way to know what depends on what, so
    nothing is removed (reported as kernel_modules_dep_found = False).
    """
    dep_entries = [
        e for e in archive.entries
        if stat.S_ISREG(e.mode) and len(e.name.split("/")) == 4
        and e.name.startswith("lib/modules/") and e.name.endswith("/modules.dep")
    ]
    if not dep_entries:
        total = sum(1 for e in archive.entries if stat.S_ISREG(e.mode)
                    and e.name.startswith("lib/modules/") and _is_kernel_module(e.name))
        return ({"kernel_modules_dep_found": False, "kernel_modules_before": total,
                 "kernel_modules_kept": total, "kernel_modules_removed": 0,
                 "kernel_module_bytes_removed": 0}, [], {})
    remove: set[str] = set()
    removed_list: list[tuple[str, str, int]] = []
    kept_back: dict[str, str] = {}
    before = kept = removed_bytes = 0
    for dep_entry in dep_entries:
        base = dep_entry.name.rsplit("/", 1)[0] + "/"
        abs_base = "/" + base

        def rel(path: str) -> str:
            path = path.strip()
            if path.startswith(abs_base):
                return path[len(abs_base):]
            if path.startswith(base):
                return path[len(base):]
            return path

        present = {
            e.name[len(base):]: e for e in archive.entries
            if stat.S_ISREG(e.mode) and e.name.startswith(base) and _is_kernel_module(e.name)
        }
        deps: dict[str, list[str]] = {}
        for line in dep_entry.data.decode("utf-8", "replace").splitlines():
            if ":" in line:
                mod, _, rest = line.partition(":")
                deps[rel(mod)] = [rel(d) for d in rest.split()]
        by_name = {_kernel_module_name(p): p for p in present}
        softdeps: dict[str, list[str]] = {}
        softdep_entry = archive.find(base + "modules.softdep")
        if softdep_entry is not None:
            for line in softdep_entry.data.decode("utf-8", "replace").splitlines():
                words = line.split()
                if len(words) >= 2 and words[0] == "softdep":
                    # "softdep NAME pre: A B post: C" -- names, not paths. A
                    # name with no .ko file is built into the kernel.
                    targets = [by_name[_kernel_module_name(w)] for w in words[2:]
                               if not w.endswith(":") and _kernel_module_name(w) in by_name]
                    softdeps.setdefault(_kernel_module_name(words[1]), []).extend(targets)
        keep = {p for p in present if not p.startswith(drop_dirs)}
        todo = sorted(keep)
        while todo:
            mod = todo.pop()
            for need in deps.get(mod, []) + softdeps.get(_kernel_module_name(mod), []):
                if need not in keep:
                    keep.add(need)
                    todo.append(need)
                    if need.startswith(drop_dirs):
                        kept_back[need] = mod
        for p, e in present.items():
            before += 1
            if p in keep:
                kept += 1
            else:
                remove.add(e.name)
                removed_list.append((base, p, len(e.data)))
                removed_bytes += len(e.data)
    archive.entries = [e for e in archive.entries if e.name not in remove]
    return ({
        "kernel_modules_dep_found": True,
        "kernel_modules_before": before,
        "kernel_modules_kept": kept,
        "kernel_modules_removed": len(remove),
        "kernel_module_bytes_removed": removed_bytes,
    }, removed_list, kept_back)


def extract_kernel_config(kernel: bytes) -> Optional[str]:
    """The kernel's own .config text, if it was built with CONFIG_IKCONFIG.

    vmlinux carries the config gzip-compressed right after an IKCFG_ST
    marker, and bzImage carries vmlinux compressed. Try each compression the
    standard library reads, at every offset its signature appears, and return
    the first config found. Reading the build config is deliberate:
    string-scanning a kernel image for feature names has already given a
    wrong answer on this project once."""
    def embedded_config(blob) -> Optional[str]:
        data = bytes(blob)
        k = data.find(b"IKCFG_ST")
        if k < 0:
            return None
        try:
            return zlib.decompressobj(31).decompress(data[k + 8:]).decode("utf-8", "replace")
        except zlib.error:
            return None

    found = embedded_config(kernel)
    if found is not None:
        return found
    view = memoryview(kernel)
    decoders = (
        (bytes.fromhex("1f8b08"), lambda: zlib.decompressobj(31)),
        (XZ_MAGIC, lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ)),
        (b"BZh", lambda: bz2.BZ2Decompressor()),
    )
    for magic, decoder in decoders:
        pos = kernel.find(magic)
        while pos >= 0:
            try:
                payload = decoder().decompress(view[pos:], KERNEL_PAYLOAD_LIMIT)
            except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
                payload = b""
            found = embedded_config(payload)
            if found is not None:
                return found
            pos = kernel.find(magic, pos + 1)
    return None


def _parse_kernel_config(text: str) -> dict[str, str]:
    """{"FB_EFI": "y", "FAT_DEFAULT_IOCHARSET": "iso8859-1", ...}; options
    that are "not set" are simply absent."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, _, value = line.partition("=")
            values[key[len("CONFIG_"):]] = value.strip().strip('"')
    return values


def _graphics_keep_reason(fs: "Fat16Image", programs: set[str]) -> Optional[str]:
    """Why graphics drivers must stay, or None if they can go. They can go
    only when the image has no display server and the kernel draws its
    console with a built-in firmware framebuffer, which is how the PBA's
    screen works under UEFI. Anything unconfirmed keeps them."""
    servers = sorted(programs & set(SLIM_ROOTFS_DISPLAY_SERVERS))
    if servers:
        return f"the image has {', '.join(servers)}"
    try:
        kernel = fs.read_file(KERNEL_PATH)
    except ToolError:
        return f"there is no kernel at {KERNEL_PATH} to confirm the screen doesn't need them"
    text = extract_kernel_config(kernel)
    if text is None:
        return ("the kernel has no readable embedded build config (CONFIG_IKCONFIG) to confirm "
                "the screen doesn't need them")
    cfg = _parse_kernel_config(text)
    missing = [f"CONFIG_{o}" for o in SLIM_ROOTFS_CONSOLE_BUILTINS if cfg.get(o) != "y"]
    if missing:
        return f"the kernel does not build in {' and '.join(missing)}, so its screen may depend on them"
    return None


def plan_slim_rootfs(archive: CpioNewc, fs: "Fat16Image") -> tuple[dict[str, str], list[str], list[str]]:
    """Decide which module directories --slim-rootfs drops. Returns
    ({directory to drop: its category label}, labels of dropped categories,
    notes explaining each category kept instead). A category is kept whenever
    the image contains a program that would use that hardware, so the
    premise "no PBA software uses it" is checked per image, not assumed."""
    programs = {e.name.rsplit("/", 1)[-1] for e in archive.entries
                if e.name.startswith(PROGRAM_DIRS) and (stat.S_ISREG(e.mode) or stat.S_ISLNK(e.mode))}
    drop: dict[str, str] = {}
    dropped: list[str] = []
    kept: list[str] = []
    for label, dirs, users in SLIM_ROOTFS_DROP_CATEGORIES:
        found = sorted(programs & set(users))
        if found:
            kept.append(f"{label} drivers: the image has {', '.join(found)}")
        else:
            drop.update((d, label) for d in dirs)
            dropped.append(label)
    reason = _graphics_keep_reason(fs, programs)
    if reason is not None:
        kept.append(f"graphics drivers: {reason}")
    else:
        drop.update((d, "graphics") for d in SLIM_ROOTFS_GRAPHICS_DIRS)
        dropped.append("graphics")
    return drop, dropped, kept


def write_slim_removed_list(path: Path, source_image_name: str, summary: dict[str, object],
                            drop: dict[str, str], kept_notes: list[str],
                            removed: list[tuple[str, str, int]], kept_back: dict[str, str]) -> None:
    """The human-readable account of a --slim-rootfs build: a summary by
    category, what stayed and why, then every removed module. Module names
    only -- nothing sensitive."""
    def category(rel: str) -> str:
        for d, label in drop.items():
            if rel.startswith(d):
                return label
        return "other"

    by_cat: dict[str, list[tuple[str, int]]] = {}
    for base, rel, size in sorted(removed):
        by_cat.setdefault(category(rel), []).append((base + rel, size))
    order = list(dict.fromkeys(list(drop.values()) + sorted(by_cat)))
    lines = [
        f"{TOOL_NAME} v{__version__} --slim-rootfs: kernel modules removed from {source_image_name}",
        "",
        f"{summary['kernel_modules_before']} kernel modules in the base image: "
        f"{summary['kernel_modules_kept']} kept, {summary['kernel_modules_removed']} removed "
        f"({int(summary['kernel_module_bytes_removed']) / 1e6:.1f} MB).",
        "Only drivers for hardware no PBA software uses are removed. Every storage, USB, input,",
        "filesystem, crypto and network driver is kept.",
        "",
        "Removed, by category:",
    ]
    for label in order:
        items = by_cat.get(label, [])
        if items:
            lines.append(f"  {label:<28} {len(items):5d} modules  {sum(s for _, s in items) / 1e6:7.2f} MB")
    lines += ["", "Kept even though in a removed category (a remaining module needs them):"]
    lines += [f"  {m}  (needed by {by})" for m, by in sorted(kept_back.items())] or ["  (none)"]
    lines += ["", "Categories not removed:"]
    lines += [f"  {note}" for note in kept_notes] or ["  (none)"]
    lines += ["", "Every removed module:"]
    for label in order:
        items = by_cat.get(label, [])
        if items:
            lines.append(f"  [{label}]")
            lines += [f"    {name}  ({size:,} bytes)" for name, size in items]
    make_parent(path)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def transform_image(input_path: Path, machine_share_path: Path, sedtoken_path: Path, script_path: Path, output: Path, force: bool = False, slim_rootfs: bool = False) -> tuple[Path, Path, Path, dict[str, object]]:
    """slim_rootfs (--slim-rootfs) removes kernel modules for hardware no PBA
    software uses and writes the rootfs as gzip; see plan_slim_rootfs and
    slim_kernel_modules."""
    raw_out, gz_out = output_paths(output)
    report_path = raw_out.with_suffix(raw_out.suffix + ".verify.txt")
    slim_list_path = raw_out.with_suffix(raw_out.suffix + ".slim-removed.txt")
    for p in (raw_out, gz_out, report_path) + ((slim_list_path,) if slim_rootfs else ()):
        if p.exists() and not force:
            fail(f"Refusing to overwrite existing file: {p} (use --force)")
    if not slim_rootfs and force and slim_list_path.exists():
        # A list left by an earlier --slim-rootfs build would misdescribe this image.
        slim_list_path.unlink()
    for p in (input_path, machine_share_path, sedtoken_path, script_path):
        if not p.exists():
            fail(f"Required input not found: {p}")
    machine_share = read_share(machine_share_path)
    sedtoken = sedtoken_path.read_bytes()
    script = script_path.read_bytes()
    if b"sedutil-password.in" in script:
        fail("Selected S99PBA.sh appears to use the old temporary password file path.")

    input_raw, input_was_gzip = read_input_image(input_path)
    before_gpt = parse_gpt(input_raw)
    if before_gpt.first_part_type_guid.lower() != str(EFI_PARTITION_TYPE).lower():
        fail(f"First GPT partition is not an EFI System Partition (type {before_gpt.first_part_type_guid}); "
             "this does not look like a UEFI PBA image.")
    image = bytearray(input_raw)
    part_off = before_gpt.first_lba * SECTOR
    fs = Fat16Image(image, part_off)
    rootfs_old = fs.read_file(ROOTFS_PATH)
    rootfs_cpio, rootfs_format_in = decompress_rootfs(rootfs_old)
    archive = CpioNewc.read(rootfs_cpio)
    if not archive.has("sbin/linuxpba"):
        fail("Input PBA rootfs does not contain /sbin/linuxpba; refusing to transform.")

    # S99PBA.sh is replaced, not augmented, so it must already exist. Every
    # bootable buildroot PBA has carried it (identically) since 2017; only
    # rescue images strip it, and those are not valid personalization targets.
    orig_s99 = archive.find("etc/init.d/S99PBA.sh")
    if orig_s99 is None:
        fail("Input rootfs has no /etc/init.d/S99PBA.sh; this does not look like a bootable "
             "sedutil PBA (rescue images strip it). Refusing to transform.")
    # Capture before upsert_file mutates this entry object in place.
    orig_s99_data = orig_s99.data
    if b"linuxpba" not in orig_s99_data:
        print("WARNING: the existing /etc/init.d/S99PBA.sh does not reference linuxpba; you may be "
              "replacing a customized boot script. Its hash is recorded in the verify report.",
              file=sys.stderr)

    # Before any upserts below, so nothing this build embeds (sedtoken, the
    # share) can ever be removed by it.
    slim_report: dict[str, object] = {}
    slim_details = None
    if slim_rootfs:
        drop, dropped, kept_notes = plan_slim_rootfs(archive, fs)
        slim_report, removed_modules, kept_back = slim_kernel_modules(archive, tuple(drop))
        slim_details = (drop, kept_notes, removed_modules, kept_back)
        slim_report["slim_dropped_categories"] = ", ".join(dropped) or "none"
        slim_report["slim_kept_categories"] = "; ".join(kept_notes) or "none"
        for note in kept_notes:
            print(f"--slim-rootfs: keeping {note}.", flush=True)
        if not slim_report["kernel_modules_dep_found"]:
            print("--slim-rootfs: the base image has no modules.dep, so no kernel modules were removed "
                  "(only the gzip recompression applies).", flush=True)
        else:
            print(f"--slim-rootfs: removed {slim_report['kernel_modules_removed']} of "
                  f"{slim_report['kernel_modules_before']} kernel modules "
                  f"({slim_report['kernel_module_bytes_removed'] / 1e6:.1f} MB): drivers for "
                  f"{slim_report['slim_dropped_categories']}, which no PBA software uses.", flush=True)

    source_image_name = input_path.name
    archive.ensure_dir("etc/sedutil")
    archive.upsert_file("sbin/sedtoken", sedtoken, stat.S_IFREG | 0o755)
    archive.upsert_file("etc/init.d/S99PBA.sh", script, stat.S_IFREG | 0o755)
    archive.upsert_file("etc/sedutil/machine-share.bin", machine_share, stat.S_IFREG | 0o600)
    archive.upsert_file("etc/sedutil/source-image.txt", (source_image_name + "\n").encode("utf-8"), stat.S_IFREG | 0o644)
    build_info = f"{TOOL_NAME} v{__version__}"
    archive.upsert_file("etc/sedutil/build-info.txt", (build_info + "\n").encode("utf-8"), stat.S_IFREG | 0o644)

    new_cpio = archive.to_bytes()
    # Source PBA rootfs images are built with xz -9 --check=crc32 (64 MiB
    # dictionary) -- verified against both tested base images and a third
    # sedutil build, where preset=9 reproduces rootfs.cpio.xz byte-for-byte.
    # We use xz's default -6 instead: within ~1% of that size, but an 8 MiB
    # dictionary needs ~90 MB of encoder memory rather than ~700 MB. Going lower
    # is a false economy -- preset 0 is fast but inflates the rootfs ~18% over
    # what the base image shipped, which eats ESP headroom on fuller sources.
    if not slim_rootfs:
        print("Compressing the new root filesystem; this may take a minute...", flush=True)
        new_rootfs = lzma.compress(new_cpio, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, preset=6)
        rootfs_format_out = "xz"
    else:
        # --slim-rootfs: the kernel inflates gzip several times faster than it
        # decodes xz, and unpacking the rootfs sits directly on the boot path
        # before the boot script can start. Measured on the pinned base image, the
        # slimmed cpio is ~11.6 MB as gzip, still under the stock ~14 MB xz, so
        # the switch costs neither ESP space nor boot-time read. Level 6, not 9:
        # inflate speed is the same, and 9 compresses ~8x slower for a ~1%
        # smaller file. The file keeps its rootfs.cpio.xz name because
        # syslinux.cfg refers to it; the kernel detects the format from the
        # content (boot-tested).
        print("Compressing the new root filesystem (gzip, --slim-rootfs)...", flush=True)
        new_rootfs = gzip.compress(new_cpio, compresslevel=6, mtime=0)
        rootfs_format_out = "gzip"
    fs.replace_file(ROOTFS_PATH, new_rootfs)
    esp_free_bytes_zeroed = fs.zero_free_clusters()
    output_raw = bytes(image)
    after_gpt = parse_gpt(output_raw)

    make_parent(raw_out)
    raw_out.write_bytes(output_raw)
    gzip_write_reproducible(gz_out, output_raw)

    report = {
        "input": str(input_path),
        "source_image_name": source_image_name,
        "build_info": build_info,
        "input_was_gzip": input_was_gzip,
        "output_raw": str(raw_out),
        "output_gz": str(gz_out),
        "input_size": len(input_raw),
        "output_size": len(output_raw),
        "input_disk_guid": before_gpt.disk_guid,
        "output_disk_guid": after_gpt.disk_guid,
        "input_partition_guid": before_gpt.first_part_unique_guid,
        "output_partition_guid": after_gpt.first_part_unique_guid,
        # Sizes of the rootfs.cpio.xz file whatever it is compressed with; the
        # key names are kept so existing report readers keep working.
        "rootfs_xz_old_size": len(rootfs_old),
        "rootfs_xz_new_size": len(new_rootfs),
        "rootfs_compression_in": rootfs_format_in,
        "rootfs_compression_out": rootfs_format_out,
        "slim_rootfs": slim_rootfs,
        "esp_free_bytes_zeroed": esp_free_bytes_zeroed,
        "orig_s99_sha256": sha256_bytes(orig_s99_data),
        "orig_s99_size": len(orig_s99_data),
        "raw_sha256": sha256_file(raw_out),
        "gz_sha256": sha256_file(gz_out),
        "machine_share_sha256": sha256_bytes(machine_share),
        "sedtoken_sha256": sha256_bytes(sedtoken),
        "script_sha256": sha256_bytes(script),
        "guid_preserved": before_gpt.disk_guid == after_gpt.disk_guid and before_gpt.first_part_unique_guid == after_gpt.first_part_unique_guid,
        "no_temp_password_path_in_script": b"sedutil-password.in" not in script,
    }
    report.update(slim_report)
    if slim_details is not None:
        write_slim_removed_list(slim_list_path, source_image_name, slim_report, *slim_details)
        report["slim_removed_list"] = str(slim_list_path)
        print(f"Wrote {slim_list_path}", flush=True)
    write_report(report_path, report)
    return raw_out, gz_out, report_path, report


def inspect_image(image_path: Path, machine_share_path: Optional[Path] = None) -> dict[str, object]:
    raw, was_gzip = read_input_image(image_path)
    gpt = parse_gpt(raw)
    fs = Fat16Image(bytearray(raw), gpt.first_lba * SECTOR)
    rootfs_blob = fs.read_file(ROOTFS_PATH)
    rootfs_cpio, rootfs_format = decompress_rootfs(rootfs_blob)
    archive = CpioNewc.read(rootfs_cpio)
    result: dict[str, object] = {
        "image": str(image_path),
        "was_gzip": was_gzip,
        "raw_size": len(raw),
        "disk_guid": gpt.disk_guid,
        "partition_type_guid": gpt.first_part_type_guid,
        "partition_guid": gpt.first_part_unique_guid,
        "partition_first_lba": gpt.first_lba,
        "partition_last_lba": gpt.last_lba,
        "partition_name": gpt.part_name,
        "found_rootfs": True,
        "rootfs_xz_size": len(rootfs_blob),
        "rootfs_compression": rootfs_format,
        "kernel_module_count": sum(1 for e in archive.entries if stat.S_ISREG(e.mode)
                                   and e.name.startswith("lib/modules/") and _is_kernel_module(e.name)),
        "has_linuxpba": archive.has("sbin/linuxpba"),
        "has_sedtoken": archive.has("sbin/sedtoken"),
        "has_machine_share": archive.has("etc/sedutil/machine-share.bin"),
        "has_s99": archive.has("etc/init.d/S99PBA.sh"),
        "raw_sha256": sha256_bytes(raw),
    }
    ms = archive.find("etc/sedutil/machine-share.bin")
    if ms:
        result["embedded_machine_share_size"] = len(ms.data)
        result["embedded_machine_share_sha256"] = sha256_bytes(ms.data)
        try:
            read_share_bytes = ms.data
            result["embedded_machine_share_valid_header"] = len(read_share_bytes) == FILE_LEN and read_share_bytes[:8] == FILE_MAGIC and read_share_bytes[8] == 1
        except Exception:
            result["embedded_machine_share_valid_header"] = False
        if machine_share_path:
            supplied = read_share(machine_share_path)
            result["embedded_machine_share_matches_supplied"] = supplied == ms.data
    s99 = archive.find("etc/init.d/S99PBA.sh")
    if s99:
        result["s99_contains_old_temp_password_path"] = b"sedutil-password.in" in s99.data
        result["s99_sha256"] = sha256_bytes(s99.data)
    sedtoken = archive.find("sbin/sedtoken")
    if sedtoken:
        result["sedtoken_size"] = len(sedtoken.data)
        result["sedtoken_sha256"] = sha256_bytes(sedtoken.data)
        result["sedtoken_mode_octal"] = oct(sedtoken.mode)
    source_image = archive.find("etc/sedutil/source-image.txt")
    if source_image:
        result["embedded_source_image_name"] = source_image.data.decode("utf-8", "replace").strip()
    build_info = archive.find("etc/sedutil/build-info.txt")
    if build_info:
        result["embedded_build_info"] = build_info.data.decode("utf-8", "replace").strip()
    return result


def write_report(path: Path, info: dict[str, object]) -> None:
    make_parent(path)
    lines = []
    for k in sorted(info.keys()):
        lines.append(f"{k}: {info[k]}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def print_report(info: dict[str, object]) -> None:
    for k in sorted(info.keys()):
        print(f"{k}: {info[k]}")


def cmd_create_token(args: argparse.Namespace) -> int:
    password = validate_password(get_password_from_args(args))
    machine, unlock = create_share_files(password, Path(args.out), force=args.force)
    print(f"Created {machine}")
    print(f"Created {unlock}")
    info = verify_share_pair(machine, unlock)
    print(f"Machine ID: {info['machine_id_hex']}")
    print(f"Password length: {info['password_length']} bytes")
    print("Copy UNLOCK.BIN to the runtime token USB as \\SEDUTIL\\UNLOCK.BIN.")
    return 0


def cmd_verify_shares(args: argparse.Namespace) -> int:
    info = verify_share_pair(Path(args.machine_share), Path(args.unlock_bin))
    print_report(info)
    return 0


def cmd_personalize(args: argparse.Namespace) -> int:
    raw_out, gz_out, report, info = transform_image(
        input_path=Path(args.input),
        machine_share_path=Path(args.machine_share),
        sedtoken_path=Path(args.sedtoken),
        script_path=Path(args.script),
        output=Path(args.output),
        force=args.force,
        slim_rootfs=args.slim_rootfs,
    )
    print(f"Wrote {raw_out}")
    print(f"Wrote {gz_out}")
    print(f"Wrote {report}")
    print(f"raw_sha256: {info['raw_sha256']}")
    print(f"gz_sha256:  {info['gz_sha256']}")
    print(f"GUIDs preserved: {info['guid_preserved']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    info = inspect_image(Path(args.image), Path(args.machine_share) if args.machine_share else None)
    print_report(info)
    if args.report:
        write_report(Path(args.report), info)
        print(f"Wrote {args.report}")
    # Conservative nonzero exit for obvious missing required pieces in a tokenized PBA.
    required = ["has_linuxpba", "has_sedtoken", "has_machine_share", "has_s99"]
    if not all(bool(info.get(k)) for k in required):
        return 2
    if info.get("s99_contains_old_temp_password_path"):
        return 3
    if args.machine_share and not info.get("embedded_machine_share_matches_supplied"):
        return 4
    return 0


def get_volume_filesystem(root: Path) -> Optional[str]:
    """Best-effort: the filesystem type name (e.g. "FAT32", "NTFS") for a
    Windows volume root, or None if it can't be determined (not Windows, or
    the API call failed). Callers should treat None as "unknown, don't
    block on it" rather than as a failure."""
    if os.name != "nt":
        return None
    try:
        root_str = str(root)
        if not root_str.endswith("\\"):
            root_str += "\\"
        fs_name_buf = ctypes.create_unicode_buffer(261)
        vol_name_buf = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_uint(0)
        max_component_len = ctypes.c_uint(0)
        fs_flags = ctypes.c_uint(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root_str),
            vol_name_buf, ctypes.sizeof(vol_name_buf),
            ctypes.byref(serial),
            ctypes.byref(max_component_len),
            ctypes.byref(fs_flags),
            fs_name_buf, ctypes.sizeof(fs_name_buf),
        )
        if not ok:
            return None
        return fs_name_buf.value or None
    except OSError:
        return None


def check_usb_filesystem(root: Path) -> None:
    """Fail closed if root is a Windows volume we can positively identify as
    NOT FAT-family. The PBA only ever mounts token sticks with
    `mount -t vfat`; an NTFS/exFAT stick looks completely correct from
    Windows (UNLOCK.BIN sits right there) but is silently invisible at
    boot, since the mount itself never succeeds. Unknown/undetectable
    filesystems are not blocked -- best-effort, not a hard requirement when
    we can't actually check."""
    fs = get_volume_filesystem(root)
    if fs is None:
        return
    if fs.upper() not in ("FAT", "FAT16", "FAT32", "VFAT"):
        fail(f"{root} is formatted {fs}, not FAT/FAT32. The PBA only mounts token "
             f"sticks as FAT ('mount -t vfat'); an NTFS/exFAT stick looks correct "
             f"from Windows but is invisible at boot. Reformat it as FAT32 first.")


def cmd_install_token_usb(args: argparse.Namespace) -> int:
    src = Path(args.unlock_bin)
    data = read_share(src)
    root = Path(args.usb)
    if not root.exists() or not root.is_dir():
        fail(f"USB root does not exist or is not a directory: {root}")
    check_usb_filesystem(root)
    dest_dir = root / "SEDUTIL"
    dest = dest_dir / "UNLOCK.BIN"
    if dest.exists() and not args.force:
        fail(f"Refusing to overwrite existing token file: {dest} (use --force)")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    if dest.read_bytes() != data:
        fail("Copied token file did not verify byte-for-byte.")
    print(f"Installed {dest}")
    print(f"sha256: {sha256_bytes(data)}")
    return 0


def cmd_make_all(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    unlock_out: Optional[Path] = None
    if args.usb:
        root = Path(args.usb)
        if not root.exists() or not root.is_dir():
            fail(f"USB root does not exist or is not a directory: {root}")
        check_usb_filesystem(root)
        unlock_out = root / "SEDUTIL" / "UNLOCK.BIN"
    password = validate_password(get_password_from_args(args))
    machine, unlock = create_share_files(password, out, force=args.force, unlock_out=unlock_out)
    print(f"Created {machine}")
    print(f"Created {unlock}")
    image_output = out / args.name
    raw_out, gz_out, report, info = transform_image(
        input_path=Path(args.input),
        machine_share_path=machine,
        sedtoken_path=Path(args.sedtoken),
        script_path=Path(args.script),
        output=image_output,
        force=args.force,
        slim_rootfs=args.slim_rootfs,
    )
    print(f"Wrote {raw_out}")
    print(f"Wrote {gz_out}")
    print(f"Wrote {report}")
    print(f"raw_sha256: {info['raw_sha256']}")
    print(f"gz_sha256:  {info['gz_sha256']}")
    if unlock_out is not None:
        print(f"Token installed directly at {unlock}; no UNLOCK.BIN was written to {out}.")
    else:
        print("Next: copy UNLOCK.BIN to the runtime token USB as \\SEDUTIL\\UNLOCK.BIN, or run install-token-usb.")
        print(f"SECURITY: {out} now holds both shares (and the image embeds the machine share); delete it after the token is installed and the PBA is deployed.")
    return 0


def default_script_path() -> Optional[Path]:
    here = Path(__file__).resolve().parent
    p = here / "pba" / "S99PBA.sh"
    return p if p.exists() else None


def add_password_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--password", help="INSECURE: password as command-line text; useful only for disposable tests.")
    p.add_argument("--password-stdin", action="store_true", help="Read one password line from standard input.")
    p.add_argument("--no-confirm", action="store_true", help="Do not ask for password confirmation when prompting.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="sedutil PBA USB-token personalizer")
    parser.add_argument("--version", action="version", version=f"sedutil_token_pba.py {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("create-token", help="Generate machine-share.bin and UNLOCK.BIN locally")
    p.add_argument("--out", required=True, help="Output directory for machine-share.bin and UNLOCK.BIN")
    p.add_argument("--force", action="store_true", help="Overwrite existing output files")
    add_password_args(p)
    p.set_defaults(func=cmd_create_token)

    p = sub.add_parser("verify-shares", help="Verify that machine-share.bin and UNLOCK.BIN match without printing the password")
    p.add_argument("--machine-share", required=True)
    p.add_argument("--unlock-bin", required=True)
    p.set_defaults(func=cmd_verify_shares)

    p = sub.add_parser("personalize", help="Inject sedtoken, S99PBA.sh, and machine-share.bin into a PBA image")
    p.add_argument("--input", required=True, help="Original PBA .img or .img.gz")
    p.add_argument("--machine-share", required=True, help="machine-share.bin generated by create-token")
    p.add_argument("--sedtoken", required=True, help="Static Linux sedtoken ELF binary to inject")
    p.add_argument("--script", default=str(default_script_path() or ""), help="S99PBA.sh to inject; defaults to the included pba/S99PBA.sh")
    p.add_argument("--output", required=True, help="Output path/base. Produces both .img and .img.gz")
    p.add_argument("--slim-rootfs", action="store_true",
                    help="Shrink the PBA root filesystem so it unpacks faster at boot: remove kernel modules "
                         "for hardware no PBA software uses (webcams/TV, WiFi, Bluetooth, sound, sensors, and "
                         "graphics when the kernel has a built-in firmware console), keeping anything a remaining "
                         "module depends on, and compress the rootfs with gzip instead of xz. Every storage, USB, "
                         "input, filesystem, crypto and network driver is kept. Off by default.")
    p.add_argument("--force", action="store_true", help="Overwrite existing outputs")
    p.set_defaults(func=cmd_personalize)

    p = sub.add_parser("verify", help="Inspect a generated PBA image")
    p.add_argument("--image", required=True, help="PBA .img or .img.gz")
    p.add_argument("--machine-share", help="Optional machine-share.bin to compare with embedded copy")
    p.add_argument("--report", help="Optional path to write verification report")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("install-token-usb", help="Copy UNLOCK.BIN to a USB root as SEDUTIL/UNLOCK.BIN")
    p.add_argument("--unlock-bin", required=True, help="UNLOCK.BIN generated by create-token")
    p.add_argument("--usb", required=True, help="USB root path (your USB stick's drive letter on Windows, e.g. X:\\)")
    p.add_argument("--force", action="store_true", help="Overwrite existing SEDUTIL/UNLOCK.BIN")
    p.set_defaults(func=cmd_install_token_usb)

    p = sub.add_parser("make-all", help="Create shares and personalize an image in one local operation")
    p.add_argument("--input", required=True, help="Original PBA .img or .img.gz")
    p.add_argument("--sedtoken", required=True, help="Static Linux sedtoken ELF binary to inject")
    p.add_argument("--script", default=str(default_script_path() or ""), help="S99PBA.sh to inject; defaults to the included pba/S99PBA.sh")
    p.add_argument("--out", required=True, help="Output directory for shares, images, and report")
    p.add_argument("--name", default="sedutil-token-personalized", help="Output image base name within --out")
    p.add_argument("--usb", help="Write UNLOCK.BIN directly to this USB root (as SEDUTIL\\UNLOCK.BIN) instead of into --out, so the two shares never coexist in the output folder")
    p.add_argument("--slim-rootfs", action="store_true",
                    help="Shrink the PBA root filesystem so it unpacks faster at boot: remove kernel modules "
                         "for hardware no PBA software uses (webcams/TV, WiFi, Bluetooth, sound, sensors, and "
                         "graphics when the kernel has a built-in firmware console), keeping anything a remaining "
                         "module depends on, and compress the rootfs with gzip instead of xz. Every storage, USB, "
                         "input, filesystem, crypto and network driver is kept. Off by default.")
    p.add_argument("--force", action="store_true", help="Overwrite existing outputs")
    add_password_args(p)
    p.set_defaults(func=cmd_make_all)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    if sys.version_info < PY_MIN:
        print(f"Python {PY_MIN[0]}.{PY_MIN[1]}+ is required; running {sys.version.split()[0]}", file=sys.stderr)
        return 70
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if getattr(args, "script", None) == "":
            fail("No default S99PBA.sh found; pass --script explicitly.")
        return int(args.func(args))
    except ToolError as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
