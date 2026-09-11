"""Tests for --slim-rootfs (plan_slim_rootfs, slim_kernel_modules, the list of
removed modules, and the gzip rootfs), against fully synthetic PBA images.

--slim-rootfs is a denylist: it removes only drivers for hardware no PBA
software uses (webcams/TV, WiFi, Bluetooth, sound, sensors, and graphics when
the kernel has a built-in firmware console) and keeps everything else. The
synthetic lib/modules tree mixes modules from those categories with ones that
must survive -- network, storage, USB -- plus dependencies that cross between
them, shaped after what the pinned base image actually contains.
"""

import gzip
import lzma
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import sedutil_token_pba as stp
from test_sedutil_token_pba import SCRIPT_PATH, SECTOR, build_rootfs_xz, build_synthetic_pba

TEST_KVER = "lib/modules/4.14.0-test/"

# module path -> its modules.dep dependencies, both relative to TEST_KVER.
TEST_MODULES = {
    # Network drivers, including dependencies that live outside drivers/net.
    "kernel/drivers/net/ethernet/realtek/r8169.ko": ["kernel/drivers/net/mii.ko"],
    "kernel/drivers/net/mii.ko": [],
    "kernel/drivers/net/ethernet/intel/igb/igb.ko": [
        "kernel/drivers/ptp/ptp.ko", "kernel/drivers/i2c/algos/i2c-algo-bit.ko"],
    "kernel/drivers/ptp/ptp.ko": ["kernel/drivers/pps/pps_core.ko"],
    "kernel/drivers/pps/pps_core.ko": [],
    "kernel/drivers/i2c/algos/i2c-algo-bit.ko": [],
    "kernel/drivers/net/usb/usbnet.ko": [],
    "kernel/drivers/net/phy/realtek.ko": [],
    "kernel/drivers/net/vmxnet3/vmxnet3.ko": [],
    # Storage and USB are never on the denylist.
    "kernel/drivers/scsi/megaraid/megaraid_sas.ko": [],
    "kernel/drivers/usb/gadget/function/usb_f_uvc.ko": ["kernel/drivers/media/v4l2-core/videobuf2-core.ko"],
    # Denylisted categories.
    "kernel/drivers/media/v4l2-core/videobuf2-core.ko": [],  # kept back: usb_f_uvc needs it
    "kernel/drivers/media/v4l2-core/videodev.ko": [],
    "kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko": ["kernel/net/wireless/cfg80211.ko"],
    "kernel/net/wireless/cfg80211.ko": [],
    "kernel/drivers/bluetooth/btusb.ko": ["kernel/net/bluetooth/bluetooth.ko"],
    "kernel/net/bluetooth/bluetooth.ko": [],
    "kernel/sound/core/snd.ko": [],
    "kernel/drivers/hwmon/coretemp.ko": [],
    "kernel/drivers/hwmon/hwmon-vid.ko": [],  # kept back: igb soft-depends on it
    "kernel/drivers/gpu/drm/i915/i915.ko": ["kernel/drivers/gpu/drm/drm.ko"],
    "kernel/drivers/gpu/drm/drm.ko": [],
}

# igb soft-depends on hwmon-vid, spelled with '_' as modprobe allows. The
# crc32c softdep names a module built into the kernel (no .ko file), which
# must simply be ignored.
TEST_SOFTDEP = "softdep igb post: hwmon_vid\nsoftdep r8169 pre: crc32c\n"

GRAPHICS = {"kernel/drivers/gpu/drm/i915/i915.ko", "kernel/drivers/gpu/drm/drm.ko"}
WIFI = {"kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko", "kernel/net/wireless/cfg80211.ko"}
# Removed when the kernel has a built-in firmware console and the image has
# no software for any denylisted category.
SLIM_REMOVED = GRAPHICS | WIFI | {
    "kernel/drivers/media/v4l2-core/videodev.ko",
    "kernel/drivers/bluetooth/btusb.ko",
    "kernel/net/bluetooth/bluetooth.ko",
    "kernel/sound/core/snd.ko",
    "kernel/drivers/hwmon/coretemp.ko",
}
SLIM_KEPT = set(TEST_MODULES) - SLIM_REMOVED

# The two console options the graphics decision needs, shaped like the real
# PBA kernel's config (which also builds these in).
GOOD_KERNEL_CONFIG = """CONFIG_FB_EFI=y
CONFIG_FRAMEBUFFER_CONSOLE=y
CONFIG_VFAT_FS=y
CONFIG_IPV6=m
"""


def module_entries(modules=None, softdep=TEST_SOFTDEP, with_dep_file=True, omit=()):
    """more_entries for build_rootfs_xz: a lib/modules tree plus its index."""
    modules = TEST_MODULES if modules is None else modules
    entries = []
    if with_dep_file:
        dep = "".join(f"{m}: {' '.join(d)}\n" if d else f"{m}:\n" for m, d in modules.items())
        entries.append((TEST_KVER + "modules.dep", dep.encode(), stat.S_IFREG | 0o644))
        entries.append((TEST_KVER + "modules.softdep", softdep.encode(), stat.S_IFREG | 0o644))
    for m in modules:
        if m not in omit:
            entries.append((TEST_KVER + m, f"fake module {m}".encode(), stat.S_IFREG | 0o644))
    return tuple(entries)


def program(path):
    """more_entries item for a program in the image's userspace."""
    return (path, b"ELF fake program", stat.S_IFREG | 0o755)


def fake_kernel(config=GOOD_KERNEL_CONFIG, compress=gzip.compress, with_config=True):
    """A stand-in bzImage: setup-code bytes, then a compressed "vmlinux" that
    carries the config after an IKCFG_ST marker, as CONFIG_IKCONFIG does."""
    vmlinux = b"fake vmlinux text " * 64
    if with_config:
        vmlinux += b"IKCFG_ST" + gzip.compress(config.encode()) + b"IKCFG_ED"
    vmlinux += b"more fake kernel " * 64
    return b"MZ fake bzImage setup code " * 8 + compress(vmlinux)


def rootfs_of(image_path):
    """(the raw rootfs.cpio.xz bytes, the parsed cpio archive) of a built image."""
    raw, _ = stp.read_input_image(image_path)
    gpt = stp.parse_gpt(raw)
    blob = stp.Fat16Image(bytearray(raw), gpt.first_lba * SECTOR).read_file(stp.ROOTFS_PATH)
    return blob, stp.CpioNewc.read(stp.decompress_rootfs(blob)[0])


def module_paths(archive):
    return {e.name[len(TEST_KVER):] for e in archive.entries
            if e.name.startswith(TEST_KVER) and e.name.endswith(".ko")}


class SlimRootfsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        password = stp.validate_password("SlimRootfsPw1")
        self.machine, _ = stp.create_share_files(password, self.dir)
        self.sedtoken = self.dir / "sedtoken.bin"
        self.sedtoken.write_bytes(b"ELF fake sedtoken " + os.urandom(1000))
        self.input_img = self.write_image("base.img", module_entries())

    def write_image(self, name, more_entries, kernel=None):
        kernel = fake_kernel() if kernel is None else kernel
        path = self.dir / name
        path.write_bytes(build_synthetic_pba(build_rootfs_xz(more_entries=more_entries), kernel=kernel))
        return path

    def transform(self, input_path, slim, out="personalized"):
        return stp.transform_image(
            input_path=input_path,
            machine_share_path=self.machine,
            sedtoken_path=self.sedtoken,
            script_path=SCRIPT_PATH,
            output=self.dir / out,
            force=True,
            slim_rootfs=slim,
        )

    def slim_modules(self, image):
        return module_paths(rootfs_of(self.transform(image, slim=True)[0])[1])

    # --- what the denylist removes and keeps -------------------------------

    def test_default_keeps_xz_and_every_module(self):
        raw_out, _, _, report = self.transform(self.input_img, slim=False)
        blob, archive = rootfs_of(raw_out)
        self.assertTrue(blob.startswith(stp.XZ_MAGIC))
        self.assertEqual(module_paths(archive), set(TEST_MODULES))
        self.assertFalse(report["slim_rootfs"])
        self.assertNotIn("kernel_modules_kept", report)

    def test_slim_removes_only_drivers_for_hardware_no_pba_software_uses(self):
        self.assertEqual(self.slim_modules(self.input_img), SLIM_KEPT)

    def test_slim_keeps_storage_usb_and_every_network_driver(self):
        kept = self.slim_modules(self.input_img)
        for m in ("kernel/drivers/scsi/megaraid/megaraid_sas.ko",
                  "kernel/drivers/usb/gadget/function/usb_f_uvc.ko",
                  "kernel/drivers/net/vmxnet3/vmxnet3.ko",
                  "kernel/drivers/net/ethernet/realtek/r8169.ko"):
            self.assertIn(m, kept)

    def test_slim_keeps_what_a_remaining_module_needs(self):
        kept = self.slim_modules(self.input_img)
        self.assertIn("kernel/drivers/media/v4l2-core/videobuf2-core.ko", kept)  # modules.dep
        self.assertIn("kernel/drivers/hwmon/hwmon-vid.ko", kept)                 # modules.softdep
        self.assertIn("kernel/drivers/pps/pps_core.ko", kept)                    # transitive

    def test_slim_writes_gzip_and_verify_reads_it(self):
        raw_out, _, _, report = self.transform(self.input_img, slim=True)
        blob, archive = rootfs_of(raw_out)
        self.assertTrue(blob.startswith(stp.GZIP_MAGIC))
        self.assertTrue(archive.has(TEST_KVER + "modules.dep"))  # index files are left alone
        self.assertEqual(report["rootfs_compression_in"], "xz")
        self.assertEqual(report["rootfs_compression_out"], "gzip")
        self.assertEqual(report["kernel_modules_before"], len(TEST_MODULES))
        self.assertEqual(report["kernel_modules_kept"], len(SLIM_KEPT))
        self.assertEqual(report["kernel_modules_removed"], len(SLIM_REMOVED))
        self.assertEqual(report["slim_dropped_categories"],
                         "webcams/TV/video capture, WiFi, Bluetooth, sound, sensors, graphics")
        self.assertEqual(report["slim_kept_categories"], "none")

        info = stp.inspect_image(raw_out, self.machine)
        self.assertEqual(info["rootfs_compression"], "gzip")
        self.assertEqual(info["kernel_module_count"], len(SLIM_KEPT))
        for key in ("has_linuxpba", "has_sedtoken", "has_machine_share", "has_s99"):
            self.assertTrue(info[key], key)
        self.assertTrue(info["embedded_machine_share_matches_supplied"])

    def test_slimmed_image_can_be_personalized_again(self):
        first, _, _, _ = self.transform(self.input_img, slim=True, out="first")
        again, _, _, report = self.transform(first, slim=True, out="second")
        self.assertEqual(report["rootfs_compression_in"], "gzip")
        self.assertEqual(module_paths(rootfs_of(again)[1]), SLIM_KEPT)

        # Without the flag a slimmed input goes back to xz, and nothing that
        # was removed comes back.
        plain, _, _, _ = self.transform(first, slim=False, out="third")
        blob, archive = rootfs_of(plain)
        self.assertTrue(blob.startswith(stp.XZ_MAGIC))
        self.assertEqual(module_paths(archive), SLIM_KEPT)

    # --- the list of what was removed ---------------------------------------

    def test_slim_writes_a_list_of_what_it_removed(self):
        raw_out, _, _, report = self.transform(self.input_img, slim=True)
        listing = Path(str(raw_out) + ".slim-removed.txt")
        self.assertEqual(report["slim_removed_list"], str(listing))
        text = listing.read_text(encoding="utf-8")
        self.assertIn("Removed, by category:", text)
        for m in SLIM_REMOVED:
            self.assertIn(TEST_KVER + m, text)
        for m in SLIM_KEPT:
            self.assertNotIn(TEST_KVER + m, text)
        self.assertIn("kernel/drivers/media/v4l2-core/videobuf2-core.ko  "
                      "(needed by kernel/drivers/usb/gadget/function/usb_f_uvc.ko)", text)
        self.assertIn("kernel/drivers/hwmon/hwmon-vid.ko  "
                      "(needed by kernel/drivers/net/ethernet/intel/igb/igb.ko)", text)

    def test_default_build_writes_no_list_and_clears_a_stale_one(self):
        self.transform(self.input_img, slim=True, out="same")
        raw_out, _, _, report = self.transform(self.input_img, slim=False, out="same")
        self.assertFalse(Path(str(raw_out) + ".slim-removed.txt").exists())
        self.assertNotIn("slim_removed_list", report)

    # --- trim less, never refuse --------------------------------------------

    def test_slim_without_modules_dep_keeps_every_module(self):
        img = self.write_image("no-dep.img", module_entries(with_dep_file=False))
        raw_out, _, _, report = self.transform(img, slim=True)
        blob, archive = rootfs_of(raw_out)
        self.assertTrue(blob.startswith(stp.GZIP_MAGIC))
        self.assertEqual(module_paths(archive), set(TEST_MODULES))
        self.assertFalse(report["kernel_modules_dep_found"])

    def test_slim_accepts_an_image_with_a_missing_dependency(self):
        # The base image's own inconsistency: it would fail the same way stock.
        img = self.write_image("broken.img", module_entries(omit={"kernel/drivers/ptp/ptp.ko"}))
        self.assertEqual(self.slim_modules(img), SLIM_KEPT - {"kernel/drivers/ptp/ptp.ko"})

    def test_graphics_kept_without_a_kernel(self):
        img = self.write_image("no-kernel.img", module_entries(), kernel=b"")
        raw_out, _, _, report = self.transform(img, slim=True)
        self.assertTrue(GRAPHICS <= module_paths(rootfs_of(raw_out)[1]))
        self.assertIn("graphics drivers", report["slim_kept_categories"])
        self.assertNotIn("graphics", report["slim_dropped_categories"])

    def test_graphics_kept_without_an_embedded_config(self):
        img = self.write_image("no-config.img", module_entries(), kernel=fake_kernel(with_config=False))
        self.assertTrue(GRAPHICS <= self.slim_modules(img))

    def test_graphics_kept_without_a_built_in_firmware_console(self):
        config = GOOD_KERNEL_CONFIG.replace("CONFIG_FB_EFI=y", "CONFIG_FB_EFI=m")
        img = self.write_image("no-efifb.img", module_entries(), kernel=fake_kernel(config))
        raw_out, _, _, report = self.transform(img, slim=True)
        self.assertTrue(GRAPHICS <= module_paths(rootfs_of(raw_out)[1]))
        self.assertIn("CONFIG_FB_EFI", report["slim_kept_categories"])

    def test_graphics_dropped_with_an_xz_compressed_kernel(self):
        xz_kernel = fake_kernel(compress=lambda b: lzma.compress(b, format=lzma.FORMAT_XZ))
        img = self.write_image("xz-kernel.img", module_entries(), kernel=xz_kernel)
        self.assertFalse(GRAPHICS & self.slim_modules(img))

    def test_graphics_kept_when_the_image_has_a_display_server(self):
        img = self.write_image("xorg.img", module_entries() + (program("usr/bin/Xorg"),))
        raw_out, _, _, report = self.transform(img, slim=True)
        self.assertTrue(GRAPHICS <= module_paths(rootfs_of(raw_out)[1]))
        self.assertIn("Xorg", report["slim_kept_categories"])

    def test_wifi_kept_when_the_image_has_wifi_software(self):
        img = self.write_image("wifi.img", module_entries() + (program("usr/sbin/wpa_supplicant"),))
        raw_out, _, _, report = self.transform(img, slim=True)
        self.assertTrue(WIFI <= module_paths(rootfs_of(raw_out)[1]))
        self.assertIn("wpa_supplicant", report["slim_kept_categories"])
        self.assertNotIn("WiFi", report["slim_dropped_categories"])

    def test_default_build_needs_no_kernel(self):
        img = self.write_image("no-kernel-default.img", module_entries(), kernel=b"")
        raw_out, _, _, _ = self.transform(img, slim=False)
        self.assertEqual(module_paths(rootfs_of(raw_out)[1]), set(TEST_MODULES))

    # --- the rest of the build ----------------------------------------------

    def test_slim_leaves_no_old_rootfs_bytes_in_released_space(self):
        # An incompressible graphics module the trim removes makes the new
        # rootfs much smaller than the old one, so replace_file releases
        # clusters that still hold old rootfs bytes; none may survive.
        big = (TEST_KVER + "kernel/drivers/gpu/big.ko", os.urandom(300_000), stat.S_IFREG | 0o644)
        img = self.write_image("big.img", module_entries() + (big,))
        raw_out, _, _, report = self.transform(img, slim=True)
        self.assertGreater(report["esp_free_bytes_zeroed"], 250_000)
        out = bytearray(raw_out.read_bytes())
        fs = stp.Fat16Image(out, stp.parse_gpt(bytes(out)).first_lba * SECTOR)
        zero = bytes(fs.cluster_size)
        for c in range(2, fs.num_clusters + 2):
            if fs.get_next(c) == 0:
                self.assertEqual(bytes(out[fs.clus_off(c):fs.clus_off(c) + fs.cluster_size]), zero, c)

    def test_slim_rootfs_cli_flag(self):
        rc = stp.main([
            "personalize",
            "--input", str(self.input_img),
            "--machine-share", str(self.machine),
            "--sedtoken", str(self.sedtoken),
            "--script", str(SCRIPT_PATH),
            "--output", str(self.dir / "personalized-cli-slim"),
            "--slim-rootfs",
            "--force",
        ])
        self.assertEqual(rc, 0)
        blob, archive = rootfs_of(self.dir / "personalized-cli-slim.img")
        self.assertTrue(blob.startswith(stp.GZIP_MAGIC))
        self.assertEqual(module_paths(archive), SLIM_KEPT)

    def test_unrecognized_rootfs_compression_refused(self):
        with self.assertRaises(stp.ToolError):
            stp.decompress_rootfs(b"070701 an uncompressed cpio header")


if __name__ == "__main__":
    unittest.main()
