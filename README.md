# sedutil-token-pba

Unlock a sedutil-protected TCG Opal drive at boot with a USB token. This is useful for headless machines that need to restart without someone at the keyboard.

<img width="580" alt="sedutil pre-boot screen showing the USB token search" src="docs/images/boot-screenshot.png" />

With the token inserted, the personalized pre-boot authentication (PBA) image unlocks the drive automatically. Without a usable token, it prompts for your password. **Press Esc within three seconds of the prompt** to skip the search and type your password, even with the token inserted.

[Before you start](#before-you-start) · [How it works](#how-it-works) · [Setup and Installation](#setup-and-installation) · [UEFI recovery](#uefi-recovery) · [Command reference](#command-reference)

## Before you start

This is an unsupported personal project for experienced sedutil users. Issues and pull requests may go unanswered.

> [!WARNING]
> **Store the USB token securely, separate from the computer and any copies of the personalized PBA image.** Anyone with both the token file (`UNLOCK.BIN`) and the personalized PBA image can reconstruct your **drive unlock password**. A copy of each is enough.
>
> A configuration mistake can cost you access to your drive. Proceed only if you have all of the following.
>
> - A working sedutil UEFI64 PBA on the target drive and a copy of the same base image.
> - A tested, bootable sedutil USB stick and a separate tested sedutil recovery USB stick.
> - A current, complete backup of the drive.
> - The drive unlock password, verified by typing it at boot. Store it securely, separate from the token and computer. If you lose the token and forget the password, this tool cannot recover it.

You'll also need a **FAT or FAT32** USB stick for the token and a separate spare stick for testing the new boot image. The PBA cannot read tokens on NTFS or exFAT. On Windows, the tool checks the filesystem when you supply a drive letter.

### Compatible base images

Use the same UEFI64 image you originally installed. The personalizer preserves the disk and partition identifiers from its input, which helps existing UEFI boot entries keep working. If you can't identify the original image, stop before replacing the installed PBA.

Both of these images have been boot-tested on hardware with USB token unlock. The hashes are for the **decompressed** `.img` files.

| Base image | Source | SHA-256 |
|---|---|---|
| `UEFI64.img.gz` | [Drive Trust Alliance](https://github.com/Drive-Trust-Alliance/sedutil) | `2f8f9f0499f7ad796465552e0bc7b3996ac1bacf2b977161de702b211c36654a` |
| `UEFI64--1.15-5ad84d8.img.gz` | [ChubbyAnt](https://github.com/ChubbyAnt/sedutil) | `bdcd0399a01b063c7132b79de3c3ecf7ec476fd4d40af677db3f221dcda36462` |

Other images are untested. The tool expects a GPT image whose first partition is a FAT16 EFI System Partition containing `\EFI\BOOT\rootfs.cpio.xz`. The root filesystem must include `/sbin/linuxpba`.

## How it works

The Python personalizer splits your existing drive password into two shares using XOR.

| Share | Where it goes |
|---|---|
| `machine-share.bin` | Inside the personalized PBA at `/etc/sedutil/machine-share.bin` |
| `UNLOCK.BIN` | On the USB token at `\SEDUTIL\UNLOCK.BIN` |

At boot, `S99PBA.sh` scans removable media. When it finds a matching token, the `sedtoken` helper reconstructs the password in memory and pipes it directly to `linuxpba`.

Neither share alone reveals the password. Leaving the token plugged in allows anyone with physical access to boot the computer. See the [security model](SECURITY.md) for details.

## Setup and Installation

Download or clone this repository and run the examples from its root directory. You supply the sedutil base image. This project distributes only its own code and helper binary. It includes no sedutil source, binaries or PBA images.

Use Python **3.12 or later** on Windows or Linux. The personalizer uses only the standard library. The build examples use PowerShell. For installation, boot an external Linux rescue environment.

### 1. Get the Linux helper

Download `sedtoken-linux-x86_64` and its `.sha256` file from the [latest release](https://github.com/lellis1936/sedutil-token-pba/releases/latest). The PBA runs Linux even when the installed operating system is Windows.

Save both files in a `bin` folder under the repository root. Compare the SHA-256 values below, ignoring letter case and the filename. Stop if they differ.

```powershell
(Get-FileHash .\bin\sedtoken-linux-x86_64 -Algorithm SHA256).Hash
Get-Content .\bin\sedtoken-linux-x86_64.sha256
```

<details>
<summary>Build the helper yourself on Linux</summary>

The release workflow uses `musl-gcc` from `musl-tools` for a small static binary. You can also use `gcc` with static libraries installed.

```sh
mkdir -p bin
musl-gcc -static -Os -s -Wall -Wextra -o bin/sedtoken-linux-x86_64 src/sedtoken.c
sha256sum bin/sedtoken-linux-x86_64
```

</details>

### 2. Build the image and write the token

Replace `X:\` with the token stick's drive letter and use your own base image filename. The input can be `.img` or `.img.gz`. Choose a dedicated output folder outside cloud sync and automatic backups.

```powershell
python sedutil_token_pba.py make-all `
  --input UEFI64--1.15-5ad84d8.img.gz `
  --sedtoken .\bin\sedtoken-linux-x86_64 `
  --out C:\SedutilTokenBuild `
  --usb X:\
```

Enter your **existing** unlock password when prompted. The share format supports 1–256 printable ASCII characters. This command does not change the drive password.

With `--usb`, the tool writes `X:\SEDUTIL\UNLOCK.BIN` directly to the token. The output folder contains the machine share, both versions of the personalized image (`.img` and `.img.gz`) and a verification report.

**Optional faster startup.** Add `--slim-rootfs` to `make-all` or `personalize` to remove unused kernel modules and use gzip compression. On the tested ChubbyAnt image, kernel startup fell from 2.35 to 1.39 seconds. Review the `.slim-removed.txt` report and boot-test on your hardware. See the [implementation notes](docs/IMPLEMENTATION-NOTES.md) for details.

### 3. Copy the token if you omitted `--usb`

**Skip this step if you used the command above.** Without `--usb`, the output folder contains both shares. Protect it like your password until cleanup.

```powershell
python sedutil_token_pba.py install-token-usb `
  --unlock-bin C:\SedutilTokenBuild\UNLOCK.BIN `
  --usb X:\
```

### 4. Verify the image

```powershell
python sedutil_token_pba.py verify `
  --image C:\SedutilTokenBuild\sedutil-token-personalized.img.gz `
  --machine-share C:\SedutilTokenBuild\machine-share.bin
```

If verification fails, stop before installing the image.

### 5. Test and install

Write the personalized image to the **spare boot stick** using Rufus or balenaEtcher. Keep the token on its own stick. Before replacing the installed PBA, boot the spare stick and verify both automatic unlock with the token inserted and keyboard unlock without it.

Have a UEFI rescue USB with `efibootmgr` available in case you need to repair a boot entry. [SystemRescue](https://www.system-rescue.org/) is one option.

Boot an external sedutil rescue Linux environment. Do not write the shadow MBR from Windows running on the protected drive. Make the **uncompressed** `sedutil-token-personalized.img` accessible from the rescue environment.

Identify the target drive by model and serial number. The following [sedutil command](https://github.com/Drive-Trust-Alliance/sedutil/blob/master/docs/sedutil-cli.8) is a template. Replace both placeholders before running it. Use the whole drive device (for example, `/dev/sda`) and the sedutil build compatible with your existing PBA.

```text
sedutil-cli --loadPBAimage <Admin1-password> sedutil-token-personalized.img <verified-drive>
```

The password can appear in shell history and process listings. Use a trusted console and avoid recording the command.

Remove the rescue and test sticks. Verify the installed PBA boots and unlocks the drive with and without the token before cleanup.

### 6. Clean up

Delete the dedicated build folder and any temporary image copies, including the copy on the spare test stick. Keep your recovery media and securely stored password. To rebuild later, run `make-all` again with the password and deploy the new image and token together.

## UEFI recovery

If the drive no longer boots, check the firmware boot menu for the sedutil PBA entry. If it is missing, you may be able to recreate it in firmware setup.

Alternatively, boot the rescue USB in UEFI mode. Run `efibootmgr` to list entries and `lsblk` to identify the drive. Only recreate a missing entry after confirming the device, partition and loader path. This example assumes the PBA is on **partition 1 of `/dev/sda`**.

```sh
efibootmgr --create --disk /dev/sda --part 1 --label "SEDUTIL PBA" --loader '\EFI\BOOT\BOOTX64.EFI'
```

Run `efibootmgr` again to confirm the entry, then select it from the firmware boot menu.

## Command reference

| Command | Purpose |
|---|---|
| `make-all` | Create the shares and personalized image in one step |
| `create-token` | Generate the two shares separately from the image build |
| `verify-shares` | Check that the two shares match without displaying the password |
| `personalize` | Add the machine share, helper and boot script to a base image |
| `verify` | Check a personalized image and optionally compare its machine share |
| `install-token-usb` | Copy an existing `UNLOCK.BIN` to the token stick |

Run `python sedutil_token_pba.py <command> --help` for options.

## License and acknowledgments

[MIT](LICENSE). Thanks to the [Drive Trust Alliance](https://github.com/Drive-Trust-Alliance/sedutil) and [ChubbyAnt](https://github.com/ChubbyAnt/sedutil) for the sedutil tools and PBA images used for testing.
