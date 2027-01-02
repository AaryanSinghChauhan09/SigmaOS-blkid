# SigmaOS-blkid

blkid(8)-compatible block device filesystem prober

**Status:** Implemented · stability `stable` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `blkid`, `sigmaos-blkid`
- **Depends on:** none declared
- **Test evidence:** `cargo test: 5 fixture probes; cross-verified vs blkid -p on mkfs.ext4/xfs/vfat/iso images`
- **Next milestone:** Hardware and runtime integration

## Overview

blkid(8)-compatible block device filesystem prober.

Low-level signature probing of files/block devices, matching
libblkid's probe set: ext2/3/4 (superblock magic + incompat features),
xfs (`XFSB`), btrfs (`_BHRfS_M`), vfat, ntfs, exfat, swap
(`SWAPSPACE2`), iso9660 (`CD001`), squashfs, f2fs, cramfs, erofs,
hfs/hfsplus, minix, LUKS.

Extracts `TYPE`, `UUID`, `LABEL`, `VERSION`, `BLOCK_SIZE`, `FSSIZE`
fields. Output formats: `full` (`DEV: K="V" ...`), `export`
(`K="V"` per line), `value`. `-t TYPE=x` filtering with exit code 2
on no match, matching blkid semantics.

## Usage

```sh
blkid [-p] [-t TAG=VALUE] [-o full|export|value] [DEVICE...]
```

With no DEVICE it scans `/dev/{sd,vd,nvme,mmcblk,loop}*`.

## Verification

Cross-verified against `blkid -p` on real `mkfs.ext4`, `mkfs.xfs`,
`mkfs.vfat`, and `mkisofs` images — UUID/LABEL/TYPE all identical
(e.g. XFS `de3bdf3d-7ccc-48a1-9caa-28e75998cde7` matched exactly).

## License

GPL-3.0-or-later — see LICENSE.

## What's next

- Declared next milestone: Hardware and runtime integration
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-blkid)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
