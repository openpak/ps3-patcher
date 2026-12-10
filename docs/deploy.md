# Deploy: installing the PS3 Patcher

## Requirements

- Firmware 4.93 CEX with Evilnat CFW (Cobra/syscall 8 enabled) or HFW + HEN.
- FAT32 USB drive for `.pkg` installation.

## Install & Switch to OpenPak

1. Download `OpenPak-PS3-Patcher-<tag>.pkg` from GitHub Releases onto a FAT32 USB drive and install via **Game > Package Manager**.
2. Launch **OpenPak PS3 Patcher**, confirm **Switch to OpenPak?**, and reboot when prompted.
3. Wait ~45 seconds after XMB boot for the deferred DNS catcher hook to attach; if using Evilnat anti-ban syscall guards, disable syscalls afterwards via Evilnat Tools.

## Switch back to PSN

Launch **OpenPak PS3 Patcher** and select **Switch back to PSN?**, then reboot to restore stock certificates and clear the boot plugin entry.
