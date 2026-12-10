# PSN Name Redirect

Instead of requiring system-wide DNS overrides, `openpak_ca.sprx` handles PSN host routing dynamically in the VSH resolver layer (`plugin/catcher.h` + `/dev_hdd0/openpak/catchlist.dat`).

Switching back to PSN in the OpenPak PS3 Patcher restores the backed-up `.orig` certificates, removes `/dev_hdd0/plugins/openpak_ca.sprx` from `/dev_hdd0/boot_plugins.txt`, and prompts a clean reboot.
