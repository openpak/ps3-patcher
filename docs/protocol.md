# Protocol: what the PS3 Patcher configures

OpenPak patches the console at runtime rather than modifying game binaries or system executables on flash:

1. **CA trust:** Copies the OpenPak network CA certificate to `/dev_flash/data/cert/CA01.cer` and `CA59.cer` (saving `.orig` backups first in `/dev_hdd0/openpak/backup/`).
2. **Runtime trust pokes:** The resident VSH plugin (`openpak_ca.sprx`) relaxes the boot-time certificate hash check and updates the expected issuer CN match so the OpenPak CA chain validates for PSN requests.
3. **DNS catcher:** Resolves OpenPak-supported PSN domains to the active OpenPak server via a lightweight resolver query hook while letting non-PSN domains resolve normally through the console's configured DNS.
