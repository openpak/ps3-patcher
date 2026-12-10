# PS3 DNS Catcher

The patcher uses an in-process resolver query hook (`plugin/catcher.h`) backed by OpenPak's signed network ceiling and PS3 platform profile:

- Matching PSN domain families resolve directly to the OpenPak server endpoint without changing the console's DNS settings.
- Non-matching hostnames fall through unchanged to the console's configured DNS server.
- The app verifies the signed ceiling envelope with Ed25519 against pinned public keys, writes `/dev_hdd0/openpak/catchlist.dat`, and refreshes periodically.
- Safety bypass: placing `openpak_nohook` on a plugged-in USB stick root or at `/dev_hdd0/openpak/nohook` skips installing the resolver hook for that boot.
