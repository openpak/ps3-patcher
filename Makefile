# OpenPak PS3 Patcher. Two steps:
#   make stage    fetch the OpenPak CA (pin-checked) and produce dist/ + the plugin poke header.
#   make plugin   build openpak_ca.sprx (needs PSL1GHT; see plugin/Makefile).
#   make pkg      build the installable OpenPak-PS3-Patcher-v<VERSION>.pkg (needs PSL1GHT)
#   make test     build and run the host-side C unit tests (catcher + signed ceiling/cache/refresh)
#   make          stage + plugin.
# Override the vsh addresses for a non-4.93 firmware by exporting ADDR_* (see tools/stage.sh).

all: stage plugin

stage:
	sh tools/stage.sh $(CA)

plugin:
	$(MAKE) -C plugin

pkg: stage plugin
	$(MAKE) -C app pkg APP_VERSION=$(VERSION)

test:
	@mkdir -p dist/test
	cc -O2 -Wall -Wextra -Iplugin -o dist/test/test_catcher tools/test_catcher.c
	./dist/test/test_catcher
	cc -O2 -Wall -Wextra -Iplugin -Iapp/source -o dist/test/test_ceiling tools/test_ceiling.c app/source/ceiling.c app/source/ed25519.c
	./dist/test/test_ceiling

clean:
	$(MAKE) -C app clean
	$(MAKE) -C plugin clean
	rm -rf dist

VERSION ?= dev

.PHONY: all stage plugin pkg test clean
