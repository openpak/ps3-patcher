# OpenPak PS3 Patcher app -> OpenPak-PS3-Patcher-<tag>.pkg (PSL1GHT).
#   make -C app pkg APP_VERSION=0.2.0     (needs PS3DEV/PSL1GHT; run from the repo root via `make pkg`)
# The package carries USRDIR/ca/{CA01,CA59}.cer (staged by tools/stage.sh) and USRDIR/openpak_ca.sprx.

ifeq ($(strip $(PS3DEV)),)
$(error PS3DEV is not set)
endif
ifeq ($(strip $(PSL1GHT)),)
export PSL1GHT := $(PS3DEV)
endif

include $(PSL1GHT)/ppu_rules

TARGET     := openpak-ps3-patcher
APP_VERSION?= dev
TITLE      := OpenPak PS3 Patcher
APPID      := OPNP00001
CONTENTID  := UP0001-$(APPID)_00-0000000000000000
SFOXML     := $(CURDIR)/sfo.xml
ICON0      := $(CURDIR)/ICON0.PNG
PKGFILES   := $(CURDIR)/build/pkgfiles
BUILDDIR   := $(CURDIR)/build

CFLAGS     := -O2 -Wall -Wextra -mcpu=cell $(MACHDEP) $(LIBPSL1GHT_INC) -I$(PORTLIBS)/include -DCURL_STATICLIB -I../plugin -DOPENPAK_VERSION=\"$(APP_VERSION)\"
LDFLAGS    := $(MACHDEP) -Wl,-Map,$(BUILDDIR)/$(TARGET).map $(LIBPSL1GHT_LIB) -L$(PORTLIBS)/lib
LIBS       := -lrsx -lgcm_sys -lio -lsysfs -lsysutil -lcurl -lmbedtls -lmbedx509 -lmbedcrypto -lz -lnetctl -lnet -lsysmodule -lrt -llv2 -lm

OBJS := build/main.o build/patcher.o build/ed25519.o build/ceiling.o build/netfetch.o

$(TARGET).elf: $(OBJS)
	$(CC) $(OBJS) $(LDFLAGS) $(LIBS) -o $@

build/%.o: source/%.c source/patcher.h source/ceiling.h source/ed25519.h source/netfetch.h ../plugin/catcher.h ../plugin/catchcache.h ../plugin/catchlist.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

# stage the package payload
stage-pkg: $(TARGET).elf
	@test -f ../plugin/openpak_ca.sprx || { echo "build the plugin first (make -C ../plugin)"; exit 1; }
	@test -f ../dist/dev_flash/data/cert/CA01.cer || { echo "run make stage first"; exit 1; }
	@test -f ../dist/ceiling.json || { echo "run make stage first (missing dist/ceiling.json)"; exit 1; }
	@test -f ../dist/profile-ps3.json || { echo "run make stage first (missing dist/profile-ps3.json)"; exit 1; }
	@test -f ../dist/cacert.pem || { echo "run make stage first (missing dist/cacert.pem)"; exit 1; }
	rm -rf $(PKGFILES)
	mkdir -p $(PKGFILES)/USRDIR/ca
	cp ../dist/dev_flash/data/cert/CA01.cer ../dist/dev_flash/data/cert/CA59.cer $(PKGFILES)/USRDIR/ca/
	cp ../dist/ceiling.json ../dist/profile-ps3.json ../dist/cacert.pem $(PKGFILES)/USRDIR/
	cp ../plugin/openpak_ca.sprx $(PKGFILES)/USRDIR/
	echo a > $(PKGFILES)/USRDIR/wrappers.txt
	@for x in cc cd; do if [ -f ../plugin/openpak_$$x.sprx ]; then cp ../plugin/openpak_$$x.sprx $(PKGFILES)/USRDIR/; echo $$x | cut -c2 >> $(PKGFILES)/USRDIR/wrappers.txt; echo "bundled extra wrapper openpak_$$x.sprx"; fi; done

pkg: stage-pkg $(TARGET).pkg
	cp $(TARGET).pkg OpenPak-PS3-Patcher-v$(APP_VERSION).pkg

clean:
	rm -rf build *.elf *.self *.pkg

.PHONY: stage-pkg pkg clean
