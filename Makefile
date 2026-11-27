CC       ?= cc
CFLAGS   ?= -O2
CFLAGS   += -fPIC -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS  += -shared -Wl,-z,relro,-z,now
LDLIBS    = -lpam -lcrypto
SECUREDIR ?= /usr/local/lib/security
MODULE    = pam_yubikey_authtok.so
TB        = test/build

all: $(MODULE)

$(MODULE): pam_yubikey_authtok.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

install: $(MODULE)
	install -D -m 0644 -o root -g root $(MODULE) $(DESTDIR)$(SECUREDIR)/$(MODULE)

# Test build: fake ykchalresp, temp secret path, short timeout. No root, no YubiKey.
test: pam_yubikey_authtok.c test/harness.c test/run.sh test/fake-ykchalresp
	mkdir -p $(TB)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $(TB)/$(MODULE) $< $(LDLIBS) \
	  -DTEST_SECRET_PATH='"$(abspath $(TB))/secret.enc"' \
	  -DYKCHALRESP_PATH='"$(abspath test/fake-ykchalresp)"' -DYK_TIMEOUT_MS=500
	$(CC) -Wall -Wextra -o $(TB)/harness test/harness.c -lpam
	test/run.sh $(abspath $(TB))

clean:
	rm -rf $(MODULE) $(TB)

.PHONY: all install test clean
