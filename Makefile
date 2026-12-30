CC      ?= gcc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Werror
SRCS     = src/main.c src/extractor/tinyids_extractor.c src/stage1/stage1_gate.c src/stage2/stage2_cnn.c src/policy/policy.c
TARGET   = tinyids

.PHONY: all live clean

all:
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET)

live:
	$(CC) $(CFLAGS) -D_DEFAULT_SOURCE -DUSE_LIBPCAP -DUSE_NFTABLES $(SRCS) -lpcap -o $(TARGET)

clean:
	rm -f $(TARGET)
