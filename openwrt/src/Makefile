# Makefile — сборка wilyscoutd и тестов (запускать из src/: make -C src).
# Для OpenWrt SDK пакет собирает ../Makefile, этот же набор исходников.

CC ?= gcc
CFLAGS ?= -Os -Wall -Wextra -std=c11 -D_GNU_SOURCE
# Отдельная переменная: пакетный Makefile OpenWrt передаёт CFLAGS командной
# строкой, а она перекрывает присваивания в этом файле (в т.ч. +=).
INCFLAGS := -I. -I../third_party/monocypher
LDFLAGS ?=
LDLIBS = -lpthread

MONO = ../third_party/monocypher/monocypher.c

COMMON = ws_util.c blake2s.c wg.c pool.c cfg.c json.c
DAEMON = main.c state.c scan.c keys.c tunnel.c checks.c httpd.c $(COMMON) $(MONO)
UNIT = tests/test_unit.c
PROBE = ../tests/test_probe.c
SCAN = ../tests/test_scan.c

all: wilyscoutd test_unit test_probe test_scan

wilyscoutd: $(DAEMON) www.h
	$(CC) $(CFLAGS) $(INCFLAGS) -o $@ $(DAEMON) $(LDFLAGS) $(LDLIBS)

test_unit: ../tests/test_unit.c $(COMMON) $(MONO)
	$(CC) $(CFLAGS) $(INCFLAGS) -o $@ ../tests/test_unit.c $(COMMON) $(MONO)

test_probe: ../tests/test_probe.c $(COMMON) scan.c $(MONO)
	$(CC) $(CFLAGS) $(INCFLAGS) -o $@ ../tests/test_probe.c $(COMMON) scan.c $(MONO)

test_scan: ../tests/test_scan.c $(COMMON) scan.c $(MONO)
	$(CC) $(CFLAGS) $(INCFLAGS) -o $@ ../tests/test_scan.c $(COMMON) scan.c $(MONO)

# www.h встраивается в бинарь
www.h: ../www/index.html ../tools/embed_www.py
	python3 ../tools/embed_www.py

main.c: www.h

clean:
	rm -f wilyscoutd test_unit test_probe test_scan www.h

.PHONY: all clean
