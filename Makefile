CC ?= gcc
CFLAGS ?= -std=c89 -pedantic -Wall -Wextra -O2
OBJS = hki.o common.o deflate.o bzip2.o ppmd.o crypto.o ripemd.o aes.o des.o blowfish.o twofish.o square.o

ifeq ($(OS),Windows_NT)
RM = cmd /C del /Q
else
RM = rm -f
endif

hki.exe: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

hki: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

hki.o: hki.c common.h deflate.h bzip2.h ppmd.h crypto.h
common.o: common.c common.h
deflate.o: deflate.c deflate.h common.h
bzip2.o: bzip2.c bzip2.h common.h
ppmd.o: ppmd.c ppmd.h common.h
crypto.o: crypto.c crypto.h ripemd.h aes.h des.h blowfish.h twofish.h square.h common.h
ripemd.o: ripemd.c ripemd.h common.h
aes.o: aes.c aes.h crypto_tables.h common.h
des.o: des.c des.h crypto_tables.h common.h
blowfish.o: blowfish.c blowfish.h crypto_tables.h common.h
twofish.o: twofish.c twofish.h crypto_tables.h common.h
square.o: square.c square.h crypto_tables.h common.h

clean:
	-$(RM) $(OBJS) hki.exe hki
