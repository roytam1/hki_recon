CC ?= gcc
CFLAGS ?= -std=c89 -pedantic -Wall -Wextra -O2
OBJS = hki.o common.o deflate.o bzip2.o ppmd.o

ifeq ($(OS),Windows_NT)
RM = cmd /C del /Q
else
RM = rm -f
endif

hki.exe: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

hki: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

hki.o: hki.c common.h deflate.h bzip2.h ppmd.h
common.o: common.c common.h
deflate.o: deflate.c deflate.h common.h
bzip2.o: bzip2.c bzip2.h common.h
ppmd.o: ppmd.c ppmd.h common.h

clean:
	-$(RM) $(OBJS) hki.exe hki
