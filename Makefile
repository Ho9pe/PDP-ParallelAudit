# Makefile for ParallelAudit (core build: dictionary + brute force)
# CSE 4211 - Parallel & Distributed Processing assignment

CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -fopenmp -Isrc
LDFLAGS = -fopenmp -lm

SRC_DIR = src
OUT     = parallelaudit

SOURCES = \
	$(SRC_DIR)/main.c \
	$(SRC_DIR)/common.c \
	$(SRC_DIR)/dictionary.c \
	$(SRC_DIR)/bruteforce.c \
	$(SRC_DIR)/timer.c \
	$(SRC_DIR)/crypto/md5.c \
	$(SRC_DIR)/crypto/sha1.c

OBJECTS = $(SOURCES:.c=.o)

.PHONY: all clean test

all: $(OUT)

$(OUT): $(OBJECTS)
	$(CC) $(OBJECTS) -o $(OUT) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# quick unit tests for the hash primitives (no OpenMP needed)
test: test_md5 test_sha1
	./test_md5
	./test_sha1

test_md5:
	$(CC) -Wall -Wextra -I$(SRC_DIR) $(SRC_DIR)/test_md5.c $(SRC_DIR)/crypto/md5.c -o $@

test_sha1:
	$(CC) -Wall -Wextra -I$(SRC_DIR) $(SRC_DIR)/test_sha1.c $(SRC_DIR)/crypto/sha1.c -o $@

clean:
	rm -f $(OBJECTS) $(OUT) test_md5 test_sha1
