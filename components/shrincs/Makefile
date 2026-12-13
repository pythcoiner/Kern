CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g
LDFLAGS =
INCLUDES = -Iinclude -Isrc

# DEBUG=1 builds with ASan + UBSan; run `make clean` when toggling. WERROR=1
# turns warnings into errors, as CI does.
ifeq ($(DEBUG),1)
  CFLAGS += -O0 -fno-omit-frame-pointer -fsanitize=address,undefined
  LDFLAGS += -fsanitize=address,undefined
else
  CFLAGS += -O2
endif
ifeq ($(WERROR),1)
  CFLAGS += -Werror
endif

SOURCES = src/shrincs.c src/shrincs_fxmss.c src/shrincs_hash.c \
          src/shrincs_sha256.c src/shrincs_stateless.c src/shrincs_wots.c
OBJECTS = $(SOURCES:.c=.o)
LIB = src/libshrincs.a
HEADERS = include/shrincs.h src/shrincs_internal.h

TESTS = test/test_vectors test/test_api
VECTORS = test/vectors/shrincs.json

all: $(LIB) $(TESTS)

$(LIB): $(OBJECTS)
	ar rcs $@ $^

src/%.o: src/%.c $(HEADERS)
	$(CC) $(CFLAGS) $(INCLUDES) -c -o $@ $<

test/%: test/%.c test/vectors.h include/shrincs.h $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(LIB) $(LDFLAGS)

# The tests read the vectors relative to this directory
run: $(TESTS) $(VECTORS)
	./test/test_vectors
	./test/test_api

# Counts SHA-256 compressions, times and measures the stack of each operation
test/bench: test/bench.c $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -DSHRINCS_COUNT_COMPRESSIONS $(INCLUDES) -o $@ $< \
		$(SOURCES) $(LDFLAGS) -lpthread

bench: test/bench
	./test/bench

clean:
	rm -f $(OBJECTS) $(LIB) $(TESTS) test/bench

.PHONY: all run bench clean
