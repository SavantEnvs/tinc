// Shared helpers for tinc fuzz harnesses (mayhem integration).
#ifndef TINC_FUZZ_COMMON_H
#define TINC_FUZZ_COMMON_H
#include "system.h"
#include "logger.h"
#include "crypto.h"

// One-time, read-only process setup: silence the logger, seed tinc's RNG.
static void fuzz_quiet_init(void) {
	static bool done = false;
	if(done) {
		return;
	}
	done = true;
	debug_level = DEBUG_NOTHING;
	openlogger("tinc-fuzz", LOGMODE_NULL);
	crypto_init();
}

// Write the input to a fresh file in $TMPDIR; returns a malloc'd path or NULL.
static char *fuzz_write_tmp(const uint8_t *data, size_t size) {
	const char *dir = getenv("TMPDIR");
	if(!dir || !*dir) {
		dir = "/tmp";
	}
	char *path = NULL;
	if(asprintf(&path, "%s/tinc-fuzz-XXXXXX", dir) < 0) {
		return NULL;
	}
	int fd = mkstemp(path);
	if(fd < 0) {
		free(path);
		return NULL;
	}
	size_t off = 0;
	while(off < size) {
		ssize_t w = write(fd, data + off, size - off);
		if(w <= 0) {
			break;
		}
		off += (size_t)w;
	}
	close(fd);
	return path;
}
#endif
