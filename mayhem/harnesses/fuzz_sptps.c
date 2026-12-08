// Fuzz tinc's SPTPS record + handshake layer as seen by a peer receiving untrusted bytes.
// FUZZ_SPTPS_DATAGRAM selects datagram mode (UDP framing, replay window) at compile time.
#include "fuzz_common.h"
#include "ecdsa.h"
#include "ecdsagen.h"
#include "sptps.h"

#ifndef FUZZ_SPTPS_DATAGRAM
#define FUZZ_SPTPS_DATAGRAM 0
#endif

static ecdsa_t *mykey, *hiskey;

static bool send_data(void *handle, uint8_t type, const void *d, size_t len) {
	(void)handle; (void)type; (void)d; (void)len;
	return true;
}

static bool receive_record(void *handle, uint8_t type, const void *d, uint16_t len) {
	(void)handle; (void)type; (void)d; (void)len;
	return true;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	fuzz_quiet_init();
	sptps_log = sptps_log_quiet;
	// Read-only keys kept across inputs: the fuzzer cannot forge signatures anyway.
	mykey = ecdsa_generate();
	hiskey = ecdsa_generate();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 1) {
		return -1;
	}
	sptps_t s;
	bool initiator = data[0] & 1;
	data++;
	size--;
	if(!sptps_start(&s, NULL, initiator, FUZZ_SPTPS_DATAGRAM, mykey, hiskey, "fuzz", 4, send_data, receive_record)) {
		return 0;
	}
#if FUZZ_SPTPS_DATAGRAM
	// Input = sequence of [len_hi len_lo payload...] datagrams.
	while(size >= 2) {
		size_t len = ((size_t)data[0] << 8) | data[1];
		data += 2;
		size -= 2;
		if(len > size) {
			len = size;
		}
		sptps_verify_datagram(&s, data, len);
		if(!sptps_receive_data(&s, data, len)) {
			break;
		}
		data += len;
		size -= len;
	}
#else
	while(size) {
		size_t done = sptps_receive_data(&s, data, size);
		if(!done) {
			break;
		}
		data += done;
		size -= done;
	}
#endif
	sptps_stop(&s);
	return 0;
}
