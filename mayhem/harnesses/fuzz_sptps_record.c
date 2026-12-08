// Fuzz tincd's handling of a decrypted VPN data record from a peer: receive_sptps_record() is the
// SPTPS receive_record callback (protocol_key.c) that every authenticated data packet reaches after
// decryption, over UDP or TCP. It checks the record type, decompresses the payload with the peer's
// negotiated compression (zlib 1-9, LZO, LZ4: uncompress_packet), rebuilds the Ethernet header in
// router mode and hands the packet to route().
// Byte 0: the peer's incoming compression level (0-12); byte 1: routing mode and options;
// byte 2: the SPTPS record type (application records are < SPTPS_HANDSHAKE); the rest is the
// record payload.
#include "fuzz_daemon.h"
#include "sptps.h"

static void add_subnet(node_t *owner, const char *str) {
	subnet_t *s = new_subnet();
	if(str2net(s, str)) {
		subnet_add(owner, s);
	} else {
		free_subnet(s);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 3) {
		return -1;
	}
	uint8_t level = data[0] % (COMPRESS_LZ4 + 1);
	uint8_t sel = data[1];
	// sptps_receive_data() only hands types below SPTPS_HANDSHAKE to receive_record with data.
	uint8_t type = data[2] % SPTPS_HANDSHAKE;
	data += 3;
	size -= 3;
	if(size > UINT16_MAX) {
		return -1; // SPTPS records carry a 16-bit length
	}

	fuzz_daemon_setup();
	add_subnet(myself, "10.0.0.0/24");
	add_subnet(myself, "fd00:1::/64");
	add_subnet(myself, "02:00:00:00:00:01");
	add_subnet(fuzz_peer, "10.1.0.0/16");
	add_subnet(fuzz_peer, "fd00:2::/64");
	add_subnet(fuzz_peer, "02:00:00:00:00:02");

	routing_mode = (rmode_t)(sel % 3);
	decrement_ttl = sel & 0x04;
	overwrite_mac = sel & 0x08;
	priorityinheritance = sel & 0x10;
	directonly = sel & 0x20;
	broadcast_mode = (sel & 0x40) ? BMODE_MST : BMODE_NONE;

	// The peer as tincd sees it once SPTPS keys are up; records arrive over the meta connection
	// (udppacket=false), so PKT_PROBE records are refused as tincd does for TCP.
	fuzz_peer->status.sptps = true;
	fuzz_peer->status.validkey = true;
	fuzz_peer->incompression = level;

	receive_sptps_record(fuzz_peer, type, data, (uint16_t)size);

	routing_mode = RMODE_ROUTER;
	decrement_ttl = false;
	overwrite_mac = false;
	priorityinheritance = false;
	directonly = false;
	broadcast_mode = BMODE_MST;
	fuzz_daemon_teardown();
	return 0;
}
