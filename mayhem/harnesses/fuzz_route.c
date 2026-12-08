// Fuzz tincd's packet router: route() parses Ethernet/ARP/IPv4/IPv6/ICMP/NDP headers of a VPN
// packet received from a peer (or from the local device) and decides where it goes, building
// ICMP unreachables, clamping MSS, decrementing TTL and learning MAC addresses on the way.
// Byte 0 selects routing mode and options; the rest is the Ethernet frame.
#include "fuzz_daemon.h"

static void add_subnet(node_t *owner, const char *str) {
	subnet_t *s = new_subnet();
	if(str2net(s, str)) {
		subnet_add(owner, s);
	} else {
		free_subnet(s);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 1) {
		return -1;
	}
	uint8_t sel = data[0];
	data++;
	size--;
	if(size > MTU) {
		return -1; // route() is only ever handed packets up to MTU bytes
	}

	fuzz_daemon_setup();
	add_subnet(myself, "10.0.0.0/24");
	add_subnet(myself, "fd00:1::/64");
	add_subnet(myself, "02:00:00:00:00:01");
	add_subnet(fuzz_peer, "10.1.0.0/16");
	add_subnet(fuzz_peer, "fd00:2::/64");
	add_subnet(fuzz_peer, "02:00:00:00:00:02");

	// Process-global routing options: set from the input every time.
	routing_mode = (rmode_t)(sel % 3);
	decrement_ttl = sel & 0x04;
	overwrite_mac = sel & 0x08;
	priorityinheritance = sel & 0x10;
	directonly = sel & 0x20;
	broadcast_mode = (sel & 0x40) ? BMODE_MST : BMODE_NONE;
	node_t *source = (sel & 0x80) ? fuzz_peer : myself;

	vpn_packet_t *p = xzalloc(sizeof(*p));
	p->offset = DEFAULT_PACKET_OFFSET;
	p->len = size;
	memcpy(DATA(p), data, size);
	route(source, p);
	free(p);

	routing_mode = RMODE_ROUTER;
	decrement_ttl = false;
	overwrite_mac = false;
	priorityinheritance = false;
	directonly = false;
	broadcast_mode = BMODE_MST;
	fuzz_daemon_teardown();
	return 0;
}
