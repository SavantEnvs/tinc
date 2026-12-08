// Fuzz tinc's subnet string parser (Subnet = ... in host files, ADD_SUBNET on the wire).
#include "fuzz_common.h"
#include "subnet.h"

// Fixed subnets of every type that each parsed subnet is ordered against, as subnet_add() orders it
// into the global and per-node subnet trees (subnet_compare_mac/ipv4/ipv6).
static const char *const fuzz_ref_subnets[] = {
	"10.0.0.0/8", "10.1.2.0/24#5", "192.168.1.1", "fd00::/8", "fd00:1::/64#20", "::1",
	"02:00:00:00:00:01", "02:00:00:00:00:01#7",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	fuzz_quiet_init();
	char *str = malloc(size + 1);
	memcpy(str, data, size);
	str[size] = 0;

	subnet_t s = {0};
	if(str2net(&s, str)) {
		subnetcheck(s);
		for(size_t i = 0; i < sizeof(fuzz_ref_subnets) / sizeof(*fuzz_ref_subnets); i++) {
			subnet_t r = {0};
			if(!str2net(&r, fuzz_ref_subnets[i])) {
				abort();
			}
			int ab = subnet_compare(&s, &r);
			int ba = subnet_compare(&r, &s);
			if((ab > 0 && ba >= 0) || (ab < 0 && ba <= 0) || (ab == 0 && ba != 0)) {
				abort(); // the subnet tree order must be antisymmetric
			}
		}
		char buf[MAXNETSTR];
		if(net2str(buf, sizeof(buf), &s)) {
			subnet_t s2 = {0};
			if(!str2net(&s2, buf)) {
				abort(); // net2str output must re-parse
			}
			if(subnet_compare(&s, &s2) != 0) {
				abort(); // round trip must be lossless
			}
		}
	}
	free(str);
	return 0;
}
