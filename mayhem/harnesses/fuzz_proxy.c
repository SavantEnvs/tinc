// Fuzz tinc's SOCKS4/SOCKS5 proxy reply validation (bytes sent back by the proxy server).
#include "fuzz_common.h"
#include "net.h"
#include "netutl.h"
#include "proxy.h"
#include "xalloc.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 1) {
		return -1;
	}
	fuzz_quiet_init();
	uint8_t sel = data[0];
	proxytype_t type = (sel & 1) ? PROXY_SOCKS5 : PROXY_SOCKS4;
	// proxyuser/proxypass are process globals: set per input, freed below.
	proxyuser = (sel & 2) ? xstrdup("user") : NULL;
	proxypass = (sel & 4) ? xstrdup("pass") : NULL;

	sockaddr_t sa = str2sockaddr((sel & 8) ? "::1" : "127.0.0.1", "655");
	size_t reqlen = socks_req_len(type, &sa);
	if(reqlen) {
		uint8_t *req = xmalloc(reqlen);
		create_socks_req(type, req, &sa);
		free(req);
	}
	sockaddrfree(&sa);

	check_socks_resp(type, data + 1, size - 1);

	free(proxyuser);
	proxyuser = NULL;
	free(proxypass);
	proxypass = NULL;
	return 0;
}
