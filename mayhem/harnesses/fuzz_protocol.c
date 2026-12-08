// Fuzz tincd's post-authentication meta protocol: each input line is one request from an
// authenticated peer (ADD_SUBNET, DEL_SUBNET, ADD_EDGE, DEL_EDGE, KEY_CHANGED, REQ_KEY, ANS_KEY,
// PING/PONG, TCPPACKET, UDP_INFO, MTU_INFO, STATUS, ERROR, TERMREQ, ...), dispatched by receive_request().
#include "fuzz_daemon.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	fuzz_daemon_setup();
	char *buf = malloc(size + 1);
	memcpy(buf, data, size);
	buf[size] = 0;
	char *line = buf;
	while(line) {
		char *nl = memchr(line, '\n', (size_t)(buf + size - line));
		if(nl) {
			*nl = 0;
		}
		if(fuzz_peer_conn && !receive_request(fuzz_peer_conn, line)) {
			break;
		}
		line = nl ? nl + 1 : NULL;
	}
	free(buf);
	fuzz_daemon_teardown();
	return 0;
}
