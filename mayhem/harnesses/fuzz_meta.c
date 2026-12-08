// Fuzz tincd's meta-connection input path before authentication: receive_meta() reads raw TCP
// bytes from the socket, splits requests, and dispatches the ID request (plain, '^' control,
// '?' invitation) or, on outgoing connections through a proxy, the HTTP CONNECT / SOCKS4 / SOCKS5
// reply. Byte 0 selects the connection kind; the rest is what the remote end sends.
#include "fuzz_daemon.h"
#include "meta.h"
#include "proxy.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 1) {
		return -1;
	}
	uint8_t sel = data[0];
	data++;
	size--;
	if(size > 65536) {
		return -1; // a single socketpair write must not block
	}
	int sv[2];
	if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
		return 0;
	}
	int bufsz = 1 << 20;
	setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
	setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
	fcntl(sv[0], F_SETFL, O_NONBLOCK);

	fuzz_daemon_setup();

	connection_t *c = new_connection();
	c->name = xstrdup("<unknown>");
	c->hostname = xstrdup("192.0.2.9 port 655");
	c->address = str2sockaddr("192.0.2.9", "655");
	c->socket = sv[0];
	c->io.fd = -1;
	c->allow_request = ID;
	c->last_ping_time = now.tv_sec;
	connection_add(c);

	outgoing_t *out = NULL;
	proxytype = PROXY_NONE;
	switch(sel % 4) {
	case 1:
		proxytype = PROXY_HTTP;
		break;
	case 2:
		proxytype = PROXY_SOCKS4;
		break;
	case 3:
		proxytype = PROXY_SOCKS5;
		break;
	}
	if(proxytype != PROXY_NONE) {
		out = xzalloc(sizeof(*out));
		c->outgoing = out;
		if(proxytype == PROXY_SOCKS4 || proxytype == PROXY_SOCKS5) {
			uint8_t req[1024];
			if(socks_req_len(proxytype, &c->address) <= sizeof(req)) {
				c->tcplen = create_socks_req(proxytype, req, &c->address);
			}
		}
	}

	size_t off = 0;
	while(off < size) {
		ssize_t w = write(sv[1], data + off, size - off);
		if(w <= 0) {
			break;
		}
		off += (size_t)w;
	}
	close(sv[1]);

	// tincd keeps calling receive_meta while the socket is readable and drops the connection
	// once it returns false (EOF or a rejected request).
	for(int i = 0; i < 1024 && receive_meta(c); i++) {
	}

	c->outgoing = NULL;
	free(out);
	proxytype = PROXY_NONE;
	fuzz_daemon_teardown();
	return 0;
}
