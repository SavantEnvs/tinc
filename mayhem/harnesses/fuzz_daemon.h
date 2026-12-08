// Minimal tincd daemon state for protocol/route harnesses: myself + one directly connected peer.
// Built fresh for every input and torn down afterwards (mirrors setup_network/close_network_connections),
// so no node/edge/subnet/connection state leaks from one input into the next.
#ifndef TINC_FUZZ_DAEMON_H
#define TINC_FUZZ_DAEMON_H
#include "fuzz_common.h"
#include "conf.h"
#include "ecdsa.h"
#include "ecdsagen.h"
#include "connection.h"
#include "device.h"
#include "edge.h"
#include "event.h"
#include "graph.h"
#include "names.h"
#include "netutl.h"
#include "net.h"
#include "node.h"
#include "protocol.h"
#include "route.h"
#include "subnet.h"
#include "xalloc.h"

static connection_t *fuzz_peer_conn;
// tincd always runs with its own Ed25519 key (myself->connection->ecdsa). Generated once; each
// input gets a fresh copy parsed back from this read-only PEM buffer.
static char *fuzz_mykey_pem;
static size_t fuzz_mykey_pem_len;
static node_t *fuzz_peer;
// route.c's own MAC (mymac) is rewritten from ARP/NDP packets when overwrite_mac is set; every
// input starts from the value tincd starts with.
static mac_t fuzz_initial_mymac;

static void fuzz_daemon_once(void) {
	static bool done = false;
	if(done) {
		return;
	}
	done = true;
	fuzz_quiet_init();
	fuzz_initial_mymac = mymac;
	// No scripts are ever found here, so execute_script() is a no-op.
	confbase = xstrdup("/nonexistent/tinc-fuzz");
	// setup_myself()'s default when MaxOutputBufferSize is unset (net_setup.c); random_early_drop()
	// divides by it, and tincd never runs with 0.
	maxoutbufsize = 10 * MTU;
	devops = dummy_devops;
	devops.setup();
	ecdsa_t *k = ecdsa_generate();
	FILE *fp = open_memstream(&fuzz_mykey_pem, &fuzz_mykey_pem_len);
	if(!k || !fp || !ecdsa_write_pem_private_key(k, fp)) {
		abort();
	}
	fclose(fp);
	ecdsa_free(k);
}

static void fuzz_daemon_setup(void) {
	fuzz_daemon_once();
	gettimeofday(&now, NULL);
	mymac = fuzz_initial_mymac;
	contradicting_add_edge = 0;
	contradicting_del_edge = 0;
	init_connections();
	init_subnets();

	myself = new_node("myself");
	myself->connection = new_connection();
	myself->connection->name = xstrdup("myself");
	myself->connection->hostname = xstrdup("MYSELF");
	myself->connection->protocol_major = PROT_MAJOR;
	myself->connection->protocol_minor = PROT_MINOR;
	myself->connection->socket = -1;
	myself->connection->io.fd = -1;
	FILE *kf = fmemopen(fuzz_mykey_pem, fuzz_mykey_pem_len, "r");
	myself->connection->ecdsa = ecdsa_read_pem_private_key(kf);
	fclose(kf);
	if(!myself->connection->ecdsa) {
		abort();
	}
	myself->status.sptps = true;
	myself->options |= PROT_MINOR << 24;
	myself->nexthop = myself;
	myself->via = myself;
	myself->status.reachable = true;
	myself->hostname = xstrdup("MYSELF");
	node_add(myself);

	fuzz_peer = new_node("peer");
	fuzz_peer->hostname = xstrdup("peer");
	node_add(fuzz_peer);

	connection_t *c = new_connection();
	c->name = xstrdup("peer");
	c->hostname = xstrdup("peer");
	c->node = fuzz_peer;
	c->socket = -1;
	c->io.fd = -1;
	c->protocol_major = PROT_MAJOR;
	c->protocol_minor = 1;  // plain-text meta protocol: send_meta just buffers
	c->allow_request = ALL;
	fuzz_peer->connection = c;
	connection_add(c);

	edge_t *e = new_edge();
	e->from = myself;
	e->to = fuzz_peer;
	e->connection = c;
	e->weight = 10;
	e->address = str2sockaddr("192.0.2.1", "655");
	edge_add(e);
	c->edge = e;

	edge_t *r = new_edge();
	r->from = fuzz_peer;
	r->to = myself;
	r->weight = 10;
	r->address = str2sockaddr("192.0.2.2", "655");
	edge_add(r);

	graph();
	fuzz_peer_conn = c;
}

static void fuzz_daemon_teardown(void) {
	for(list_node_t *node = connection_list.head, *next; node; node = next) {
		next = node->next;
		connection_t *c = node->data;
		c->outgoing = NULL;
		terminate_connection(c, false);
	}
	if(myself && myself->connection) {
		subnet_update(myself, NULL, false);
		free_connection(myself->connection);
		myself->connection = NULL;
	}
	exit_requests();
	// Drop every timer an input armed (route.c's static age_subnets_timeout from learn_mac(), ...):
	// the harness never runs the event loop, and timeout_del() also clears each timer's cb so the
	// next timeout_add() starts from an unlinked timer.
	while(timeout_tree.head) {
		timeout_del(timeout_tree.head->data);
	}
	exit_edges();
	exit_subnets();
	exit_nodes();
	exit_connections();
	myself = NULL;
	fuzz_peer = NULL;
	fuzz_peer_conn = NULL;
	mymac = fuzz_initial_mymac;
	contradicting_add_edge = 0;
	contradicting_del_edge = 0;
}
#endif
