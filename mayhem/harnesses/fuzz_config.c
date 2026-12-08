// Fuzz tinc's config/host file reader (tinc.conf, hosts/*) and the typed getters.
#include "fuzz_common.h"
#include "conf.h"
#include "conf_net.h"
#include "subnet.h"
#include "splay_tree.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	fuzz_quiet_init();
	char *path = fuzz_write_tmp(data, size);
	if(!path) {
		return 0;
	}
	splay_tree_t *tree = create_configuration();
	read_config_file(tree, path, false);
	for(splay_node_t *n = tree->head; n; n = n->next) {
		config_t *cfg = n->data;
		bool b;
		int i;
		char *s = NULL;
		get_config_bool(cfg, &b);
		get_config_int(cfg, &i);
		if(get_config_string(cfg, &s)) {
			free(s);
		}
		subnet_t *sub = NULL;
		if(get_config_subnet(cfg, &sub)) {
			free_subnet(sub);
		}
	}
	exit_configuration(tree);
	unlink(path);
	free(path);
	return 0;
}
