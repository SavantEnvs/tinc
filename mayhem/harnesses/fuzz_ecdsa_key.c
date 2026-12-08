// Fuzz tinc's Ed25519 key readers: PEM key files and base64 public keys (host files, ANS_KEY/ID).
#include "fuzz_common.h"
#include "ecdsa.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	fuzz_quiet_init();
	FILE *fp = size ? fmemopen((void *)data, size, "r") : NULL;
	if(fp) {
		ecdsa_t *k = ecdsa_read_pem_public_key(fp);
		if(k) {
			ecdsa_free(k);
		}
		rewind(fp);
		k = ecdsa_read_pem_private_key(fp);
		if(k) {
			ecdsa_free(k);
		}
		fclose(fp);
	}
	char *str = malloc(size + 1);
	memcpy(str, data, size);
	str[size] = 0;
	ecdsa_t *k = ecdsa_set_base64_public_key(str);
	if(k) {
		char *b64 = ecdsa_get_base64_public_key(k);
		free(b64);
		ecdsa_free(k);
	}
	free(str);
	return 0;
}
