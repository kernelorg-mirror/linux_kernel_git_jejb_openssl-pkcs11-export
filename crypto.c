/*
 * Handle the openssl crypto functions
 *
 * Copyright (C) 2019 James.Bottomley@HansenPartnership.com
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <wordexp.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rsa.h>

#include <opencryptoki/pkcs11.h>

#include "openssl-pkcs11.h"

static void crypto_add_BN(int sec_num, const char *key, const BIGNUM *value)
{
	int len = BN_num_bytes(value);
	char *buf;

	buf = malloc(len);
	if (!buf)
		return;

	BN_bn2bin(value, buf);
	cache_add_by_secnum(sec_num, key, buf, len);
}

static int
populate_rsa(int sec_num, EVP_PKEY *pkey)
{
	RSA *rsa = EVP_PKEY_get1_RSA(pkey);
	unsigned long size = RSA_size(rsa);
	const BIGNUM *n, *e;


#if OPENSSL_VERSION_NUMBER < 0x10100000
	n = rsa->n;
	e = rsa->e;
#else
	RSA_get0_key(rsa, &n, &e, NULL);
#endif
	crypto_add_BN(sec_num, "CKA_PUBLIC_EXPONENT", e);
	crypto_add_BN(sec_num, "CKA_MODULUS", n);
	cache_add_by_secnum(sec_num, "CKA_MODULUS_BITS",
			    (const char *)size, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_KEY_TYPE",
			    (const char *)CKK_RSA, CACHE_INT);
	/* booleans: only need to add true ones */
	cache_add_by_secnum(sec_num, "CKA_TOKEN",
			    (const char *)1, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_WRAP",
			    (const char *)1, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_ENCRYPT",
			    (const char *)1, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_VERIFY",
			    (const char *)1, CACHE_INT);

	RSA_free(rsa);
}

int crypto_load_public_key(int sec_num, const char *pub)
{
	FILE *file;
	EVP_PKEY *pkey;
	wordexp_t w;

	wordexp(pub, &w, 0);
	file = fopen(w.we_wordv[0], "r");
	wordfree(&w);
	if (!file) {
		fprintf(stderr, "failed to open public key file %s: %s\n",

			pub, strerror(errno));
		return -1;
	}
	pkey = PEM_read_PUBKEY(file, NULL, NULL, NULL);
	if (!pkey) {
		fprintf(stderr, "failed to read public key %s:\n", pub);
		ERR_print_errors_fp(stderr);
		return -1;
	}

	if (EVP_PKEY_type(EVP_PKEY_id(pkey)) == EVP_PKEY_RSA) {
		populate_rsa(sec_num, pkey);
	} else {
		fprintf(stderr, "Unknown key type\n");
		return -1;
	}

	return 0;
}
