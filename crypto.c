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

	BN_bn2bin(value, (unsigned char *)buf);
	cache_add_by_secnum(sec_num, key, buf, len);
}

static void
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
			    (const char *)(BOOL_FOR_PRIVATE | BOOL_FOR_PUBLIC),
			    CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_PRIVATE",
			    (const char *)BOOL_FOR_PRIVATE, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_ENCRYPT",
			    (const char *)BOOL_FOR_PUBLIC, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_DECRYPT",
			    (const char *)BOOL_FOR_PRIVATE, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_SIGN",
			    (const char *)BOOL_FOR_PRIVATE, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_VERIFY_RECOVER",
			    (const char *)BOOL_FOR_PUBLIC, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_SENSITIVE",
			    (const char *)BOOL_FOR_PRIVATE, CACHE_INT);
	cache_add_by_secnum(sec_num, "CKA_NEVER_EXTRACTABLE",
			    (const char *)BOOL_FOR_PRIVATE, CACHE_INT);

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

int crypto_load_private_key(int sec_num, const unsigned char *pin, int pin_len)
{
	FILE *file;
	EVP_PKEY *pkey;
	wordexp_t w;
	const char *priv = cache_get_by_secnum(sec_num, "private key", NULL);

	if (!priv) {
		fprintf(stderr, "No 'private key' directive in section '%s'\n",
			cache_get_section(sec_num));
		return -1;
	}

	wordexp(priv, &w, 0);
	file = fopen(w.we_wordv[0], "r");
	wordfree(&w);
	if (!file) {
		fprintf(stderr, "failed to open private key file %s: %s\n",
			priv, strerror(errno));
		return -1;
	}
	pkey = PEM_read_PrivateKey(file, NULL, NULL, NULL);
	if (!pkey) {
		fprintf(stderr, "failed to read private key %s:\n", priv);
		ERR_print_errors_fp(stderr);
		return -1;
	}

	if (EVP_PKEY_type(EVP_PKEY_id(pkey)) != EVP_PKEY_RSA) {
		fprintf(stderr, "Unknown key type\n");
		return -1;
	}

	cache_add_by_secnum(sec_num, "pkey", (const char *)pkey, CACHE_PKEY);

	return 0;
}

int crypto_sign(int sec_num, void *data, unsigned long data_len,
		void *sig, unsigned long *sig_len)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey;

	pkey = (EVP_PKEY *)cache_get_by_secnum(sec_num, "pkey", NULL);
	if (!pkey) {
		fprintf(stderr, "crypto_encrypt internal error: no PKEY\n");
		return -1;
	}
	ctx = EVP_PKEY_CTX_new(pkey, NULL);
	EVP_PKEY_sign_init(ctx);
	EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
	EVP_PKEY_sign(ctx, sig, sig_len, data, data_len);
	EVP_PKEY_CTX_free(ctx);

	return 0;
}

int crypto_decrypt(int sec_num, void *enc_data, unsigned long enc_len,
		   void *data, unsigned long *data_len)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey;

	pkey = (EVP_PKEY *)cache_get_by_secnum(sec_num, "pkey", NULL);
	if (!pkey) {
		fprintf(stderr, "crypto_encrypt internal error: no PKEY\n");
		return -1;
	}
	ctx = EVP_PKEY_CTX_new(pkey, NULL);
	EVP_PKEY_decrypt_init(ctx);
	EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
	EVP_PKEY_decrypt(ctx, data, data_len, enc_data, enc_len);
	EVP_PKEY_CTX_free(ctx);

	return 0;
}
