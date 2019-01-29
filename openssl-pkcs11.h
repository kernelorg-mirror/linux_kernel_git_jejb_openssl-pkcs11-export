#ifndef _OPENSSL_PKCS11_H
#define _OPENSSL_PKCS11_H

#define ENV_CONFIG "OPENSSL_PKCS11_CONF"
#define CONFIG_FILE ".config/openssl-pkcs11/openssl-pkcs11.conf"
#define GLOBAL_SECTION "global"
#define GLOBAL_SECTION_NUM 0
#define INI_PUBLIC_KEY "public key"

#define CACHE_INT	(-1)

/* crypto.c exported functions */
int crypto_load_public_key(int sec_num, const char *pub);

/* ini.c exported functions */
void parse_ini_file(void);
void free_ini_file(void);

/* cache.c exported functions */
void cache_add(const char *section, const char *key, const char *value,
	       int len);
void cache_add_by_secnum(int sec_num, const char *key, const char *value,
			 int len);
const char *cache_get(const char *section, const char *key, int *len);
const char *cache_get_by_secnum(int sec_num, const char *key, int *len);
const char *cache_get_section(int sc);
int cache_get_sections(void);
void cache_load_crypto_keys(void);

/* used only for strings, so length doesn't matter */
static const char *cache_get_default(const char *section, const char *key,
				    const char *def)
{
	const char *val = cache_get(section, key, 0);

	if (!val)
		val = def;

	return val;
}

#endif
