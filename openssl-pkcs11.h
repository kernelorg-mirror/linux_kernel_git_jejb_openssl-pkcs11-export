#ifndef _OPENSSL_PKCS11_H
#define _OPENSSL_PKCS11_H

#define ENV_CONFIG "OPENSSL_PKCS11_CONF"
#define CONFIG_FILE ".config/openssl-pkcs11/openssl-pkcs11.conf"

#define GLOBAL_SECTION "global"

void parse_ini_file(void);
void free_ini_file(void);

void cache_add(const char *section, const char *key, const char *value);
const char *cache_get(const char *section, const char *key);
const char *cache_get_section(int sc);
int cache_get_sections(void);

static const char *cache_get_default(const char *section, const char *key,
				    const char *def)
{
	const char *val = cache_get(section, key);

	if (!val)
		val = def;

	return val;
}

#endif
