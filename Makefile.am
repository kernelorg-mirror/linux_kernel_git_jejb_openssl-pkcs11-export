EXTRA_DIST = README

pkcs11_LTLIBRARIES=openssl-pkcs11.la
pkcs11dir=@pkcs11_dir@

pkcs11_configsdir=@pkcs11_configs@
pkcs11_configs_DATA = openssl-pkcs11.module

openssl_pkcs11_la_LDFLAGS= -module -no-undefined -avoid-version -shared
openssl_pkcs11_la_SOURCES= pkcs11.c ini.c openssl-pkcs11.h cache.c crypto.c
openssl_pkcs11_la_CFLAGS = $(CFLAGS) $(CRYPTO_CFLAGS) $(P11KIT_CFLAGS) -Werror -Wall
openssl_pkcs11_la_LIBADD = $(CRYPTO_LIBS)

SUBDIRS = tests
