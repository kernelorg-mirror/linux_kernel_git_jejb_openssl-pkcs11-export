EXTRA_DIST = README

man5_MANS = openssl-pkcs11.conf.5

pkcs11_LTLIBRARIES=openssl-pkcs11-export.la
pkcs11dir=@pkcs11_dir@

pkcs11_configsdir=@pkcs11_configs@
pkcs11_configs_DATA = openssl-pkcs11-export.module

openssl_pkcs11_export_la_LDFLAGS= -module -no-undefined -avoid-version -shared
openssl_pkcs11_export_la_SOURCES= pkcs11.c ini.c openssl-pkcs11.h cache.c crypto.c crypto.h crypto-rsa.c crypto-ec.c
openssl_pkcs11_export_la_CFLAGS = $(CFLAGS) $(DEPRECATION) $(CRYPTO_CFLAGS) $(P11KIT_CFLAGS) -Werror -Wall
openssl_pkcs11_export_la_LIBADD = $(CRYPTO_LIBS)

SUBDIRS = tests

%: %.txt
	$(A2X) -a revdate="`date +'%B %Y'`" -f manpage $< || $(A2X) -v -f manpage $<
