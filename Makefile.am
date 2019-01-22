EXTRA_DIST = README

pkcs11_LTLIBRARIES=openssl-pkcs11.la
pkcs11dir=@pkcs11_dir@

openssl_pkcs11_la_LDFLAGS= -module -no-undefined -avoid-version -shared
openssl_pkcs11_la_SOURCES= openssl-pkcs11.c
openssl_pkcs11_la_CFLAGS = $(CFLAGS) $(CRYPTO_CFLAGS) -Werror
openssl_pkcs11_la_LIBADD = $(CRYPTO_LIBS)
