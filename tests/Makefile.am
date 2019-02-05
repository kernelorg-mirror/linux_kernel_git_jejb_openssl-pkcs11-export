TESTS = init.sh \
	encryption.sh \
	signature.sh

AM_TESTS_ENVIRONMENT = OPENSSL_PKCS11_CONF=$(abs_srcdir)/op.conf; \
	srcdir=$(abs_srcdir); \
	export OPENSSL_PKCS11_CONF srcdir;
TEST_EXTENSIONS = .sh

CLEANFILES = key-*.* op.conf *.msg *.txt
