#!/bin/bash
set -x

P11TOOL="p11tool --provider ${srcdir}/../.libs/openssl-pkcs11-export.so"

${P11TOOL} --list-mechanisms 'pkcs11:manufacturer=openssl-pkcs11-export;token=key-nopass'|awk '{print $2}' > tmp.txt
for mech in CKM_RSA_PKCS \
		CKM_RSA_X_509 \
		CKM_RSA_PKCS_PSS \
		CKM_RSA_PKCS_OAEP; do
    grep -q $mech tmp.txt || exit 1;
done
