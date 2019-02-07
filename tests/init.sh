# generate two keys, one with a password and one without and create
# a config file for them
openssl genrsa 2048 > key-nopass.key || exit 1
openssl rsa -in key-nopass.key -pubout -out key-nopass.pub || exit 1
openssl genrsa -aes128 -passout pass:Passw0rd 2048 > key-pass.key || exit 1
openssl rsa -in key-pass.key -passin pass:Passw0rd -pubout -out key-pass.pub || exit 1
##
# create engine key equivalents by changing the guards
##
openssl pkcs8 -topk8 -in key-nopass.key -passout pass:Eng1ne -out tmp.key
sed 's/ENCRYPTED PRIVATE KEY/TEST ENGINE PRIVATE KEY/' < tmp.key > key-engine.key

##
# now create a config file naming the two keys
##
cat > ${OPENSSL_PKCS11_CONF} <<EOF
# test token config
manufacturer id = test token
library description = set of tokens used for testing pkcs11 openssl

[key-pass]
id = key1
public key = ${srcdir}/key-pass.pub
private key = ${srcdir}/key-pass.key

[key-nopass]
id = key2
private key = ${srcdir}/key-nopass.key
public key = ${srcdir}/key-nopass.pub

[key-engine]
id = key3
engine = testengine
public key = ${srcdir}/key-pass.pub
private key = ${srcdir}/key-engine.key

EOF

p11tool --list-all 'pkcs11:manufacturer=openssl-pkcs11'
