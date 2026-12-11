#!/bin/sh
#
# Creates the key material for the "issuer cert is not a CA" test:
#
#   - "non-ca": an end-entity certificate (basic constraints CA:FALSE) signed by the root CA.
#   - "non-ca-issued": a certificate for an arbitrary subject signed by the "non-ca" key.
#
# The certificates are only used to create the
# aleksey-xmldsig-01/enveloped-x509-non-ca-issuer.xml test file, they are not
# used by the tests directly. The PKCS12 files for the "non-ca-issued" key
# (containing the key and the full certificate chain) are used by the
# sign->verify round trip in the "Cert chain is not verified" test
# (see tests/testDSig.sh).
#

# load include
. "${0%/*}/include.sh"

ca_key_file="./cakey.pem"
keysize="2048"
days="36500"

### The root CA signs end-entity certs with basicConstraints=CA:TRUE (see the
### usr_cert section in openssl.cnf), so the extensions are passed explicitly here.
ext_file="$(mktemp "${TMPDIR:-/tmp}/xmlsec-non-ca-ext.XXXXXX")"
cat <<XEOF > "${ext_file}"
[v3_non_ca_cert]
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
XEOF

create_non_ca_cert() {
    local keyname="$1"
    local subject="$2"
    local issuer_cert_file="$3"
    local issuer_key_file="$4"
    local issuer_key_password="$5"

    echo
    echo "*** Generating RSA key ${keyname}...."
    echo
    openssl genrsa -out "${keyname}-key.pem" "${keysize}" || return $?

    echo
    echo "*** Signing '${keyname}' using '${issuer_cert_file}'...."
    echo
    openssl req -config "${openssl_conf}" -new -key "${keyname}-key.pem" \
        -subj "${subject}" -out "${keyname}-req.pem" || return $?
    openssl x509 -req -sha256 -days "${days}" -in "${keyname}-req.pem" \
        -CA "${issuer_cert_file}" -CAkey "${issuer_key_file}" \
        -passin pass:"${issuer_key_password}" \
        -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "${ext_file}" -extensions v3_non_ca_cert \
        -out "${keyname}-cert.pem" || return $?
    rm "${keyname}-req.pem" || return $?

    echo "*** Key '${keyname}-key.pem' and certificate '${keyname}-cert.pem' were created successfully"
}

### The end-entity cert that is not allowed to issue certificates
create_non_ca_cert "non-ca" \
    "/CN=Test End-Entity Certificate (not a CA)/OU=Test/O=XML Security Library (http:\/\/www.aleksey.com\/xmlsec)/C=US" \
    "${ca_file}" "${ca_key_file}" "${password}"
if [ $? -ne 0 ]; then
    rm -f "${ext_file}"
    exit 1
fi

### The cert issued by the end-entity cert above: this one must be rejected
create_non_ca_cert "non-ca-issued" \
    "/CN=Test Certificate Issued By End-Entity/OU=Test/O=XML Security Library (http:\/\/www.aleksey.com\/xmlsec)/C=US" \
    "./non-ca-cert.pem" "./non-ca-key.pem" ""
if [ $? -ne 0 ]; then
    rm -f "${ext_file}"
    exit 1
fi

### The PKCS12 files with the signing key and the full certificate chain:
### they are used by the sign->verify round trip in the "Cert chain is not
### verified" test (see tests/testDSig.sh); the naming follows
### create_pkcs12_from_private_key_and_cert() from include.sh.
create_pkcs12_for_non_ca_issued() {
    local keyname="non-ca-issued"
    local pkcs12_name="TestKeyName-${keyname}"
    local ms_csp="Microsoft Enhanced Cryptographic Provider v1.0"
    local all_file="all-${keyname}.pem"

    echo
    echo "*** Creating PKCS12 files..."
    echo
    cat "${keyname}-key.pem" "${keyname}-cert.pem" "non-ca-cert.pem" "${ca_file}" > "${all_file}" || return $?
    openssl pkcs12 -export -in "${all_file}" -name "${pkcs12_name}" \
        -out "${keyname}-key.p12" -passout pass:"${password}" || return $?

    ### Add Crypto Service Provider (CSP) for Windows,
    ### see create_pkcs12_from_private_key_and_cert() in include.sh for details
    openssl pkcs12 -export -in "${all_file}" -name "${pkcs12_name}" \
        -out "${keyname}-key-win.p12" -CSP "${ms_csp}" -passout pass:"${password}" || return $?

    ### cleanup
    rm -f "${all_file}"

    echo "*** PKCS12 files '${keyname}-key.p12' and '${keyname}-key-win.p12' with key name '${pkcs12_name}' were created successfully"
}

create_pkcs12_for_non_ca_issued
if [ $? -ne 0 ]; then
    rm -f "all-non-ca-issued.pem" "${ext_file}"
    exit 1
fi

rm -f "${ext_file}"

### Done
echo
echo "*** Key material was created successfully."
echo "*** Re-create the test file with the 'xmlsec1 sign' command documented in tests/testDSig.sh."
echo
