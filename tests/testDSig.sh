#!/bin/sh
#
# This script needs to be called from the testrun.sh script
#

# ensure this script is called from the testrun.sh script
if [ -z "$xmlsec_app" -o -z "$xmlsec_params" ]; then
    echo "This script needs to be called from the testrun.sh script"
    exit 1
fi

# Setup URL to files mapping for offline testing, if tests are run against online
# then some tests might fail.
if [ -z "$XMLSEC_TEST_ONLINE" ]; then
    url_map_xml_stylesheet_2005="--url-map:http://www.w3.org/TR/xml-stylesheet $topfolder/external-data/xml-stylesheet-2005"
    url_map_xml_stylesheet_b64_2005="--url-map:http://www.w3.org/Signature/2002/04/xml-stylesheet.b64 $topfolder/external-data/xml-stylesheet-2005.b64"
    url_map_xml_stylesheet_2018="--url-map:http://www.w3.org/TR/xml-stylesheet $topfolder/external-data/xml-stylesheet-2018"
    url_map_rfc3161="--url-map:http://www.ietf.org/rfc/rfc3161.txt $topfolder/external-data/rfc3161.txt"
else
    url_map_xml_stylesheet_2005=""
    url_map_xml_stylesheet_b64_2005=""
    url_map_xml_stylesheet_2018=""
    url_map_rfc3161=""
fi

##########################################################################
##########################################################################
##########################################################################
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- testDSig started for xmlsec-$crypto library ($timestamp)"
fi
echo "--- LD_LIBRARY_PATH=$LD_LIBRARY_PATH"
echo "--- LTDL_LIBRARY_PATH=$LTDL_LIBRARY_PATH"
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- log file is $logfile"
fi
echo "--- testDSig started for xmlsec-$crypto library ($timestamp)" >> $logfile
echo "--- LD_LIBRARY_PATH=$LD_LIBRARY_PATH" >> $logfile
echo "--- LTDL_LIBRARY_PATH=$LTDL_LIBRARY_PATH" >> $logfile


##########################################################################
##########################################################################
##########################################################################
#
# DSig test function
#
execDSigTest() {
    execDSigTestWithCryptoConfig "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" ""
}


execDSigTestWithCryptoConfig() {
    expected_res="$1"
    folder="$2"
    filename="$3"
    req_transforms="$4"
    req_key_data="$5"
    params1="$6"
    params2="$7"
    params3="$8"
    crypto_config="$9"
    # consume the global extra_message so that a message set for this test
    # does not leak into the next test when this one returns early
    cur_extra_message="$extra_message"
    extra_message=""
    failures=0

    if [ -n "$XMLSEC_TEST_NAME" -a "$XMLSEC_TEST_NAME" != "$filename" ]; then
        return
    fi

    # prepare
    setupTest

    # check params
    if [ "z$expected_res" != "z$res_success" -a "z$expected_res" != "z$res_fail" ] ; then
        echo " Bad parameter: expected_res=$expected_res"
        tearDownTest
        return
    fi
    if [ "z$crypto_config" = "z" ] ; then
        crypto_config="$default_crypto_config"
    fi

    # starting test
    if [ -n "$folder" ] ; then
        cd $topfolder/$folder
        full_file=$filename
        echo "Test: $folder/$filename $cur_extra_message"
        echo "Test: $folder/$filename in folder " `pwd` " $cur_extra_message -- expected $expected_res" > $curlogfile
    else
        full_file=$topfolder/$filename
        echo "Test: $filename $cur_extra_message"
        echo "Test: $filename $cur_extra_message -- expected $expected_res" > $curlogfile
    fi

    # check transforms
    if [ -n "$req_transforms" ] ; then
        printf "    Checking required transforms                         "
        echo "$extra_vars $xmlsec_app check-transforms  --crypto-config $crypto_config $xmlsec_params $req_transforms" >> $curlogfile
        $xmlsec_app check-transforms $xmlsec_params  --crypto-config $crypto_config $req_transforms >> $curlogfile 2>> $curlogfile
        res=$?
        printCheckStatus $res
        if [ $res -ne 0 ]; then
            cat $curlogfile >> $logfile
            tearDownTest
            return
        fi
    fi

    # check key data
    if [ -n "$req_key_data" ] ; then
        printf "    Checking required key data                           "
        echo "$extra_vars $xmlsec_app check-key-data $xmlsec_params --crypto-config $crypto_config $req_key_data" >> $curlogfile
        $xmlsec_app check-key-data $xmlsec_params --crypto-config $crypto_config $req_key_data >> $curlogfile 2>> $curlogfile
        res=$?
        printCheckStatus $res
        if [ $res -ne 0 ]; then
            cat $curlogfile >> $logfile
            tearDownTest
            return
        fi
    fi

    # check if we should run tests before updating params
    [ -n "$params1" ] && verify_existing="true" || verify_existing="false"
    [ -n "$params2" ] && sign_new="true" || sign_new="false"
    [ -n "$params3" ] && verify_new="true" || verify_new="false"

    # re-enable transforms disabled by default for this test (see
    # xmlsec_enabled_transforms_arg in testrun.sh)
    enabled_transforms_arg=`xmlsec_enabled_transforms_arg "$req_transforms" "$crypto_config"`
    params1=`xmlsec_append_enabled_transforms_arg "$params1" "$enabled_transforms_arg"`
    params2=`xmlsec_append_enabled_transforms_arg "$params2" "$enabled_transforms_arg"`
    params3=`xmlsec_append_enabled_transforms_arg "$params3" "$enabled_transforms_arg"`

    # re-enable key data disabled by default for this test (see
    # xmlsec_enabled_key_data_arg in testrun.sh); a param that already
    # has --enabled-key-data is left untouched
    enabled_key_data_arg=`xmlsec_enabled_key_data_arg "$req_key_data" "$crypto_config"`
    params1=`xmlsec_append_enabled_key_data_arg "$params1" "$enabled_key_data_arg"`
    params2=`xmlsec_append_enabled_key_data_arg "$params2" "$enabled_key_data_arg"`
    params3=`xmlsec_append_enabled_key_data_arg "$params3" "$enabled_key_data_arg"`

    # strip the --dummy-placeholder-to-run-test marker: it only made the parameter
    # non-empty so the helpers above would append the --enabled-transforms
    # and --enabled-key-data arguments derived from req_transforms and
    # req_key_data; it is not an xmlsec1 option
    params1=`printf '%s' "$params1" | sed 's/--dummy-placeholder-to-run-test//g'`
    params2=`printf '%s' "$params2" | sed 's/--dummy-placeholder-to-run-test//g'`
    params3=`printf '%s' "$params3" | sed 's/--dummy-placeholder-to-run-test//g'`

    # run tests
    xml_verification_failed="no"
    if [ "$verify_existing" = "true" ] ; then
        printf "    Verify existing signature                            "
        echo "$extra_vars $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params  --crypto-config $crypto_config $params1 $full_file.xml" >> $curlogfile
        $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params --crypto-config $crypto_config $params1 $full_file.xml >> $curlogfile 2>> $curlogfile
        printRes $expected_res $?
        if [ $? -ne 0 ]; then
            xml_verification_failed="yes"
            failures=`expr $failures + 1`
        fi
    fi

    if [ "$sign_new" = true -a -z "$PERF_TEST" ] ; then
        printf "    Create new signature                                 "
        echo "$extra_vars $VALGRIND $xmlsec_app sign $xmlsec_params --crypto-config $crypto_config $params2 --output $tmpfile $full_file.tmpl" >> $curlogfile
        $VALGRIND $xmlsec_app sign $xmlsec_params --crypto-config $crypto_config $params2 --output $tmpfile $full_file.tmpl >> $curlogfile 2>> $curlogfile
        printRes $res_success $?
        if [ $? -ne 0 ]; then
            failures=`expr $failures + 1`
        fi
    fi

    # update existing signature if verification failed
    if [ "$sign_new" = true -a -z "$PERF_TEST" -a "z$XMLSEC_TEST_UPDATE_XML_ON_FAILURE" = "zyes" -a "z$xml_verification_failed" = "zyes" ] ; then
        printf "    Update existing signature                            "
        echo "cp $tmpfile $full_file.xml" >> $curlogfile 2>> $curlogfile
        cp $tmpfile $full_file.xml
        printRes $res_success $?
        if [ $? -ne  0 ]; then
            failures=`expr $failures + 1`
        fi
    fi

    if [ "$verify_new" = "true" -a -z "$PERF_TEST" ] ; then
        printf "    Verify new signature                                 "
        echo "$extra_vars $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params --crypto-config $crypto_config $params3 $tmpfile" >> $curlogfile
        $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params --crypto-config $crypto_config $params3 $tmpfile >> $curlogfile 2>> $curlogfile
        printRes $res_success $?
        if [ $? -ne  0 ]; then
            failures=`expr $failures + 1`
        fi
    fi

    # save logs
    cat $curlogfile >> $logfile
    if [ $failures -ne 0 ] ; then
        cat $curlogfile >> $failedlogfile
    fi

    # cleanup
    tearDownTest
}


execDSigPrintXmlDebugTest() {
    folder="$1"
    filename="$2"
    req_transforms="$3"
    req_key_data="$4"
    params1="$5"
    crypto_config="$6"
    # consume the global extra_message so that a message set for this test
    # does not leak into the next test when this one returns early
    cur_extra_message="$extra_message"
    extra_message=""
    failures=0
    test_name="$filename (with --print-xml-debug)"

    if [ -n "$XMLSEC_TEST_NAME" -a "$XMLSEC_TEST_NAME" != "$test_name" ]; then
        return
    fi

    # prepare
    setupTest

    if [ "z$crypto_config" = "z" ] ; then
        crypto_config="$default_crypto_config"
    fi

    # starting test
    if [ -n "$folder" ] ; then
        cd $topfolder/$folder
        full_file=$filename
        echo "Test: $folder/$test_name $cur_extra_message"
        echo "Test: $folder/$test_name in folder " `pwd` " $cur_extra_message -- expected $res_success" > $curlogfile
    else
        full_file=$topfolder/$filename
        echo "Test: $test_name $cur_extra_message"
        echo "Test: $test_name $cur_extra_message -- $res_success" > $curlogfile
    fi

    # check transforms
    if [ -n "$req_transforms" ] ; then
        printf "    Checking required transforms                         "
        echo "$extra_vars $xmlsec_app check-transforms --crypto-config $crypto_config $xmlsec_params $req_transforms" >> $curlogfile
        $xmlsec_app check-transforms $xmlsec_params --crypto-config $crypto_config $req_transforms >> $curlogfile 2>> $curlogfile
        res=$?

        printCheckStatus $res
        if [ $res -ne 0 ]; then
            cat $curlogfile >> $logfile
            tearDownTest
            return
        fi
    fi

    # check key data
    if [ -n "$req_key_data" ] ; then
        printf "    Checking required key data                           "
        echo "$extra_vars $xmlsec_app check-key-data $xmlsec_params --crypto-config $crypto_config $req_key_data" >> $curlogfile
        $xmlsec_app check-key-data $xmlsec_params --crypto-config $crypto_config $req_key_data >> $curlogfile 2>> $curlogfile
        res=$?

        printCheckStatus $res
        if [ $res -ne 0 ]; then
            cat $curlogfile >> $logfile
            tearDownTest
            return
        fi
    fi

    # check if we should run tests before updating params
    [ -n "$params1" ] && verify_existing="true" || verify_existing="false"

    # re-enable transforms disabled by default for this test (see
    # xmlsec_enabled_transforms_arg in testrun.sh)
    enabled_transforms_arg=`xmlsec_enabled_transforms_arg "$req_transforms" "$crypto_config"`
    params1=`xmlsec_append_enabled_transforms_arg "$params1" "$enabled_transforms_arg"`

    # re-enable key data disabled by default for this test (see
    # xmlsec_enabled_key_data_arg in testrun.sh); a param that already
    # has --enabled-key-data is left untouched
    enabled_key_data_arg=`xmlsec_enabled_key_data_arg "$req_key_data" "$crypto_config"`
    params1=`xmlsec_append_enabled_key_data_arg "$params1" "$enabled_key_data_arg"`

    # strip the --dummy-placeholder-to-run-test marker: it only made the parameter
    # non-empty so the helpers above would append the --enabled-transforms
    # and --enabled-key-data arguments derived from req_transforms and
    # req_key_data; it is not an xmlsec1 option
    params1=`printf '%s' "$params1" | sed 's/--dummy-placeholder-to-run-test//g'`

    # run test
    rm -f $tmpfile $tmpfile.2
    if [ "$verify_existing" = "true" ] ; then
        printf "    Verify with --print-xml-debug                        "
        echo "$extra_vars $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params --print-xml-debug --crypto-config $crypto_config $params1 $full_file.xml > $tmpfile.2" >> $curlogfile
        $VALGRIND $xmlsec_app verify --X509-skip-strict-checks $xmlsec_params --print-xml-debug --crypto-config $crypto_config $params1 $full_file.xml > $tmpfile.2 2>> $curlogfile
        res=$?

        printRes $res_success $res
        if [ $? -ne 0 ]; then
            failures=`expr $failures + 1`
            cat $curlogfile >> $logfile
            cat $curlogfile >> $failedlogfile
            tearDownTest
            return
        fi
    fi

    # check xmllint availability for --print-xml-debug test
    if command -v xmllint >/dev/null 2>&1 ; then
        printf "    Verify --print-xml-debug output with xmllint         "
        echo "xmllint --noout $tmpfile.2" >> $curlogfile
        xmllint --noout $tmpfile.2 >> $curlogfile 2>> $curlogfile

        res=$?

        printCheckStatus $res
        if [ $res -ne 0 ]; then
            failures=`expr $failures + 1`
            cat $curlogfile >> $logfile
            cat $curlogfile >> $failedlogfile
            tearDownTest
            return
        fi
    else
        printf "    Checking for xmllint availability                    "
        echo "Skipping test: xmllint is not available" >> $curlogfile
        printCheckStatus 1
        cat $curlogfile >> $logfile
        cat $curlogfile >> $failedlogfile
        tearDownTest
        return
    fi

    # save logs
    cat $curlogfile >> $logfile

    # cleanup
    tearDownTest
}

##########################################################################
##########################################################################
##########################################################################
echo "--------- Positive Testing ----------"

##########################################################################
#
# xmldsig11-interop-2012 (https://www.w3.org/TR/2012/NOTE-xmldsig-core1-interop-20121113/)
#
##########################################################################

# HMAC
# None of the tests include KeyInfo so we use "--lax-key-search" for *any* hmac key
execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha1-truncated40" \
    "c14n sha1 hmac-sha1" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin --hmac-min-out-len 40"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha1-truncated160" \
    "c14n sha1 hmac-sha1" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha224" \
    "c14n sha1 hmac-sha224" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha256" \
    "c14n sha1 hmac-sha256" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha384" \
    "c14n sha1 hmac-sha384" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-hmac-sha512" \
    "c14n sha1 hmac-sha512" \
    "" \
    "--lax-key-search --hmackey keys/hmackey.bin"

# ECDSA

# Disabled tests with PublicKey X,Y components (RFC4050, not part of the XMLDSig 1.1 spec):
#   signature-enveloping-p256_sha1_4050.xml
#   signature-enveloping-p256_sha512_4050.xml
#   signature-enveloping-p384_sha384_4050.xml
#   signature-enveloping-p521_sha256_4050.xml
#   signature-enveloping-p256_sha256_4050.xml
#   signature-enveloping-p384_sha1_4050.xml
#   signature-enveloping-p384_sha512_4050.xml
#   signature-enveloping-p521_sha384_4050.xml
#   signature-enveloping-p256_sha384_4050.xml
#   signature-enveloping-p384_sha256_4050.xml
#   signature-enveloping-p521_sha1_4050.xml
#   signature-enveloping-p521_sha512_4050.xml

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p256_sha1" \
    "c14n sha1 ecdsa-sha1" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p256 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"


execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p256_sha224" \
    "c14n ecdsa-sha224 sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p256 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p256_sha256" \
    "c14n ecdsa-sha256 sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p256 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p256_sha384" \
    "c14n ecdsa-sha384 sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p256 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p256_sha512" \
    "c14n ecdsa-sha512 sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p256 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p384_sha1" \
    "c14n sha1 ecdsa-sha1" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p384 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p384_sha224" \
    "c14n ecdsa-sha224 sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p384 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p384_sha256" \
    "c14n ecdsa-sha256 sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p384 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p384_sha384" \
    "c14n ecdsa-sha384 sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p384 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p384_sha512" \
    "c14n ecdsa-sha512 sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:key-p384 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p521_sha1" \
    "c14n sha1 ecdsa-sha1" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p521_sha224" \
    "c14n ecdsa-sha224 sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p521_sha256" \
    "c14n ecdsa-sha256 sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p521_sha384" \
    "c14n ecdsa-sha384 sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-p521_sha512" \
    "c14n ecdsa-sha512 sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# RSA
execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-rsa-sha224" \
    "c14n sha1 rsa-sha224" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-rsa-sha256" \
    "c14n sha1 rsa-sha256" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

# Verify-only re-check of the same document with --optimize-for-memory, so
# the unoptimized (linear) C14N node-set path must produce the same result
# as the default pre-computed hash-set path above.
extra_message="Rerun without nodeset performance optimizations"
execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-rsa-sha256" \
    "c14n sha1 rsa-sha256" \
    "rsa key-value" \
    "--optimize-for-memory"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-rsa_sha384" \
    "c14n sha1 rsa-sha384" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-rsa_sha512" \
    "c14n sha1 rsa-sha512" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-sha224-rsa_sha256" \
    "c14n sha224 rsa-sha256" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-sha256-rsa-sha256" \
    "c14n sha256 rsa-sha256" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-sha384-rsa_sha256" \
    "c14n sha384 rsa-sha256" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-sha512-rsa_sha256" \
    "c14n sha512 rsa-sha256" \
    "rsa key-value" \
    "--dummy-placeholder-to-run-test"

# KeyInfoReference
execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-keyinforeference-rsa" \
    "c14n sha256 rsa-sha256" \
    "key-info-reference key-name key-value rsa" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

# DEREncodedKeyValue
execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-derencoded-rsa" \
    "c14n sha256 rsa-sha256" \
    "der-encoded-key-value rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012" \
    "signature-enveloping-derencoded-ec" \
    "c14n sha256 ecdsa-sha256" \
    "der-encoded-key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:secp256r1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-dsa1024-der-encoded-key-value" \
    "sha1 dsa-sha1 c14n" \
    "der-encoded-key-value dsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# use --enabled-key-data x509 as placeholder
extra_message="Negative test: der-encoded-key-value is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-dsa1024-der-encoded-key-value" \
    "sha1 dsa-sha1 c14n" \
    "der-encoded-key-value dsa key-name" \
    "--enabled-key-data x509"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-dsa2048-der-encoded-key-value" \
    "sha256 dsa-sha256 c14n" \
    "der-encoded-key-value dsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-2048 $topfolder/keys/dsa/dsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-der-encoded-key-value" \
    "sha256 rsa-sha256 c14n" \
    "der-encoded-key-value rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa4096-der-encoded-key-value" \
    "sha256 rsa-sha256 c14n" \
    "der-encoded-key-value rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-rsa-key-value" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

extra_message="Negative test: RSA is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-rsa-key-value" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method rsa key-name" \
    "--enabled-key-data retrieval-method,key-name"

# use --enabled-key-data=x509 as placeholder
extra_message="Negative test: KeyValue (including RSA is disabled by default), should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-rsa-key-value" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method rsa key-name" \
    "--enabled-key-data x509"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-x509-data" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: cert is not trusted, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-x509-data" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method x509 key-name" \
    "--dummy-placeholder-to-run-test"

# The RetrievalMethod in this document declares Type="...#RSAKeyValue" while the
# referenced element is an <X509Data/> element. The signature itself is valid
# (<dsig:KeyInfo/> is not signed), so by default verification has to fail on the
# key data type mismatch rather than silently accepting a different key data class.
# Signing the template still works: the "Type" attribute is only used when reading
# a <dsig:RetrievalMethod/> element, so the sign step is expected to succeed.
extra_message="Negative test: RetrievalMethod/@Type does not match the referenced key data, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-x509-data-type-mismatch" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method x509 rsa key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123"

# The same documents are accepted when the mismatch check is turned off with the
# --keyinfo-flags option (the pre-1.3.14 lax behaviour).
extra_message="RetrievalMethod/@Type mismatch is accepted because --keyinfo-flags turns the check off"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-x509-data-type-mismatch" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method x509 rsa key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --keyinfo-flags no-retrieval-method-stop-on-mismatch-href" \
    "--keyinfo-flags no-retrieval-method-stop-on-mismatch-href $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --keyinfo-flags no-retrieval-method-stop-on-mismatch-href"

# Test that we reject a <dsig:RetrievalMethod/> element referencing an XML key data element
# while declaring a type that can only be read in binary form. Note that the verification
# fails and signing succeeds because signing does not process the <dsig:RetrievalMethod/>
# element, so the sign step is expected to succeed. The "--keyinfo-flags no-retrieval-method-
# stop-on-mismatch-href" bypass is not checked here: without the check the same document is
# still rejected, only by the binary reader that gets the XML data instead of a DER encoded
# certificate, so there is no lax behaviour to restore.
extra_message="Negative test: RetrievalMethod/@Type requires binary data, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa2048-retrieval-method-raw-x509-cert-type-mismatch" \
    "sha256 rsa-sha256 c14n" \
    "retrieval-method x509 raw-x509-cert rsa key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-ec-prime256v1-der-encoded-key-value" \
    "sha256 ecdsa-sha256 c14n" \
    "der-encoded-key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha384-ec-prime384v1-der-encoded-key-value" \
    "sha384 ecdsa-sha384 c14n" \
    "der-encoded-key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha512-ec-prime521v1-der-encoded-key-value" \
    "sha512 ecdsa-sha512 c14n" \
    "der-encoded-key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-eddsa-ed25519-der-encoded-key-value" \
    "sha256 eddsa-ed25519 c14n" \
    "der-encoded-key-value eddsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-key.$eddsa_priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-eddsa-ed448-der-encoded-key-value" \
    "sha256 eddsa-ed448 c14n" \
    "der-encoded-key-value eddsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-key.$eddsa_priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# Ensure the "first key wins" logic: the <dsig:X509Data/> child (the first <dsig:KeyInfo/> child)
# finds the EC signing key in the keys manager and the <dsig11:DEREncodedKeyValue/> child carries
# different EC key of the same type. Verification must succeed because the first matching
# key value wins and the DER-encoded key must not replace the key found by X509Data
# (verification would fail if the DER key were used instead of the signing key).
if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloping-sha256-ec-prime256v1-x509-data-der-encoded-key-value" \
        "sha256 ecdsa-sha256 c14n" \
        "x509 der-encoded-key-value ec key-name" \
        "--keyinfo-flags dont-stop-on-key-found --pubkey-cert-$cert_format:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-cert.$cert_format" \
        "--keyinfo-flags dont-stop-on-key-found $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--keyinfo-flags dont-stop-on-key-found --pubkey-cert-$cert_format:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-cert.$cert_format"
fi


if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "xmldsig11-interop-2012" \
        "signature-enveloping-x509digest-rsa" \
        "c14n sha256 rsa-sha256" \
        "x509" \
        "--pubkey-cert-der ./keys/rsa-key.crt" \
        "--pkcs12 $topfolder/keys/rsa/rsa-4096-key.p12 --pwd secret123" \
        "--pubkey-cert-der $topfolder/keys/rsa/rsa-4096-cert.der"
fi

##########################################################################
#
# xmldsig11-interop-2012.modern
#
##########################################################################

#
# The same documents as in xmldsig11-interop-2012, but re-signed with
# modern algorithms and keys from tests/keys: hmac-sha256 (test-hmac-sha1.bin),
# ecdsa-sha224/256/384/512 (ec-prime256v1/prime384v1/prime521v1) and
# rsa-sha224/256/384/512 (rsa-2048/rsa-4096).  The deprecated hmac-sha1
# signatures and sha1 digests were replaced with their modern
# equivalents and the ecdsa-sha1 tests were dropped as duplicates of
# the ecdsa-sha256 tests.  Every test has a .tmpl and a pre-signed .xml
# file.
#

# HMAC
# None of the tests include KeyInfo so we use "--lax-key-search" for *any* hmac key
execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha256-truncated40" \
    "c14n sha256 hmac-sha256" \
    "" \
    "--lax-key-search --hmac-min-out-len 40 --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmac-min-out-len 40 --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmac-min-out-len 40 --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha256-truncated160" \
    "c14n sha256 hmac-sha256" \
    "" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha224" \
    "c14n sha256 hmac-sha224" \
    "" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha256" \
    "c14n sha256 hmac-sha256" \
    "" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha384" \
    "c14n sha256 hmac-sha384" \
    "" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-hmac-sha512" \
    "c14n sha256 hmac-sha512" \
    "" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

# ECDSA
execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p256_sha224" \
    "c14n sha224 ecdsa-sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p256_sha256" \
    "c14n sha256 ecdsa-sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p256_sha384" \
    "c14n sha384 ecdsa-sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p256_sha512" \
    "c14n sha512 ecdsa-sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p384_sha224" \
    "c14n sha224 ecdsa-sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p384_sha256" \
    "c14n sha256 ecdsa-sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p384_sha384" \
    "c14n sha384 ecdsa-sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p384_sha512" \
    "c14n sha512 ecdsa-sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p521_sha224" \
    "c14n sha224 ecdsa-sha224" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p521_sha256" \
    "c14n sha256 ecdsa-sha256" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p521_sha384" \
    "c14n sha384 ecdsa-sha384" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-p521_sha512" \
    "c14n sha512 ecdsa-sha512" \
    "key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# RSA
execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-rsa-sha224" \
    "c14n sha256 rsa-sha224" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-rsa-sha256" \
    "c14n sha256 rsa-sha256" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-rsa_sha384" \
    "c14n sha256 rsa-sha384" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-rsa_sha512" \
    "c14n sha256 rsa-sha512" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-sha224-rsa_sha256" \
    "c14n sha224 rsa-sha256" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-sha256-rsa-sha256" \
    "c14n sha256 rsa-sha256" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-sha384-rsa_sha256" \
    "c14n sha384 rsa-sha256" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-sha512-rsa_sha256" \
    "c14n sha512 rsa-sha256" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# KeyInfoReference
execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-keyinforeference-rsa" \
    "c14n sha256 rsa-sha256" \
    "key-info-reference key-name key-value rsa" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

# DEREncodedKeyValue
execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-derencoded-rsa" \
    "c14n sha256 rsa-sha256" \
    "der-encoded-key-value rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "xmldsig11-interop-2012.modern" \
    "signature-enveloping-derencoded-ec" \
    "c14n sha256 ecdsa-sha256" \
    "der-encoded-key-value ec key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# X509Digest (the key is looked up by X509 data, only backends that
# support it (OpenSSL, NSS, GnuTLS) can run this test)
if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "xmldsig11-interop-2012.modern" \
        "signature-enveloping-x509digest-rsa" \
        "c14n sha256 rsa-sha256" \
        "x509" \
        "--pubkey-cert-der $topfolder/keys/rsa/rsa-4096-cert.der" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--pubkey-cert-der $topfolder/keys/rsa/rsa-4096-cert.der"
fi

##########################################################################
#
# xmldsig2ed-tests
#
# http://www.w3.org/TR/xmldsig2ed-tests/
#
# No KeyInfo so use --lax-key-search option
#
##########################################################################

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "defCan-1" \
    "c14n11 sha1 hmac-sha1 xpath" \
    "hmac key-name" \
    "--enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "defCan-2" \
    "c14n11 xslt xpath sha1 hmac-sha1" \
    "hmac key-name" \
    "--enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

#
# differences in XSLT transform output, tbd
#
# execDSigTest $res_success \
#    "xmldsig2ed-tests" \
#    "defCan-3" \
#    "c14n11 xslt xpath sha1 hmac-sha1" \
#    "hmac" \
#    "--hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
#    "--hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
#    "--hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"
#

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-1-SUN" \
    "c14n11 sha1 hmac-sha1 c14n11-with-comments enveloped-signature" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-2-SUN" \
    "c14n11 xpointer sha1 hmac-sha1 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-3-SUN" \
    "c14n11 sha1 hmac-sha1 c14n11-with-comments enveloped-signature" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-4-SUN" \
    "c14n11 sha1 hmac-sha1 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-5-SUN" \
     "c14n11 xpointer sha1 hmac-sha1 c14n11-with-comments" \
     "hmac" \
     "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests" \
    "xpointer-6-SUN" \
     "c14n11 sha1 hmac-sha1 c14n11-with-comments" \
     "hmac" \
     "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

##########################################################################
#
# xmldsig2ed-tests.modern
#
# http://www.w3.org/TR/xmldsig2ed-tests/
#
# The same documents as in xmldsig2ed-tests, but re-signed with the
# modern algorithms and the key from tests/keys: the deprecated
# hmac-sha1 signatures and sha1 digests were replaced with their
# modern equivalents (hmac-sha256 and sha256).  The defCan tests
# reference the external c14n11/xml-base-input.xml file (copied from
# the original folder), so --enabled-reference-uris any is required.
# None of the xpointer tests include KeyInfo so we use
# "--lax-key-search" for *any* hmac key.
#
##########################################################################

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "defCan-1" \
    "c14n11 sha256 hmac-sha256 xpath" \
    "hmac key-name" \
    "--enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "defCan-2" \
    "c14n11 xslt xpath sha256 hmac-sha256" \
    "hmac key-name" \
    "--enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "defCan-3" \
    "c14n11 xslt xpath sha256 hmac-sha256" \
    "hmac key-name" \
    "--enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--enabled-reference-uris any --hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

# same test as above but with the max number of transforms=2
# should fail: the <dsig:Transforms /> element has 4 child elements
extra_message="Negative test: max number of transforms=2 is not enough, should fail"
execDSigTest $res_fail \
    "xmldsig2ed-tests.modern" \
    "defCan-3" \
    "c14n11 xslt xpath sha256 hmac-sha256" \
    "hmac key-name" \
    "--max-transforms 2 --enabled-reference-uris any --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-1-SUN" \
    "c14n11 sha256 hmac-sha256 c14n11-with-comments enveloped-signature" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-2-SUN" \
    "c14n11 xpointer sha256 hmac-sha256 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-3-SUN" \
    "c14n11 sha256 hmac-sha256 c14n11-with-comments enveloped-signature" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-4-SUN" \
    "c14n11 sha256 hmac-sha256 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-5-SUN" \
    "c14n11 xpointer sha256 hmac-sha256 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "xmldsig2ed-tests.modern" \
    "xpointer-6-SUN" \
    "c14n11 sha256 hmac-sha256 c14n11-with-comments" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

##########################################################################
#
# aleksey-xmldsig-01
#
##########################################################################



# These tests verify certificates lookup, keys lookup is tested in testEnc.sh
if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-subjectname" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-issuerserial" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-ski" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi

if [ "z$xmlsec_feature_x509_data_lookup_digest_sha1" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--lax-key-search $priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi
if [ "z$xmlsec_feature_x509_data_lookup_digest_sha224" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha224" \
        "sha224 rsa-sha224 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi
if [ "z$xmlsec_feature_x509_data_lookup_digest_sha256" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha256" \
        "sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--lax-key-search  $priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi
if [ "z$xmlsec_feature_x509_data_lookup_digest_sha384" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha384" \
        "sha384 rsa-sha384 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi
if [ "z$xmlsec_feature_x509_data_lookup_digest_sha512" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha512" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi
if [ "z$xmlsec_feature_x509_data_lookup_digest_sha3" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha3_224" \
        "sha3-224 sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123 --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha3_256" \
        "sha3-256 sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123 --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha3_384" \
        "sha3-384 sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123 --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-digest-sha3_512" \
        "sha3-512 sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123 --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi


if [ "z$xmlsec_feature_nssdb_lookup" = "zyes" ] ; then
    extra_message="Signature cert lookup in NSS DB"
    execDSigTestWithCryptoConfig $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-subjectname" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--insecure" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$topfolder/keys/nssdb"

    extra_message="Signature cert lookup in NSS DB"
    execDSigTestWithCryptoConfig $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-issuerserial" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--insecure" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "$topfolder/keys/nssdb"
fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/signature-two-keynames" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any $pub_key_option:key2  $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format $url_map_xml_stylesheet_2018" \
    "--enabled-reference-uris any $priv_key_option:key2 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2018" \
    "--enabled-reference-uris any $pub_key_option:key2  $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format $url_map_xml_stylesheet_2018"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-x509chain" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-hmac-md5" \
    "md5 hmac-md5 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

extra_message="Negative test: hmac-md5 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-hmac-md5" \
    "md5 hmac-md5 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms md5,c14n"

extra_message="Negative test: md5 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-hmac-md5" \
    "md5 hmac-md5 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms hmac-md5,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-hmac-md5-64" \
    "md5 hmac-md5 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-hmac-ripemd160" \
    "ripemd160 hmac-ripemd160 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

extra_message="Negative test: hmac-ripemd160 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-hmac-ripemd160" \
    "ripemd160 hmac-ripemd160 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms ripemd160,c14n"

extra_message="Negative test: ripemd160 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-hmac-ripemd160" \
    "ripemd160 hmac-ripemd160 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms hmac-ripemd160,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-hmac-ripemd160-64" \
    "ripemd160 hmac-ripemd160 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

# the legacy (RFC 4051) XPointer transform identifier test
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/xpointer-hmac-legacy" \
    "xpointer-legacy sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

# the XPointer transform identifier from draft-rfc9231bis-xmlsec-uris test
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/xpointer-hmac" \
    "xpointer sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

extra_message="Negative test: XPointer transform should fail for low XPath ops limit"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/xpointer-hmac" \
    "xpointer sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--xpath-ops-limit 3 --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-hmac-sha1" \
    "sha1 hmac-sha1 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

extra_message="Negative test: hmac-sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-hmac-sha1" \
    "sha1 hmac-sha1 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms sha1,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-hmac-sha1-64" \
    "sha1 hmac-sha1 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-hmac-sha224" \
    "sha224 hmac-sha224 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

extra_message="Negative test: hmac-sha224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-hmac-sha224" \
    "sha224 hmac-sha224 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-transforms sha224,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-hmac-sha224-64" \
    "sha224 hmac-sha224 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-hmac-sha256" \
    "sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-64" \
    "sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha384-hmac-sha384" \
    "sha384 hmac-sha384 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha384-hmac-sha384-64" \
    "sha384 hmac-sha384 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha512-hmac-sha512" \
    "sha512 hmac-sha512 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha512-hmac-sha512-64" \
    "sha512 hmac-sha512 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-rsa-md5" \
    "md5 rsa-md5 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-md5 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-md5-rsa-md5" \
    "md5 rsa-md5 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms md5,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-rsa-ripemd160" \
    "ripemd160 rsa-ripemd160 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-ripemd160 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-ripemd160-rsa-ripemd160" \
    "ripemd160 rsa-ripemd160 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms ripemd160,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-rsa-sha1" \
    "sha1 rsa-sha1 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-rsa-sha1" \
    "sha1 rsa-sha1 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha1,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-rsa-sha224" \
    "sha224 rsa-sha224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-sha224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-rsa-sha224" \
    "sha224 rsa-sha224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha224,c14n"

extra_message="Negative test: sha224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha224-rsa-sha224" \
    "sha224 rsa-sha224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms rsa-sha224,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# The RSA PKCS#1 v1.5 signatures in these documents encode the DigestInfo without the
# ASN.1 NULL digest algorithm parameters. Only the OpenSSL backend implements the
# --rsa-pkcs1-allow-absent-digest-params option.
if [ "z$crypto" = "zopenssl" ] ; then
    extra_message="Negative test: DigestInfo digest algorithm parameters are absent, should fail"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-absent-digest-params" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    extra_message="DigestInfo digest algorithm parameters are absent, accepted with --rsa-pkcs1-allow-absent-digest-params"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-absent-digest-params" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--rsa-pkcs1-allow-absent-digest-params --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    extra_message="Negative test: DigestInfo digest does not match, should fail with --rsa-pkcs1-allow-absent-digest-params"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-absent-digest-params-bad-digest" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--rsa-pkcs1-allow-absent-digest-params --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    extra_message="DigestInfo with ASN.1 NULL parameters is still accepted with --rsa-pkcs1-allow-absent-digest-params"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--rsa-pkcs1-allow-absent-digest-params --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi

# Exclusive C14N (2001) canonicalization method for SignedInfo and for the reference data.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-exc-c14n" \
    "exc-c14n xpointer sha256 rsa-sha256" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Exclusive C14N with comments canonicalization method for SignedInfo and for the reference data.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-exc-c14n-with-comments" \
    "exc-c14n-with-comments xpointer sha256 rsa-sha256" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# C14N 1.1 (2006) canonicalization method for SignedInfo and for the reference data.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-c14n11" \
    "c14n11 xpointer sha256 rsa-sha256" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# C14N 1.1 with comments canonicalization method for SignedInfo and for the reference data.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-c14n11-with-comments" \
    "c14n11-with-comments xpointer sha256 rsa-sha256" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# XSLT reference transform (requires the libxslt support to be enabled at build time).
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-xslt" \
    "xslt sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Base64 reference transform over a node set (xpointer fragment): the engine inserts
# the "remove xml tags" XML->Binary bridge before Base64, so the CDATA section inside
# the signed data must be dumped as text and covered by the reference digest
# (see xmlSecNodeSetDumpTextNodes()).
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-rsa-sha256-base64-cdata" \
    "xpointer base64 sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: whitespace/text nodes between elements must be dropped (spec step 3).
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-whitespace" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: attribute values containing & and " must be escaped (well-formed output).
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-attr-escape" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: attribute values containing LF or CR must be written as character
# references. Literal LF/CR in an attribute value are normalized to a space on the next parse,
# so leaving them unescaped changes the value (and the digest) of the transformed document.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-attr-escape-newline" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: attribute values containing TAB must be written as a character
# reference. Literal TAB in an attribute value is normalized to a space on the next parse
# (same rule as LF/CR), so leaving it unescaped changes the value (and the digest) of the
# transformed document and makes values containing TAB digest-identical to values containing
# a space.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-attr-escape-tab" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: the number of SourceId values collected from the
# <mdssi:RelationshipReference/> elements is capped at compile time by the
# XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS constant (default 100); as each accepted
# element contributes exactly one SourceId, this also caps the number of such
# elements. This vector has exactly 100 references: it must keep signing and
# verifying successfully, pinning the default limit and its boundary.
# This test might break if the default limit for XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS is changed.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-max-refs" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: a transform definition with 101 <mdssi:RelationshipReference/>
# elements exceeds the default compile-time limit and must be rejected. The stored signature
# is cryptographically valid (it verifies when the limit is raised at compile time), so the
# failure below is caused by the limit alone. Only the existing signature is verified:
# signing this template with the default limit is expected to fail too, so the sign and
# sign+verify steps are skipped. This test might break if the default limit is changed
# for XMLSEC_TRANSFORMS_RELATIONSHIP_MAX_SOURCE_IDS.
execDSigTest $res_fail \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-too-many-refs" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: MCE/versioning attributes and ignorable foreign attributes must be removed.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-mce-attr" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: foreign namespace declarations must be removed (spec step 2.1).
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-ns" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: ignorable foreign elements must be removed before sorting/filtering.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-foreign" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: any contents of the Relationship element must be removed (spec step 3.2).
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-content" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: a TargetMode attribute bound to the Relationships namespace with a prefix
# (eg rel:TargetMode="External") is the same attribute as the unprefixed one, so its value must be
# preserved (not replaced by the default "Internal") and it is serialized unprefixed so that the
# output stays well formed.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-targetmode" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Relationship transform: when both the unprefixed and the prefixed (Relationships-namespace)
# TargetMode attribute are present on the same element, the unprefixed one takes precedence and
# only a single TargetMode attribute is written to the output.
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256-relationship-targetmode-both" \
    "sha256 rsa-sha256 relationship c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# XPath2 (xmldsig-filter2) transform with a relative expression: per the xmldsig-filter2
# REC (sec 3.3) the expression is evaluated with the document root node (the document node
# itself) as the context node, context position and size 1. Without the context node the
# relative expression "descendant::data" resolves to an empty node set and the stored
# reference digest no longer matches.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/filter2-relative-sha256-rsa-sha256" \
    "xpath2 c14n sha256 rsa-sha256" \
    "key-value rsa key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha384-rsa-sha384" \
    "sha384 rsa-sha384 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha512-rsa-sha512" \
    "sha512 rsa-sha512 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha224-rsa-pss-sha224" \
    "sha224 rsa-pss-sha224 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-rsa-pss-sha256" \
    "sha256 rsa-pss-sha256 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha384-rsa-pss-sha384" \
    "sha384 rsa-pss-sha384 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-rsa-pss-sha512" \
    "sha512 rsa-pss-sha512 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_224-rsa-pss-sha3_224" \
    "sha3-224 rsa-pss-sha3-224 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_256-rsa-pss-sha3_256" \
    "sha3-256 rsa-pss-sha3-256 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_384-rsa-pss-sha3_384" \
    "sha3-384 rsa-pss-sha3-384 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_512-rsa-pss-sha3_512" \
    "sha3-512 rsa-pss-sha3-512 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha1" \
    "sha1 rsa-pss-sha1 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-pss-sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha1" \
    "sha1 rsa-pss-sha1 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha1,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha224" \
    "sha224 rsa-pss-sha224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-pss-sha224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha224" \
    "sha224 rsa-pss-sha224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha224,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha256" \
    "sha256 rsa-pss-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha384" \
    "sha384 rsa-pss-sha384 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha512" \
    "sha512 rsa-pss-sha512 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_224" \
    "sha3-224 rsa-pss-sha3-224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: rsa-pss-sha3-224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_224" \
    "sha3-224 rsa-pss-sha3-224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha3-224,c14n"

extra_message="Negative test: sha3-224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_224" \
    "sha3-224 rsa-pss-sha3-224 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms rsa-pss-sha3-224,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_256" \
    "sha3-256 rsa-pss-sha3-256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_384" \
    "sha3-384 rsa-pss-sha3-384 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-rsa-pss-sha3_512" \
    "sha3-512 rsa-pss-sha3-512 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-dsa2048-sha256" \
    "sha256 dsa-sha256 c14n" \
    "dsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-dsa-2048 $topfolder/keys/dsa/dsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: dsa-sha256 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-dsa2048-sha256" \
    "sha256 dsa-sha256 c14n" \
    "dsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms sha256,c14n"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-dsa3072-sha256" \
    "sha256 dsa-sha256 c14n" \
    "dsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-dsa-3072 $topfolder/keys/dsa/dsa-3072-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-dsa-sha1" \
    "sha1 dsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-pubkey.$pub_key_format"

extra_message="Negative test: dsa-sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-dsa-sha1" \
    "sha1 dsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-pubkey.$pub_key_format --enabled-transforms sha1,c14n,enveloped-signature,xpath"

extra_message="Negative test: sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-dsa-sha1" \
    "sha1 dsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-pubkey.$pub_key_format --enabled-transforms dsa-sha1,c14n,enveloped-signature,xpath"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-ecdsa-sha1" \
    "sha1 ecdsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

extra_message="Negative test: ecdsa-sha1 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-ecdsa-sha1" \
    "sha1 ecdsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format --enabled-transforms sha1,c14n,enveloped-signature,xpath"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-ripemd160-ecdsa-ripemd160" \
    "ripemd160 ecdsa-ripemd160 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

extra_message="Negative test: ecdsa-ripemd160 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-ripemd160-ecdsa-ripemd160" \
    "ripemd160 ecdsa-ripemd160 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format --enabled-transforms ripemd160,c14n,enveloped-signature,xpath"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
    "sha1 rsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"


if [ "z$xmlsec_feature_nssdb_lookup" = "zyes" ] ; then
    # this test expects "rsa-4096-key" in the NSS DB
    extra_message="Lookup key in NSS DB"
    execDSigTestWithCryptoConfig $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "key-name rsa" \
        "" \
        "--dummy-placeholder-to-run-test" \
        "--dummy-placeholder-to-run-test" \
        "$topfolder/keys/nssdb"
fi

# verify that XML debug output is correct and contains the expected elements and values
execDSigPrintXmlDebugTest \
    "" \
    "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
    "sha1 rsa-sha1 c14n enveloped-signature xpath" \
    "key-name" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha224-ecdsa-sha224" \
    "sha224 ecdsa-sha224 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

extra_message="Negative test: ecdsa-sha224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha224-ecdsa-sha224" \
    "sha224 ecdsa-sha224 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format --enabled-transforms sha224,c14n,enveloped-signature,xpath"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-ecdsa-sha256" \
    "sha256 ecdsa-sha256 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha384-ecdsa-sha384" \
    "sha384 ecdsa-sha384 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-ecdsa-sha512" \
    "sha512 ecdsa-sha512 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_224-ecdsa-sha3_224" \
    "sha3-224 ecdsa-sha3-224 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

extra_message="Negative test: ecdsa-sha3-224 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_224-ecdsa-sha3_224" \
    "sha3-224 ecdsa-sha3-224 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format --enabled-transforms sha3-224,c14n,enveloped-signature,xpath"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_256-ecdsa-sha3_256" \
    "sha3-256 ecdsa-sha3-256 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_384-ecdsa-sha3_384" \
    "sha3-384 ecdsa-sha3-384 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha3_512-ecdsa-sha3_512" \
    "sha3-512 ecdsa-sha3-512 c14n enveloped-signature xpath" \
    "ec key-name" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha1-ecdsa-sha1" \
    "sha1 ecdsa-sha1 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-ecdsa-sha256" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha384-ecdsa-sha384" \
    "sha384 ecdsa-sha384 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha512-ecdsa-sha512" \
    "sha512 ecdsa-sha512 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# see issue https://github.com/lsh123/xmlsec/issues/228
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-ecdsa-java-bug" \
    "sha512 ecdsa-sha512 c14n-with-comments enveloped-signature" \
    "ec x509" \
    "--trusted-$cert_format $topfolder/keys/enveloped-ecdsa-java-bug-cert.$cert_format --verification-gmt-time 2019-01-01+00:00:00"

# see issue https://github.com/lsh123/xmlsec/issues/941 (another java bug)
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-ecdsa-sha256_padded" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509" \
    "--insecure"

# the <dsig:X509Data /> element of this test has 13 child elements, so bump
# the default max number of X509Data children=10 to 15 (see the negative test
# below for the default limit)
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/x509data-test" \
    "xpath2 sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--max-x509-data-children 15 --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--max-x509-data-children 15 --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# verify that XML debug output is correct and contains the expected elements and values
execDSigPrintXmlDebugTest \
    "" \
    "aleksey-xmldsig-01/x509data-test" \
    "xpath2 sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--max-x509-data-children 15 --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# same test as above but with the default max number of X509Data children=10
# should fail: the <dsig:X509Data /> element has 13 child elements
extra_message="Negative test: default max number of X509Data children=10 is not enough, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/x509data-test" \
    "xpath2 sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/x509data-sn-test" \
    "xpath2 sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format  --untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format  --untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format"

if [ "z$xmlsec_feature_asn1_signatures" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha256-ecdsa-sha256-with-asn1" \
        "sha256 ecdsa-sha256 c14n enveloped-signature xpath" \
        "ec key-name" \
        "--enable-asn1-signatures-hack $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
        "--enable-asn1-signatures-hack $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123" \
        "--enable-asn1-signatures-hack $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloping-sha512-ecdsa-sha512-with-asn1" \
        "sha512 ecdsa-sha512 c14n" \
        "ec x509 key-name" \
        "--enable-asn1-signatures-hack --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--enable-asn1-signatures-hack $priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123" \
        "--enable-asn1-signatures-hack --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

fi

### ML-DSA
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-mldsa44" \
    "sha512 ml-dsa-44 c14n enveloped-signature xpath" \
    "ml-dsa key-name" \
    "$pub_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-mldsa44-with-signature-context" \
        "sha512 ml-dsa-44 c14n enveloped-signature xpath" \
        "ml-dsa key-name" \
        "$pub_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-pubkey.$pub_key_format"

    extra_message="Negative test: two SignatureContext elements in SignatureMethod, should fail"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-mldsa44-with-two-signature-contexts-in-signature-method" \
        "sha512 ml-dsa-44 c14n enveloped-signature xpath" \
        "ml-dsa key-name" \
        "$pub_key_option:TestKeyName-ml-dsa-44 $topfolder/keys/ml-dsa/ml-dsa-44-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-mldsa65" \
    "sha512 ml-dsa-65 c14n enveloped-signature xpath" \
    "ml-dsa key-name" \
    "$pub_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-mldsa65-with-signature-context" \
        "sha512 ml-dsa-65 c14n enveloped-signature xpath" \
        "ml-dsa key-name" \
        "$pub_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-ml-dsa-65 $topfolder/keys/ml-dsa/ml-dsa-65-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-mldsa87" \
    "sha512 ml-dsa-87 c14n enveloped-signature xpath" \
    "ml-dsa key-name" \
    "$pub_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-mldsa87-with-signature-context" \
        "sha512 ml-dsa-87 c14n enveloped-signature xpath" \
        "ml-dsa key-name" \
        "$pub_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-ml-dsa-87 $topfolder/keys/ml-dsa/ml-dsa-87-pubkey.$pub_key_format"

fi


## SLH-DSA
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-128f" \
    "sha512 slh-dsa-sha2-128f c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-128f-with-signature-context" \
        "sha512 slh-dsa-sha2-128f c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-128f $topfolder/keys/slh-dsa/slh-dsa-sha2-128f-pubkey.$pub_key_format"

fi


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-128s" \
    "sha512 slh-dsa-sha2-128s c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-128s-with-signature-context" \
        "sha512 slh-dsa-sha2-128s c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-128s $topfolder/keys/slh-dsa/slh-dsa-sha2-128s-pubkey.$pub_key_format"

fi


execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-192f" \
    "sha512 slh-dsa-sha2-192f c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-192f-with-signature-context" \
        "sha512 slh-dsa-sha2-192f c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-192f $topfolder/keys/slh-dsa/slh-dsa-sha2-192f-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-192s" \
    "sha512 slh-dsa-sha2-192s c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-192s-with-signature-context" \
        "sha512 slh-dsa-sha2-192s c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-192s $topfolder/keys/slh-dsa/slh-dsa-sha2-192s-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-256f" \
    "sha512 slh-dsa-sha2-256f c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-256f-with-signature-context" \
        "sha512 slh-dsa-sha2-256f c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-256f $topfolder/keys/slh-dsa/slh-dsa-sha2-256f-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-256s" \
    "sha512 slh-dsa-sha2-256s c14n enveloped-signature xpath" \
    "slh-dsa key-name" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-pubkey.$pub_key_format" \
    "$priv_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha512-slhdsa-sha2-256s-with-signature-context" \
        "sha512 slh-dsa-sha2-256s c14n enveloped-signature xpath" \
        "slh-dsa key-name" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-pubkey.$pub_key_format" \
        "$priv_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-slh-dsa-sha2-256s $topfolder/keys/slh-dsa/slh-dsa-sha2-256s-pubkey.$pub_key_format"

fi


## ML-KEM (HMAC signature with encapsulated key)
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512" \
    "sha256 hmac-sha256 ml-kem-512 c14n" \
    "hmac enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-pubkey.$mlkem_pub_key_format" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-768" \
    "sha256 hmac-sha256 ml-kem-768 c14n" \
    "hmac enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-pubkey.$mlkem_pub_key_format" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-1024" \
    "sha256 hmac-sha256 ml-kem-1024 c14n" \
    "hmac enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-pubkey.$mlkem_pub_key_format" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123"

## EdDSA
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed25519" \
    "sha256 eddsa-ed25519 c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-key.$eddsa_priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed25519ph" \
    "sha256 eddsa-ed25519ph c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-key.$eddsa_priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format"

# signature context is required for Ed25519ctx so no point in checking feature flag
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed25519ctx-with-signature-context" \
    "sha256 eddsa-ed25519ctx c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-key.$eddsa_priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format"

extra_message="Negative test: eddsa-ed25519ctx requires a non-empty SignatureContext in SignatureMethod, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed25519ctx-without-signature-context" \
    "sha256 eddsa-ed25519ctx c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then

    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed25519ph-with-signature-context" \
        "sha256 eddsa-ed25519ph c14n enveloped-signature xpath" \
        "eddsa key-name" \
        "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format" \
        "$eddsa_priv_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-key.$eddsa_priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-eddsa-ed25519 $topfolder/keys/eddsa/eddsa-ed25519-pubkey.$pub_key_format"

fi

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed448" \
    "sha256 eddsa-ed448 c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-key.$eddsa_priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed448ph" \
    "sha256 eddsa-ed448ph c14n enveloped-signature xpath" \
    "eddsa key-name" \
    "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format" \
    "$eddsa_priv_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-key.$eddsa_priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format"

if [ "z$xmlsec_feature_signature_context" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha256-eddsa-ed448ph-with-signature-context" \
        "sha256 eddsa-ed448ph c14n enveloped-signature xpath" \
        "eddsa key-name" \
        "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format" \
        "$eddsa_priv_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-key.$eddsa_priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-eddsa-ed448 $topfolder/keys/eddsa/eddsa-ed448-pubkey.$pub_key_format"

fi


##########################################################################
##########################################################################
##########################################################################
echo "--------- Certificate verification testing ----------"

#
# To generate output with an expired cert run the following command
#
# xmlsec1 sign --pkcs12 ./tests/keys/rsa/rsa-expired-key.p12 --pwd secret123 --output ./tests/aleksey-xmldsig-01/enveloping-expired-cert.xml ./tests/aleksey-xmldsig-01/enveloping-expired-cert.tmpl
#

# This should fail: expired cert
extra_message="Negative test: expired cert"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloping-expired-cert" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Expired cert but there is verification time overwrite
extra_message="Expired cert but there is verification timestamp overwrite"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloping-expired-cert" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --verification-gmt-time 2026-03-15+00:00:00"

if [ "z$xmlsec_feature_cert_check_skip_time" = "zyes" ] ; then
    extra_message="Expired cert but we skip timestamp checks"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloping-expired-cert" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --X509-skip-time-checks"
fi

# 'Verify existing signature' MUST fail here, as --trusted-... is not passed.
# If this passes, that's a bug. Note that we need to cleanup NSS certs DB
# since it automatically stores trusted certs
extra_message="Missing trusted cert "
execDSigTest $res_fail \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--dummy-placeholder-to-run-test"

# This is the same, but due to --insecure it must pass.
# If this fails, that means avoiding the certificate verification doesn't
# happen correctly
extra_message="Negative test: missing trusted cert but there is --insecure bypass"
execDSigTest $res_success \
    "aleksey-xmldsig-01" \
    "enveloping-sha256-rsa-sha256" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--insecure"



# Test was created using the following command:
# xmlsec1 sign --crypto openssl  --lax-key-search --privkey-pem tests/keys/same-subj-key1.pem,tests/keys/same-subj-cert1.pem --output tests/aleksey-xmldsig-01/enveloped-x509-same-subj-cert.xml tests/aleksey-xmldsig-01/enveloped-x509-same-subj-cert.tmpl

# this should succeed with good cert
extra_message="Cert chain is good"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-same-subj-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/same-subj-cert1.$cert_format"

# this should fail: Same subject but wrong cert
extra_message="Negative test: Same subject but wrong cert"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-same-subj-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/same-subj-cert2.$cert_format"

# this should succeed with both good (cert1) and bad (cert2) certs present (simulating key rotation)
extra_message="Cert chain is good: both good (cert1) and bad (cert2) certs present"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-same-subj-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/same-subj-cert1.$cert_format --trusted-$cert_format $topfolder/keys/same-subj-cert2.$cert_format"

# this should succeed with both bad (cert2) and good (cert1) certs present (simulating key rotation)
extra_message="Cert chain is good: both bad (cert2) and good (cert1) certs present"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-same-subj-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/same-subj-cert2.$cert_format --trusted-$cert_format $topfolder/keys/same-subj-cert1.$cert_format"

# The document contains two certificates: an end-entity certificate (basic
# constraints CA:FALSE) issued by keys/cacert.pem and a certificate issued by
# this end-entity certificate. The document is signed with the key of the
# second certificate.

# this should succeed when certificates are not verified because '--insecure' flag is used
# (the signature itself is good)
extra_message="Cert chain is not verified"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-non-ca-issuer" \
    "sha256 rsa-sha256 c14n enveloped-signature" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --insecure" \
    "$priv_key_option:TestKeyName-non-ca-issued $topfolder/keys/non-ca-issued-key$priv_key_suffix.$priv_key_format --pwd secret123 --lax-key-search" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --insecure"

# this should fail: the issuer of the signing certificate is not a CA
extra_message="Negative test: Issuer cert is not a CA"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-non-ca-issuer" \
    "sha256 rsa-sha256 c14n enveloped-signature" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# Test was created using the following command:
# xmlsec1 sign --lax-key-search --privkey-pem tests/keys/rsa/rsa-2048-key.pem,tests/keys/rsa/rsa-2048-cert.pem --output tests/aleksey-xmldsig-01/enveloped-x509-missing-cert.xml tests/aleksey-xmldsig-01/enveloped-x509-missing-cert.tmpl
#

# this should succeed with both intermediate and trusted certs provided
extra_message="Cert chain is good: both intermediate and trusted certs provided"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# this should succeed too because we bypass all cert checks with --insecure mode
extra_message="Cert chain is missing but there is --insecure bypass"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--insecure"

# this should fail: missing intermediate cert (ca2cert)
extra_message="Negative test: Missing intermediate cert"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# this should fail: wrong trusted cert (rsa-4096-cert)
extra_message="Negative test: Wrong trusted cert"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "x509" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format"

if [ "z$xmlsec_feature_crl_load" = "zyes" ] ; then
    # this should fail because there is a CRL for the cert used for signing
    extra_message="Negative test: CRL present"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
        "sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "x509" \
        "--verification-gmt-time 2026-04-01+00:00:00 --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format"

    # NSS doesn't allow CRL verification by time (https://github.com/lsh123/xmlsec/issues/579)
    if [ "z$xmlsec_feature_crl_check_skip_time" = "zyes" ] ; then
        # this should succeed because CRL is not valid yet
        extra_message="CRL is not valid yet"
        execDSigTest $res_success \
            "" \
            "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
            "sha256 rsa-sha256 c14n enveloped-signature xpath" \
            "x509" \
            "--verification-gmt-time 2026-03-10+00:00:00 --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format"
    fi

    # this should succeed too because we bypass all cert checks with --insecure mode
    extra_message="CRL is present but there is --insecure bypass"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-missing-cert" \
        "sha256 rsa-sha256 c14n enveloped-signature xpath" \
        "x509" \
        "--insecure --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format"

fi

if [ "z$xmlsec_feature_crl_verification" = "zyes" ] ; then
    extra_message="Verify CRL: this should succeed because CRL is not verified"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-subjectname" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--verification-gmt-time 2026-03-10+00:00:00 --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    # NSS doesn't allow CRL verification by time (https://github.com/lsh123/xmlsec/issues/579)
    if [ "z$xmlsec_feature_crl_check_skip_time" = "zyes" ] ; then
        extra_message="Verify CRL: this should succeed because CRL is valid"
        execDSigTest $res_success \
            "" \
            "aleksey-xmldsig-01/enveloped-x509-subjectname" \
            "sha512 rsa-sha512 c14n enveloped-signature xpath" \
            "rsa x509" \
            "--verify-crls --verification-gmt-time 2026-03-20+00:00:00 --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
    fi

    # this should fail because CRL is past due
    extra_message="Verify CRL: this should fail because CRL is past due"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-subjectname" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--verify-crls --verification-gmt-time 2026-05-01+00:00:00 --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    # this should succeed because --insecure overwrites all verifications
    extra_message="Verify CRL: this should succeed because --insecure bypasses all verifications"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-x509-subjectname" \
        "sha512 rsa-sha512 c14n enveloped-signature xpath" \
        "rsa x509" \
        "--insecure --verify-crls --verification-gmt-time 2026-03-01+00:00:00 --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --untrusted-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

fi



if [ "z$xmlsec_feature_key_check" = "zyes" ] ; then
    # this should succeed because key verification is not requested (no --verify-keys option)
    extra_message="Successfully use key without verification"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "x509 key-name" \
        "--pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format"

    # this should fail because key cannot be verified without certificates
    extra_message="Negative test: key cannot be verified"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "x509 key-name" \
        "--verify-keys --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format --enabled-key-data key-name"

    # this should fail because key cannot be verified at specified time
    extra_message="Negative test: key cannot be verified (cert is not yet valid)"
    execDSigTest $res_fail \
        "" \
        "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "x509 key-name" \
        "--verify-keys --verification-gmt-time 1980-01-01+00:00:00  --pubkey-cert-$cert_format:TestKeyName-rsa-4096  $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-key-data key-name"

    # this should succeed because key can be verified
    extra_message="Successfully verify key"
    execDSigTest $res_success \
        "" \
        "aleksey-xmldsig-01/enveloped-sha1-rsa-sha1" \
        "sha1 rsa-sha1 c14n enveloped-signature xpath" \
        "x509 key-name" \
        "--verify-keys --pubkey-cert-$cert_format:TestKeyName-rsa-4096  $topfolder/keys/rsa/rsa-4096-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

fi



##########################################################################
#
# merlin-xmldsig-twenty-three
#
##########################################################################
execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloped-dsa" \
    "enveloped-signature sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-dsa" \
    "sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-b64-dsa" \
    "base64 sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

# Verify-only re-check of the same document with --optimize-for-memory, so
# the unoptimized (linear) RemoveXmlTags node-set path used before the
# base64 transform must produce the same result as above.
extra_message="Rerun without nodeset performance optimizations"
execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-b64-dsa" \
    "base64 sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--optimize-for-memory"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-hmac-sha1-40" \
    "sha1 hmac-sha1 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-hmac-sha1" \
    "sha1 hmac-sha1 c14n" \
    "hmac key-name" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-enveloping-rsa" \
    "sha1 rsa-sha1 c14n" \
    "rsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-external-b64-dsa" \
    "base64 sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_b64_2005" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_b64_2005" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_b64_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-external-dsa" \
    "sha1 dsa-sha1 c14n" \
    "dsa key-name key-value" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-keyname" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --pubkey-cert-$cert_format:Lugh $topfolder/merlin-xmldsig-twenty-three/certs/lugh-cert.$cert_format" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $pub_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-pubkey$rsa_pub_key_suffix.$pub_key_format"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-x509-crt" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format $url_map_xml_stylesheet_2005"

extra_message="Negative test: CRL is present"
execDSigTest $res_fail \
    "" \
    "merlin-xmldsig-twenty-three/signature-x509-crt-crl" \
    "sha1 c14n dsa-sha1" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format $url_map_xml_stylesheet_2018"


execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-x509-sn" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format --untrusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/badb.$cert_format --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-x509-is" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format --untrusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/macha.$cert_format --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-x509-ski" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-name" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format --untrusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/nemain.$cert_format --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature-retrievalmethod-rawx509crt" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 raw-x509-cert retrieval-method" \
    "--enabled-reference-uris any --enabled-retrieval-method-uris local --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/ca.$cert_format --untrusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/nemain.$cert_format --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --enabled-retrieval-method-uris local --lax-key-search $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --enabled-retrieval-method-uris local --trusted-$cert_format $topfolder/keys/cacert.$cert_format --trusted-$cert_format $topfolder/keys/ca2cert.$cert_format $url_map_xml_stylesheet_2005"

# The document contains 21 references (more than the default max of 10),
# so the limit has to be increased.
execDSigTest $res_success \
    "" \
    "merlin-xmldsig-twenty-three/signature" \
    "base64 xpath xslt enveloped-signature c14n-with-comments sha1 dsa-sha1 c14n xpointer" \
    "dsa x509 retrieval-method" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/merlin-xmldsig-twenty-three/certs/merlin.$cert_format --verification-gmt-time 2005-01-01+10:00:00 --max-references 25 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005" \
    "--enabled-reference-uris any --lax-key-search --max-references 25 $priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005" \
    "--enabled-reference-uris any --trusted-$cert_format $topfolder/keys/cacert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --max-references 25 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005"


##########################################################################
#
# merlin-xmldsig-twenty-three.modern
#
##########################################################################

#
# The same documents as in merlin-xmldsig-twenty-three, but signed with
# modern algorithms and keys from tests/keys: ecdsa-sha256 (prime256v1),
# rsa-sha256 (rsa-2048) and hmac-sha256 (test-hmac-sha1.bin).
#

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloped-ecdsa" \
    "enveloped-signature sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloping-ecdsa" \
    "sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloping-b64-ecdsa" \
    "base64 sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloping-hmac-sha256-40" \
    "sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloping-hmac-sha256" \
    "sha256 hmac-sha256 c14n" \
    "hmac key-name" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--hmackey:TeskKeyName-Hmac $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-enveloping-rsa" \
    "sha256 rsa-sha256 c14n" \
    "rsa key-value key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-external-b64-ecdsa" \
    "base64 sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_b64_2005" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_b64_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_b64_2005"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-external-ecdsa" \
    "sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-keyname" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --pubkey-cert-$cert_format:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-cert.$cert_format" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-x509-crt" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-x509-crt-crl" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

if [ "z$xmlsec_feature_crl_load" = "zyes" ] ; then
    # this should fail because there is a CRL for the cert used for signing
    extra_message="Negative test: CRL is present"
    execDSigTest $res_fail \
        "merlin-xmldsig-twenty-three.modern" \
        "signature-x509-crt-crl" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--verification-gmt-time 2026-04-01+00:00:00 --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --enabled-reference-uris any $url_map_xml_stylesheet_2005"
fi

# these tests require the key to be found by X509 data in the keys store
if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "merlin-xmldsig-twenty-three.modern" \
        "signature-x509-sn" \
        "sha256 ecdsa-sha256 c14n" \
        "ec x509 key-name" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "merlin-xmldsig-twenty-three.modern" \
        "signature-x509-is" \
        "sha256 ecdsa-sha256 c14n" \
        "ec x509 key-name" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

    execDSigTest $res_success \
        "merlin-xmldsig-twenty-three.modern" \
        "signature-x509-ski" \
        "sha256 ecdsa-sha256 c14n" \
        "ec x509 key-name" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --untrusted-$cert_format $topfolder/keys/ec/ec-prime256v1-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"
fi

execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature-retrievalmethod-rawx509crt" \
    "sha256 ecdsa-sha256 c14n" \
    "ec retrieval-method raw-x509-cert x509" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --enabled-retrieval-method-uris local --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --enabled-retrieval-method-uris local --lax-key-search $priv_key_option $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any $url_map_xml_stylesheet_2005 --enabled-retrieval-method-uris local --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format"

# The document contains 21 references (more than the default max of 10),
# so the limit has to be increased.
execDSigTest $res_success \
    "merlin-xmldsig-twenty-three.modern" \
    "signature" \
    "base64 xpath xslt enveloped-signature c14n-with-comments sha256 ecdsa-sha256 c14n xpointer" \
    "ec x509 retrieval-method" \
    "--enabled-reference-uris any --max-references 25 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format" \
    "--enabled-reference-uris any --max-references 25 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005 --lax-key-search $priv_key_option $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--enabled-reference-uris any --max-references 25 $url_map_xml_stylesheet_2005 $url_map_xml_stylesheet_b64_2005 --trusted-$cert_format $topfolder/keys/cacert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format"


##########################################################################
#
# merlin-xmlenc-five
#
# While the main operation is signature (and this is why we have these
# tests here instead of testEnc.sh), these tests check the encryption
# key transport/wrapper algorithms
#
##########################################################################
execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five/encsig-ripemd160-hmac-ripemd160-kw-tripledes" \
    "ripemd160 hmac-ripemd160 kw-tripledes c14n" \
    "hmac des enc-key key-name" \
    "--enabled-reference-uris any --deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --session-key hmac-192 --deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five/encsig-sha256-hmac-sha256-kw-aes128" \
    "sha256 hmac-sha256 kw-aes128 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five/encsig-sha384-hmac-sha384-kw-aes192" \
    "sha384 hmac-sha384 kw-aes192 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:jeb $topfolder/merlin-xmlenc-five/keys/aes/jeb.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five/encsig-sha512-hmac-sha512-kw-aes256" \
    "sha512 hmac-sha512 kw-aes256 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five/encsig-hmac-sha256-rsa-1_5" \
    "sha1 hmac-sha256 rsa-1_5 c14n" \
    "hmac rsa enc-key x509" \
    "--enabled-reference-uris any --lax-key-search $priv_key_option $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret --verification-gmt-time 2005-01-01+10:00:00 $url_map_xml_stylesheet_2005"

if [  "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "merlin-xmlenc-five/encsig-hmac-sha256-rsa-oaep-mgf1p" \
        "sha1 hmac-sha256 rsa-oaep-mgf1p sha1 sha1 c14n" \
        "hmac rsa enc-key x509" \
        "--enabled-reference-uris any --lax-key-search $priv_key_option $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret $url_map_xml_stylesheet_2005"
fi


##########################################################################
#
# merlin-xmlenc-five.modern
#
# While the main operation is signature (and this is why we have these
# tests here instead of testEnc.sh), these tests check the encryption
# key transport/wrapper algorithms
#
##########################################################################
execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-sha256-hmac-sha256-kw-aes256" \
    "sha256 hmac-sha256 kw-aes256 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --session-key hmac-256 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-sha256-hmac-sha256-kw-aes128" \
    "sha256 hmac-sha256 kw-aes128 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --session-key hmac-256 --aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-sha384-hmac-sha384-kw-aes192" \
    "sha384 hmac-sha384 kw-aes192 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --session-key hmac-384 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-sha512-hmac-sha512-kw-aes256" \
    "sha512 hmac-sha512 kw-aes256 c14n" \
    "hmac aes enc-key key-name" \
    "--enabled-reference-uris any --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --session-key hmac-512 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin $url_map_xml_stylesheet_2005"

if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" ] ; then
    execDSigTest $res_success \
        "" \
        "merlin-xmlenc-five.modern/encsig-hmac-sha256-rsa-oaep-sha256" \
        "sha256 hmac-sha256 rsa-oaep-mgf1p sha256 sha256 c14n" \
        "hmac rsa enc-key key-name x509" \
        "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005" \
        "--enabled-reference-uris any --session-key hmac-256 $pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format $url_map_xml_stylesheet_2005" \
        "--enabled-reference-uris any $priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123 $url_map_xml_stylesheet_2005"
fi

#
# DH-ES key agreement (RFC 5114 group 3 keys). The signing key is derived
# from the AgreementMethod, so the originator signs with the first private
# key (plus the second public key) and verification uses the second private
# key (plus the first public key).
#
execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-hmac-sha256-dh" \
    "sha256 hmac-sha256 dh-es concatkdf c14n" \
    "agreement-method dh key-name key-value" \
    "--enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005" \
    "--enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005"

execDSigTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encsig-hmac-sha256-kw-aes256-dh" \
    "sha256 hmac-sha256 kw-aes256 dh-es concatkdf c14n" \
    "agreement-method enc-key dh key-name key-value" \
    "--max-encrypted-key-level 3 --enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005" \
    "--max-encrypted-key-level 3 --session-key hmac-256 --enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005" \
    "--max-encrypted-key-level 3 --enabled-reference-uris any $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format $url_map_xml_stylesheet_2005"


##########################################################################
#
# merlin-exc-c14n-one
#
##########################################################################
execDSigTest $res_success \
    "" \
    "merlin-exc-c14n-one/exc-signature" \
    "exc-c14n sha1 dsa-sha1 exc-c14n-with-comments xpointer" \
    "dsa key-name key-value" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-dsa-1024 $topfolder/keys/dsa/dsa-1024-key.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"


##########################################################################
#
# merlin-c14n-three
#
##########################################################################

# The document contains references with empty (0-length) digest input, so
# the test has to allow empty input. The document contains 27 references
# (more than the default max of 10), so the limit has to be increased.
execDSigTest $res_success \
    "" \
    "merlin-c14n-three/signature" \
    "c14n exc-c14n xpath sha1 dsa-sha1" \
    "dsa key-value x509" \
    "--allow-empty-input --max-references 30"

# same test as above but with the default max number of references=10
# should fail: the document contains 27 references
extra_message="Negative test: default max number of references=10 is not enough, should fail"
execDSigTest $res_fail \
    "" \
    "merlin-c14n-three/signature" \
    "c14n exc-c14n xpath sha1 dsa-sha1" \
    "dsa key-value x509" \
    "--allow-empty-input"


##########################################################################
#
# merlin-c14n-three.modern
#
##########################################################################

#
# The same document as in merlin-c14n-three, but signed with a modern
# algorithm and key from tests/keys: ecdsa-sha256 (prime256v1).
#

# The document contains references with empty (0-length) digest input, so
# the test has to allow empty input. The document contains 27 references
# (more than the default max of 10), so the limit has to be increased.
execDSigTest $res_success \
    "merlin-c14n-three.modern" \
    "signature" \
    "c14n exc-c14n xpath sha256 ecdsa-sha256" \
    "ec key-value key-name" \
    "--allow-empty-input --max-references 30" \
    "--allow-empty-input --max-references 30 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--allow-empty-input --max-references 30"


##########################################################################
#
# merlin-exc-c14n-one.modern
#
##########################################################################

#
# The same document as in merlin-exc-c14n-one, but signed with a modern
# algorithm and key from tests/keys: ecdsa-sha256 (prime256v1).
#

execDSigTest $res_success \
    "merlin-exc-c14n-one.modern" \
    "exc-signature" \
    "exc-c14n exc-c14n-with-comments sha256 ecdsa-sha256 xpointer" \
    "ec key-value key-name" \
    "--dummy-placeholder-to-run-test" \
    "$priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--dummy-placeholder-to-run-test"

##########################################################################
#
# merlin-xpath-filter2-three.modern
#
##########################################################################

#
# The same documents as in merlin-xpath-filter2-three, but signed with
# modern algorithms and keys from tests/keys: ecdsa-sha256 (prime256v1)
# and hmac-sha256.
#

execDSigTest $res_success \
    "merlin-xpath-filter2-three.modern" \
    "sign-xfdl" \
    "enveloped-signature xpath2 sha256 ecdsa-sha256 hmac-sha256 c14n" \
    "ec key-value hmac key-name" \
    "--dummy-placeholder-to-run-test" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

# The document contains references with empty (0-length) digest input, so
# the test has to allow empty input.
execDSigTest $res_success \
    "merlin-xpath-filter2-three.modern" \
    "sign-spec" \
    "enveloped-signature xpath2 sha256 ecdsa-sha256 c14n" \
    "ec key-value key-name" \
    "--allow-empty-input" \
    "--allow-empty-input $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--allow-empty-input"

##########################################################################
#
# merlin-xpath-filter2-three
#
##########################################################################

execDSigTest $res_success \
    "" \
    "merlin-xpath-filter2-three/sign-xfdl" \
    "enveloped-signature xpath2 sha1 dsa-sha1 c14n hmac-sha1" \
    "dsa key-value x509" \
    "--dummy-placeholder-to-run-test"

# The document contains references with empty (0-length) digest input, so
# the test has to allow empty input.
execDSigTest $res_success \
    "" \
    "merlin-xpath-filter2-three/sign-spec" \
    "enveloped-signature xpath2 sha1 dsa-sha1 c14n" \
    "dsa key-value x509" \
    "--allow-empty-input"

# Verify-only re-check of the same document with --optimize-for-memory, so
# the unoptimized (linear) XPath2 filter2 clip node-set path must produce
# the same result as above.
extra_message="Rerun without nodeset performance optimizations"
execDSigTest $res_success \
    "" \
    "merlin-xpath-filter2-three/sign-spec" \
    "enveloped-signature xpath2 sha1 dsa-sha1 c14n" \
    "dsa key-value x509" \
    "--allow-empty-input --optimize-for-memory"

##########################################################################
#
# phaos-xmldsig-three
#
##########################################################################

# The document contains 12 references (more than the default max of 10),
# so the limit has to be increased.
execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-big" \
    "base64 xslt xpath sha1 rsa-sha1 c14n c14n-with-comments xpointer" \
    "rsa x509 key-name raw-x509-cert" \
    "--enabled-reference-uris any --lax-key-search --pubkey-cert-$cert_format certs/rsa-cert.$cert_format --max-references 15 $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-dsa-detached" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509" \
    "--enabled-reference-uris any --trusted-$cert_format certs/dsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-dsa-enveloped" \
    "enveloped-signature sha1 dsa-sha1 c14n" \
    "dsa x509" \
    "--trusted-$cert_format certs/dsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-dsa-enveloping" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509" \
    "--trusted-$cert_format certs/dsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-dsa-manifest" \
    "sha1 dsa-sha1 c14n" \
    "dsa x509 key-value" \
    "--enabled-reference-uris any --trusted-$cert_format certs/dsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-hmac-md5-c14n-enveloping" \
    "md5 hmac-md5 c14n" \
    "hmac" \
    "--lax-key-search --hmackey certs/hmackey.bin"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-hmac-sha1-40-c14n-comments-detached" \
    "c14n-with-comments sha1 hmac-sha1" \
    "hmac" \
    "--enabled-reference-uris any --lax-key-search --hmackey certs/hmackey.bin  $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-hmac-sha1-40-exclusive-c14n-comments-detached" \
    "exc-c14n-with-comments sha1 hmac-sha1" \
    "hmac" \
    "--enabled-reference-uris any --lax-key-search --hmackey certs/hmackey.bin $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-hmac-sha1-exclusive-c14n-comments-detached" \
    "exc-c14n-with-comments sha1 hmac-sha1" \
    "hmac" \
    "--enabled-reference-uris any --lax-key-search --hmackey certs/hmackey.bin  $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-hmac-sha1-exclusive-c14n-enveloped" \
    "enveloped-signature exc-c14n sha1 hmac-sha1" \
    "hmac" \
    "--lax-key-search --hmackey certs/hmackey.bin"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-rsa-detached-b64-transform" \
    "base64 sha1 rsa-sha1 c14n" \
    "rsa x509 key-value" \
    "--enabled-reference-uris any  --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00  $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-rsa-detached-xpath-transform" \
    "xpath sha1 rsa-sha1 c14n c14n-with-comments" \
    "rsa x509 key-value" \
    "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00  $url_map_rfc3161"


execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-rsa-detached-xslt-transform" \
    "xslt sha1 rsa-sha1 c14n" \
    "rsa x509 key-value" \
    "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00  $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three" \
    "signature-rsa-manifest" \
    "sha1 rsa-sha1 c14n" \
    "rsa x509 key-value" \
    "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

if [ "z$xmlsec_feature_md5_certs" = "zyes" ] ; then
    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-detached" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00  $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-detached-xslt-transform-retrieval-method" \
        "xslt sha1 rsa-sha1 c14n" \
        "rsa x509 raw-x509-cert retrieval-method" \
        "--enabled-reference-uris any --enabled-retrieval-method-uris local --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00  $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-enveloped" \
        "enveloped-signature sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-enveloping" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-manifest-x509-data-cert-chain" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-manifest-x509-data-cert" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-manifest-x509-data-issuer-serial" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --untrusted-$cert_format certs/rsa-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-manifest-x509-data-ski" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --untrusted-$cert_format certs/rsa-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-manifest-x509-data-subject-name" \
        "sha1 rsa-sha1 c14n" \
        "rsa x509" \
        "--enabled-reference-uris any --trusted-$cert_format certs/rsa-ca-cert.$cert_format --untrusted-$cert_format certs/rsa-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three" \
        "signature-rsa-xpath-transform-enveloped" \
        "xpath sha1 rsa-sha1 c14n" \
        "rsa x509 key-value" \
        "--trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00"
fi

extra_message="Negative test: bad retrieval method"
execDSigTest $res_fail \
    "phaos-xmldsig-three" \
    "signature-rsa-detached-xslt-transform-bad-retrieval-method" \
    "sha1 rsa-sha1 c14n enveloped-signature" \
    "rsa x509 key-value raw-x509-cert retrieval-method" \
    "--trusted-$cert_format certs/rsa-ca-cert.$cert_format $url_map_rfc3161"

extra_message="Negative test: bad digest"
execDSigTest $res_fail \
    "phaos-xmldsig-three" \
    "signature-rsa-enveloped-bad-digest-val" \
    "enveloped-signature sha1 rsa-sha1 c14n" \
    "rsa x509" \
    "--trusted-$cert_format certs/rsa-ca-cert.$cert_format"

extra_message="Negative test: bad sig"
execDSigTest $res_fail \
    "phaos-xmldsig-three" \
    "signature-rsa-enveloped-bad-sig" \
    "enveloped-signature sha1 rsa-sha1 c14n md5" \
    "rsa x509" \
    "--trusted-$cert_format certs/rsa-ca-cert.$cert_format"

# this should fail because the signing cert is revoked by the CRL
# embedded in the KeyInfo
extra_message="Negative test: CRL present"
execDSigTest $res_fail \
    "phaos-xmldsig-three" \
    "signature-rsa-manifest-x509-data-crl" \
    "sha1 rsa-sha1 c14n" \
    "rsa x509" \
    "--trusted-$cert_format certs/rsa-ca-cert.$cert_format --verification-gmt-time 2009-01-01+10:00:00 --enabled-reference-uris any $url_map_rfc3161"


##########################################################################
#
# phaos-xmldsig-three.modern
#
##########################################################################

#
# The same documents as in phaos-xmldsig-three, but signed with modern
# algorithms and keys from tests/keys: rsa-sha256 (rsa-2048),
# ecdsa-sha256 (prime256v1) and hmac-sha256 (test-hmac-sha1.bin).
#

# The document contains 12 references (more than the default max of 10),
# so the limit has to be increased.
execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-big" \
    "base64 xslt xpath sha256 rsa-sha256 c14n c14n-with-comments xpointer" \
    "rsa x509 key-name raw-x509-cert" \
    "--lax-key-search --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --enabled-reference-uris any --max-references 15 $url_map_rfc3161" \
    "--lax-key-search --max-references 15 $priv_key_option $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --enabled-reference-uris any --max-references 15 $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-ecdsa-detached" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-ec-prime256v1-phaos $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-ecdsa-enveloped" \
    "enveloped-signature sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1-phaos $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-ecdsa-enveloping" \
    "sha256 ecdsa-sha256 c14n" \
    "ec x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-ec-prime256v1-phaos $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-ecdsa-manifest" \
    "sha256 ecdsa-sha256 c14n" \
    "key-value ec key-name" \
    "--enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-ec-prime256v1-phaos $topfolder/keys/ec/ec-prime256v1-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-c14n-enveloping" \
    "sha256 hmac-sha256 c14n" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-40-c14n-comments-detached" \
    "c14n-with-comments sha256 hmac-sha256" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-40-exclusive-c14n-comments-detached" \
    "exc-c14n-with-comments sha256 hmac-sha256" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-exclusive-c14n-comments-detached" \
    "exc-c14n-with-comments sha256 hmac-sha256" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161"

extra_message="Negative test: detached signature should fail for low uri read bytes limit"
execDSigTest $res_fail \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-exclusive-c14n-comments-detached" \
    "exc-c14n-with-comments sha256 hmac-sha256" \
    "hmac" \
    "--uri-read-bytes-limit 100 --lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-hmac-sha256-exclusive-c14n-enveloped" \
    "enveloped-signature exc-c14n sha256 hmac-sha256" \
    "hmac" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--lax-key-search --hmackey $topfolder/keys/hmac/test-hmac-sha1.bin"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached-b64-transform" \
    "base64 sha256 rsa-sha256 c14n" \
    "key-value rsa key-name" \
    "--enabled-reference-uris any" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any" \
    "--enabled-reference-uris any"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached-xpath-transform" \
    "xpath sha256 rsa-sha256 c14n c14n-with-comments" \
    "key-value rsa key-name" \
    "--enabled-reference-uris any" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any" \
    "--enabled-reference-uris any"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached-xslt-transform" \
    "xslt sha256 rsa-sha256 c14n" \
    "key-value rsa key-name" \
    "--enabled-reference-uris any" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any" \
    "--enabled-reference-uris any"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-manifest" \
    "sha256 rsa-sha256 c14n" \
    "key-value rsa key-name" \
    "--enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached-xslt-transform-retrieval-method" \
    "xslt sha256 rsa-sha256 c14n" \
    "retrieval-method raw-x509-cert x509 key-name" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-retrieval-method-uris local --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-retrieval-method-uris local --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-enveloped" \
    "enveloped-signature sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-enveloping" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-manifest-x509-data-cert" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-manifest-x509-data-cert-chain" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-manifest-x509-data-crl" \
    "sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

# these tests require the key to be found by X509 data in the keys store
if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execDSigTest $res_success \
        "phaos-xmldsig-three.modern" \
        "signature-rsa-manifest-x509-data-issuer-serial" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
        "$priv_key_option $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three.modern" \
        "signature-rsa-manifest-x509-data-ski" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
        "$priv_key_option $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"

    execDSigTest $res_success \
        "phaos-xmldsig-three.modern" \
        "signature-rsa-manifest-x509-data-subject-name" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161" \
        "$priv_key_option $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123 --enabled-reference-uris any $url_map_rfc3161" \
        "--untrusted-$cert_format $topfolder/keys/rsa/rsa-2048-cert.$cert_format --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-reference-uris any $url_map_rfc3161"
fi

execDSigTest $res_success \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-xpath-transform-enveloped" \
    "xpath sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048-phaos $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: bad retrieval method"
execDSigTest $res_fail \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-detached-xslt-transform-bad-retrieval-method" \
    "sha256 rsa-sha256 c14n enveloped-signature" \
    "retrieval-method raw-x509-cert x509 key-name" \
    "--untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-retrieval-method-uris local"

extra_message="Negative test: bad digest"
execDSigTest $res_fail \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-enveloped-bad-digest-val" \
    "enveloped-signature sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: bad sig"
execDSigTest $res_fail \
    "phaos-xmldsig-three.modern" \
    "signature-rsa-enveloped-bad-sig" \
    "enveloped-signature sha256 rsa-sha256 c14n" \
    "rsa x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

if [ "z$xmlsec_feature_crl_load" = "zyes" ] ; then
    # this should fail because there is a CRL for the cert used for signing
    extra_message="Negative test: CRL present"
    execDSigTest $res_fail \
        "phaos-xmldsig-three.modern" \
        "signature-rsa-manifest-x509-data-crl" \
        "sha256 rsa-sha256 c14n" \
        "rsa x509 key-name" \
        "--verification-gmt-time 2026-04-01+00:00:00 --untrusted-$cert_format $topfolder/keys/ca2cert.$cert_format --trusted-$cert_format $topfolder/keys/cacert.$cert_format --crl-$cert_format $topfolder/keys/rsa/rsa-2048-cert-revoked-crl.$cert_format --enabled-reference-uris any $url_map_rfc3161"
fi


##########################################################################
#
# Empty (0-length) input for digest and signature transforms
#
##########################################################################

# The Reference in this document uses an XPath transform that matches no
# nodes, so the digest transform receives no input data at all. Without
# the --allow-empty-input option, verification (and signing) of such a
# document must fail with an error.
extra_message="Negative test: empty (0-length) input for the digest transform is not allowed by default, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-empty-input-sha256-rsa-sha256" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "$pub_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format"

# The same document can be signed and verified successfully when the
# --allow-empty-input option is used.
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-empty-input-sha256-rsa-sha256" \
    "sha256 rsa-sha256 c14n enveloped-signature xpath" \
    "rsa key-name" \
    "--allow-empty-input $pub_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format" \
    "--allow-empty-input $priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--allow-empty-input $pub_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format"


##########################################################################
##########################################################################
##########################################################################
echo "--------- These tests CAN FAIL (extra OS config required) ----------"
execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-gost2001" \
    "enveloped-signature gostr34102001-gostr3411 c14n gostr3411 xpath" \
    "gost2001 x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option $topfolder/keys/gost/gost-2001-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

extra_message="Negative test: gostr34102001-gostr3411 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-gost2001" \
    "enveloped-signature gostr34102001-gostr3411 c14n gostr3411 xpath" \
    "gost2001 x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms enveloped-signature,c14n,gostr3411,xpath"
extra_message="Negative test: gostr3411 is disabled, should fail"
execDSigTest $res_fail \
    "" \
    "aleksey-xmldsig-01/enveloped-gost2001" \
    "enveloped-signature gostr34102001-gostr3411 c14n gostr3411 xpath" \
    "gost2001 x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format --enabled-transforms enveloped-signature,gostr34102001-gostr3411,c14n,xpath"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-gost2012-256" \
    "enveloped-signature gostr34112012-256 gostr34102012-gostr34112012-256 c14n xpath" \
    "gostr34102012-256 x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option $topfolder/keys/gost/gost-2012-256-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"

execDSigTest $res_success \
    "" \
    "aleksey-xmldsig-01/enveloped-gost2012-512" \
    "enveloped-signature gostr34112012-512 gostr34102012-gostr34112012-512 c14n xpath" \
    "gostr34102012-512 x509 key-name" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format" \
    "$priv_key_option $topfolder/keys/gost/gost-2012-512-key$priv_key_suffix.$priv_key_format --pwd secret123" \
    "--trusted-$cert_format $topfolder/keys/cacert.$cert_format"


##########################################################################
##########################################################################
##########################################################################
echo "--- testDSig finished" >> $logfile
echo "--- testDSig finished"
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- detailed log is written to $logfile"
fi
