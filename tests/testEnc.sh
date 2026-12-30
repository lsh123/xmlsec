#!/bin/sh
#
# This script needs to be called from the testrun.sh script
#


# ensure this script is called from the testrun.sh script
if [ -z "$xmlsec_app" -o -z "$xmlsec_params" ]; then
    echo "This script needs to be called from the testrun.sh script"
    exit 1
fi

##########################################################################
##########################################################################
##########################################################################
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- testEnc started for xmlsec-$crypto library ($timestamp)"
fi
echo "--- LD_LIBRARY_PATH=$LD_LIBRARY_PATH"
echo "--- LTDL_LIBRARY_PATH=$LTDL_LIBRARY_PATH"
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- log file is $logfile"
fi
echo "--- testEnc started for xmlsec-$crypto library ($timestamp)" >> $logfile
echo "--- LD_LIBRARY_PATH=$LD_LIBRARY_PATH" >> $logfile
echo "--- LTDL_LIBRARY_PATH=$LTDL_LIBRARY_PATH" >> $logfile


##########################################################################
##########################################################################
##########################################################################
#
# Enc test function
#
execEncTest() {
    expected_res="$1"
    folder="$2"
    filename="$3"
    req_transforms="$4"
    req_key_data="$5"
    params1="$6"
    params2="$7"
    params3="$8"
    outputTransform="$9"
    failures=0

    if [ -n "$XMLSEC_TEST_NAME" -a "$XMLSEC_TEST_NAME" != "$filename" ]; then
        return
    fi

    # prepare
    setupTest

    # set crypto config
    crypto_config="$default_crypto_config"

    # check params
    if [ "z$expected_res" != "z$res_success" -a "z$expected_res" != "z$res_fail" ] ; then
        echo " Bad parameter: expected_res=$expected_res"
        tearDownTest
        return
    fi

    # starting test
    if [ -n "$folder" ] ; then
        cd $topfolder/$folder
        full_file=$filename
        echo "Test: $folder/$filename $extra_message"
        echo "Test: $folder/$filename in folder " `pwd` " $extra_message -- $expected_res" > $curlogfile
    else
        full_file=$topfolder/$filename
        echo "Test: $filename $extra_message"
        echo "Test: $filename $extra_message -- $expected_res" > $curlogfile
    fi
    extra_message=""

    # check transforms
    if [ -n "$req_transforms" ] ; then
        printf "    Checking required transforms                         "
        echo "$extra_vars $xmlsec_app check-transforms $xmlsec_params --crypto-config $crypto_config $req_transforms" >> $curlogfile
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
    [ -n "$params1" ] && decrypt_existing="true" || decrypt_existing="false"
    [ -n "$params2" ] && encrypt_new="true" || encrypt_new="false"
    [ -n "$params3" ] && decrypt_new="true" || decrypt_new="false"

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
    if [ "$decrypt_existing" = "true" ]; then
        rm -f $tmpfile
        printf "    Decrypt existing document                            "
        echo "$extra_vars $VALGRIND $xmlsec_app decrypt $xmlsec_params --crypto-config $crypto_config $params1 --output $tmpfile $full_file.xml" >>  $curlogfile
        $VALGRIND $xmlsec_app decrypt $xmlsec_params --crypto-config $crypto_config $params1 --output $tmpfile $full_file.xml >> $curlogfile  2>> $curlogfile
        res=$?
        echo "=== TEST RESULT: $res; expected: $expected_res" >> $curlogfile
        if [ $res -eq 0 -a "$expected_res" = "$res_success" ]; then
            if [ "z$outputTransform" != "z" ] ; then
                cat $tmpfile | $outputTransform > $tmpfile.2
                mv $tmpfile.2 $tmpfile
            fi
            diff $diff_param $full_file.data $tmpfile >> $curlogfile 2>> $curlogfile
            printRes $expected_res $?
        else
            printRes $expected_res $res
        fi
        if [ $? -ne 0 ]; then
            xml_verification_failed="yes"
            failures=`expr $failures + 1`
        fi
    fi

    if [ "$encrypt_new" = "true" -a -z "$PERF_TEST" ] ; then
        rm -f $tmpfile
        printf "    Encrypt document                                     "
        echo "$extra_vars $VALGRIND $xmlsec_app encrypt $xmlsec_params --crypto-config $crypto_config $params2 --output $tmpfile $full_file.tmpl" >>  $curlogfile
        $VALGRIND $xmlsec_app encrypt $xmlsec_params --crypto-config $crypto_config $params2 --output $tmpfile $full_file.tmpl >> $curlogfile 2>> $curlogfile
        printRes $res_success $?
        if [ $? -ne 0 ]; then
            failures=`expr $failures + 1`
        fi
    fi

    # update existing enc document if decryption failed
    if [ "$encrypt_new" = "true" -a -z "$PERF_TEST" -a "z$XMLSEC_TEST_UPDATE_XML_ON_FAILURE" = "zyes" -a "z$xml_verification_failed" = "zyes" -a "z$expected_res" = "z$res_success" ] ; then
        printf "    Update existing enc document                         "
        echo "cp $tmpfile $full_file.xml" >> $curlogfile 2>> $curlogfile
        cp $tmpfile $full_file.xml
        printRes $res_success $?
        if [ $? -ne  0 ]; then
            failures=`expr $failures + 1`
        fi
    fi

    if [ "$decrypt_new" = "true" -a -z "$PERF_TEST" ] ; then
        rm -f $tmpfile.2
        printf "    Decrypt new document                                 "
        echo "$extra_vars $VALGRIND $xmlsec_app decrypt $xmlsec_params --crypto-config $crypto_config $params3 --output $tmpfile.2 $tmpfile" >>  $curlogfile
        $VALGRIND $xmlsec_app decrypt $xmlsec_params --crypto-config $crypto_config $params3 --output $tmpfile.2 $tmpfile >> $curlogfile 2>> $curlogfile
        res=$?
        if [ $res -eq 0 ]; then
            if [ "z$outputTransform" != "z" ] ; then
                cat $tmpfile.2 | $outputTransform > $tmpfile
                mv $tmpfile $tmpfile.2
            fi
            diff $diff_param $full_file.data $tmpfile.2 >> $curlogfile 2>> $curlogfile
            printRes $res_success $?
        else
            printRes $res_success $res
        fi
        if [ $? -ne 0 ]; then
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


execEncPrintXmlDebugTest() {
    folder="$1"
    filename="$2"
    req_transforms="$3"
    req_key_data="$4"
    params1="$5"
    crypto_config="$6"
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
        echo "Test: $folder/$test_name $extra_message"
        echo "Test: $folder/$test_name in folder " `pwd` " $extra_message -- $res_success" > $curlogfile
    else
        full_file=$topfolder/$filename
        echo "Test: $test_name $extra_message"
        echo "Test: $test_name $extra_message -- $res_success" > $curlogfile
    fi
    extra_message=""

    # check transforms
    if [ -n "$req_transforms" ] ; then
        printf "    Checking required transforms                         "
        echo "$extra_vars $xmlsec_app check-transforms $xmlsec_params --crypto-config $crypto_config $req_transforms" >> $curlogfile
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
    [ -n "$params1" ] && decrypt_existing="true" || decrypt_existing="false"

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
    rm -f $tmpfile $tmpfile.3
    if [ "$decrypt_existing" = "true" ] ; then
        printf "    Decrypt with --print-xml-debug                       "
        echo "$extra_vars $VALGRIND $xmlsec_app decrypt $xmlsec_params --print-xml-debug --crypto-config $crypto_config $params1 --output $tmpfile $full_file.xml > $tmpfile.3" >> $curlogfile
        $VALGRIND $xmlsec_app decrypt $xmlsec_params --print-xml-debug --crypto-config $crypto_config $params1 --output $tmpfile $full_file.xml > $tmpfile.3 2>> $curlogfile
        res=$?

        printRes $res_success $res
        if [ $res -ne 0 ]; then
            cat $curlogfile >> $logfile
            cat $curlogfile >> $failedlogfile
            tearDownTest
            return
        fi
    fi

    # check xmllint availability for --print-xml-debug test
    if command -v xmllint >/dev/null 2>&1 ; then
        printf "    Verify --print-xml-debug output with xmllint         "
        echo "xmllint --noout $tmpfile.3" >> $curlogfile
        xmllint --noout $tmpfile.3 >> $curlogfile 2>> $curlogfile

        res=$?

        printCheckStatus $res
        if [ $res -ne 0 ]; then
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
# xmlenc11-interop-2012:
# https://www.w3.org/TR/2012/NOTE-xmlenc-core1-interop-20121113/
#
##########################################################################

# AES GCM
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/xenc11-example-AES128-GCM" \
    "aes128-gcm" \
    "key-name" \
    "--lax-key-search --aeskey $topfolder/xmlenc11-interop-2012/xenc11-example-AES128-GCM.key" \
    "--aeskey:TestKeyName_GCM $topfolder/xmlenc11-interop-2012/xenc11-example-AES128-GCM.key --binary-data $topfolder/xmlenc11-interop-2012/xenc11-example-AES128-GCM.data" \
    "--aeskey:TestKeyName_GCM $topfolder/xmlenc11-interop-2012/xenc11-example-AES128-GCM.key"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012/cipherText__RSA-2048__aes128-gcm__rsa-oaep-mgf1p" \
        "aes128-gcm rsa-oaep-mgf1p sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestRsa2048Key $topfolder/xmlenc11-interop-2012/RSA-2048_SHA256WithRSA.$priv_key_format --pwd passwd" \
        "$priv_key_option:TestRsa2048Key $topfolder/xmlenc11-interop-2012/RSA-2048_SHA256WithRSA.$priv_key_format --pwd passwd --session-key aes-128 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__RSA-2048__aes128-gcm__rsa-oaep-mgf1p.data" \
        "$priv_key_option:TestRsa2048Key $topfolder/xmlenc11-interop-2012/RSA-2048_SHA256WithRSA.$priv_key_format --pwd passwd"

    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012/cipherText__RSA-3072__aes192-gcm__rsa-oaep-mgf1p__Sha256" \
        "aes192-gcm rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd --session-key aes-192 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__RSA-3072__aes192-gcm__rsa-oaep-mgf1p__Sha256.data" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd"

    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012/cipherText__RSA-3072__aes256-gcm__rsa-oaep__Sha384-MGF_Sha1" \
        "aes256-gcm sha384 sha1 rsa-oaep-enc11" \
        "enc-key key-name x509" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd --session-key aes-256 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__RSA-3072__aes256-gcm__rsa-oaep__Sha384-MGF_Sha1.data" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-3072_SHA256WithRSA.$priv_key_format --pwd passwd"

    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012/cipherText__RSA-4096__aes256-gcm__rsa-oaep__Sha512-MGF_Sha1_PSource" \
        "aes256-gcm sha512 sha1 rsa-oaep-enc11" \
        "enc-key key-name x509" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-4096_SHA256WithRSA.$priv_key_format --pwd passwd" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-4096_SHA256WithRSA.$priv_key_format --pwd passwd --session-key aes-256 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__RSA-4096__aes256-gcm__rsa-oaep__Sha512-MGF_Sha1_PSource.data" \
        "$priv_key_option:TestRsa3072Key $topfolder/xmlenc11-interop-2012/RSA-4096_SHA256WithRSA.$priv_key_format --pwd passwd"
fi

# ConcatCDF
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/dkey-example-ConcatKDF-crypto" \
    "aes256-cbc concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key:Secret1 $topfolder/xmlenc11-interop-2012/dkey-concatkdf.bin" \
    "--concatkdf-key:dkey $topfolder/xmlenc11-interop-2012/dkey-concatkdf.bin --binary $topfolder/xmlenc11-interop-2012/dkey-example-ConcatKDF-crypto.data" \
    "--concatkdf-key:dkey $topfolder/xmlenc11-interop-2012/dkey-concatkdf.bin"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/dkey3-example-ConcatKDF-crypto" \
    "aes256-cbc concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key $topfolder/xmlenc11-interop-2012/dkey3-concatkdf.bin" \
    "--concatkdf-key:dkey3 $topfolder/xmlenc11-interop-2012/dkey3-concatkdf.bin --binary $topfolder/xmlenc11-interop-2012/dkey3-example-ConcatKDF-crypto.data" \
    "--concatkdf-key:dkey3 $topfolder/xmlenc11-interop-2012/dkey3-concatkdf.bin"

# PBKDF2
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/dkey-example-PBKDF2-crypto" \
    "aes256-cbc pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey-pbkdf2.bin" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey-pbkdf2.bin --binary $topfolder/xmlenc11-interop-2012/dkey-example-PBKDF2-crypto.data" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey-pbkdf2.bin"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/dkey3-example-PBKDF2-crypto" \
    "aes256-cbc pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey3-pbkdf2.bin" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey3-pbkdf2.bin --binary $topfolder/xmlenc11-interop-2012/dkey3-example-PBKDF2-crypto.data" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/xmlenc11-interop-2012/dkey3-pbkdf2.bin"

# ConcatKDF + SHA-256 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_concatkdf_sha256_aes256gcm" \
    "aes256-gcm concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key:concatkdf-ikm $topfolder/aleksey-xmlenc-01/concatkdf-ikm.bin" \
    "--concatkdf-key:concatkdf-ikm $topfolder/aleksey-xmlenc-01/concatkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_concatkdf_sha256_aes256gcm.data" \
    "--concatkdf-key:concatkdf-ikm $topfolder/aleksey-xmlenc-01/concatkdf-ikm.bin"

# the KDF DigestMethod (sha256) is omitted from the explicit
# --enabled-transforms list, so the decryption must fail with a
# "transform is disabled" error: the KDF DigestMethod/PRF algorithms are
# checked against the enabled transforms list
extra_message="Negative test: sha256 is not enabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_concatkdf_sha256_aes256gcm" \
    "aes256-gcm concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key:concatkdf-ikm $topfolder/aleksey-xmlenc-01/concatkdf-ikm.bin --enabled-transforms aes256-gcm,concatkdf"

# PBKDF2 + HMAC-SHA1 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha1_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha1" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_pbkdf2_hmac_sha1_aes256gcm.data" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin"

# PBKDF2 + HMAC-SHA224 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha224_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha224" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_pbkdf2_hmac_sha224_aes256gcm.data" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin"

# PBKDF2 + HMAC-SHA256 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha256_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_pbkdf2_hmac_sha256_aes256gcm.data" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin"

# the KDF PRF (hmac-sha256) is omitted from the explicit
# --enabled-transforms list, so the decryption must fail with a
# "transform is disabled" error: the KDF DigestMethod/PRF algorithms are
# checked against the enabled transforms list
extra_message="Negative test: hmac-sha256 is not enabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha256_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --enabled-transforms aes256-gcm,pbkdf2"

# PBKDF2 + HMAC-SHA384 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha384_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha384" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_pbkdf2_hmac_sha384_aes256gcm.data" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin"

# PBKDF2 + HMAC-SHA512 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_pbkdf2_hmac_sha512_aes256gcm" \
    "aes256-gcm pbkdf2 hmac-sha512" \
    "derived-key" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_pbkdf2_hmac_sha512_aes256gcm.data" \
    "--pbkdf2-key:pbkdf2-ikm $topfolder/aleksey-xmlenc-01/pbkdf2-ikm.bin"

# HKDF + HMAC-SHA1 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha1_aes256gcm" \
    "aes256-gcm hkdf hmac-sha1" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_hmac_sha1_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# HKDF + HMAC-SHA224 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha224_aes256gcm" \
    "aes256-gcm hkdf hmac-sha224" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_hmac_sha224_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# HKDF + HMAC-SHA256 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha256_aes256gcm" \
    "aes256-gcm hkdf hmac-sha256" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_hmac_sha256_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# HKDF + HMAC-SHA384 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha384_aes256gcm" \
    "aes256-gcm hkdf hmac-sha384" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_hmac_sha384_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# HKDF + HMAC-SHA512 + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha512_aes256gcm" \
    "aes256-gcm hkdf hmac-sha512" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_hmac_sha512_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# HKDF + PRF only (no Salt, no Info, no KeyLength) + AES-256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_prf_only_aes256gcm" \
    "aes256-gcm hkdf hmac-sha256" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --binary $topfolder/aleksey-xmlenc-01/enc_hkdf_prf_only_aes256gcm.data" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin"

# the KDF PRF (hmac-sha256) is omitted from the explicit
# --enabled-transforms list, so the decryption must fail with a
# "transform is disabled" error: the KDF DigestMethod/PRF algorithms are
# checked against the enabled transforms list
extra_message="Negative test: hmac-sha256 is not enabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_hkdf_hmac_sha256_aes256gcm" \
    "aes256-gcm hkdf hmac-sha256" \
    "derived-key" \
    "--hkdf-key:hkdf-ikm $topfolder/aleksey-xmlenc-01/hkdf-ikm.bin --enabled-transforms aes256-gcm,hkdf"


# ECDH-ES
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/cipherText__EC-P256__aes128-gcm__kw-aes128__ECDH-ES__ConcatKDF" \
    "aes128-gcm kw-aes128 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $ec_interop_priv_key_option:EC-P256 $topfolder/xmlenc11-interop-2012/EC-P256_SHA256WithECDSA-orig.$ec_interop_priv_key_format --pwd passwd" \
    "--max-encrypted-key-level 3 --session-key aes-128 $ec_interop_priv_key_option:EC-P256 $topfolder/xmlenc11-interop-2012/EC-P256_SHA256WithECDSA.$ec_interop_priv_key_format $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format --pwd secret123 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__EC-P256__aes128-gcm__kw-aes128__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format  --pwd secret123"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/cipherText__EC-P384__aes192-gcm__kw-aes192__ECDH-ES__ConcatKDF" \
    "aes192-gcm kw-aes192 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $ec_interop_priv_key_option:EC-P384 $topfolder/xmlenc11-interop-2012/EC-P384_SHA256WithECDSA-orig.$ec_interop_priv_key_format --pwd passwd" \
    "--max-encrypted-key-level 3 --session-key aes-192 $ec_interop_priv_key_option:EC-P384 $topfolder/xmlenc11-interop-2012/EC-P384_SHA256WithECDSA.$ec_interop_priv_key_format $pub_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-pubkey.$pub_key_format --pwd secret123 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__EC-P384__aes192-gcm__kw-aes192__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format  --pwd secret123"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/cipherText__EC-P521__aes256-gcm__kw-aes256__ECDH-ES__ConcatKDF" \
    "aes256-gcm kw-aes256 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $ec_interop_priv_key_option:EC-P521 $topfolder/xmlenc11-interop-2012/EC-P521_SHA256WithECDSA-orig.$ec_interop_priv_key_format --pwd passwd" \
    "--max-encrypted-key-level 3 --session-key aes-256 $ec_interop_priv_key_option:EC-P521 $topfolder/xmlenc11-interop-2012/EC-P521_SHA256WithECDSA.$ec_interop_priv_key_format $pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format --pwd secret123 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__EC-P521__aes256-gcm__kw-aes256__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format  --pwd secret123"

# DH-ES
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012/cipherText__DH-1024__aes128-gcm__kw-aes128__dh-es__ConcatKDF" \
    "aes128-gcm kw-aes128 concatkdf dh-es sha256" \
    "agreement-method enc-key dh key-name key-value" \
    "--max-encrypted-key-level 3 $dh_interop_priv_key_option:DH-1024 $topfolder/xmlenc11-interop-2012/DH-1024_SHA256WithDSA.$dh_interop_priv_key_format --pwd passwd" \
    "--max-encrypted-key-level 3 --session-key aes-128 --privkey-der:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.der --pubkey-der:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.der --pwd secret123 --xml-data $topfolder/xmlenc11-interop-2012/cipherText__DH-1024__aes128-gcm__kw-aes128__dh-es__ConcatKDF.data" \
    "--max-encrypted-key-level 3 --privkey-der:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.der --pwd secret123"



##########################################################################
#
# xmlenc11-interop-2012.modern
#
##########################################################################

#
# The same vectors as in xmlenc11-interop-2012, but using modern keys and
# certificates from tests/keys.  The deprecated sha1 DigestMethod in the
# RSA-OAEP vectors was replaced with sha256 and the 1024-bit DH keys were
# replaced with 2048-bit RFC 5114 group 3 keys.  Every test has a .tmpl
# and a pre-encrypted .xml file.
#

# AES GCM
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/xenc11-example-AES128-GCM" \
    "aes128-gcm" \
    "key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/xmlenc11-interop-2012.modern/xenc11-example-AES128-GCM.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

# RSA-OAEP + AES GCM (SHA-256 digest, MGF1-SHA1)
if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012.modern/cipherText__RSA-2048__aes128-gcm__rsa-oaep-mgf1p__Sha256" \
        "aes128-gcm rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-128 --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__RSA-2048__aes128-gcm__rsa-oaep-mgf1p__Sha256.data" \
        "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012.modern/cipherText__RSA-4096__aes192-gcm__rsa-oaep-mgf1p__Sha256" \
        "aes192-gcm rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-192 --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__RSA-4096__aes192-gcm__rsa-oaep-mgf1p__Sha256.data" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

# RSA-OAEP + AES GCM (SHA-384 digest, MGF1-SHA1)
if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_sha384" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012.modern/cipherText__RSA-2048__aes256-gcm__rsa-oaep__Sha384-MGF_Sha1" \
        "aes256-gcm rsa-oaep-enc11 sha384 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__RSA-2048__aes256-gcm__rsa-oaep__Sha384-MGF_Sha1.data" \
        "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123"
fi

# RSA-OAEP + AES GCM (SHA-512 digest, MGF1-SHA1, PSource)
if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_sha512" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "xmlenc11-interop-2012.modern/cipherText__RSA-4096__aes256-gcm__rsa-oaep__Sha512-MGF_Sha1_PSource" \
        "aes256-gcm rsa-oaep-enc11 sha512 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__RSA-4096__aes256-gcm__rsa-oaep__Sha512-MGF_Sha1_PSource.data" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

# ConcatKDF
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/dkey-example-ConcatKDF-crypto" \
    "aes256-cbc concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key:dkey $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--concatkdf-key:dkey $topfolder/keys/hmac/test-hmac-sha1.bin --binary-data $topfolder/xmlenc11-interop-2012.modern/dkey-example-ConcatKDF-crypto.data" \
    "--concatkdf-key:dkey $topfolder/keys/hmac/test-hmac-sha1.bin"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/dkey3-example-ConcatKDF-crypto" \
    "aes256-cbc concatkdf sha256" \
    "derived-key" \
    "--concatkdf-key:dkey3 $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--concatkdf-key:dkey3 $topfolder/keys/hmac/test-hmac-sha1.bin --binary-data $topfolder/xmlenc11-interop-2012.modern/dkey3-example-ConcatKDF-crypto.data" \
    "--concatkdf-key:dkey3 $topfolder/keys/hmac/test-hmac-sha1.bin"

# PBKDF2
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/dkey-example-PBKDF2-crypto" \
    "aes256-cbc pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin --binary-data $topfolder/xmlenc11-interop-2012.modern/dkey-example-PBKDF2-crypto.data" \
    "--pbkdf2-key:dkey-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/dkey3-example-PBKDF2-crypto" \
    "aes256-cbc pbkdf2 hmac-sha256" \
    "derived-key" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin --binary-data $topfolder/xmlenc11-interop-2012.modern/dkey3-example-PBKDF2-crypto.data" \
    "--pbkdf2-key:dkey3-pbkdf2 $topfolder/keys/hmac/test-hmac-sha1.bin"

# ECDH-ES
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/cipherText__EC-P256__aes128-gcm__kw-aes128__ECDH-ES__ConcatKDF" \
    "aes128-gcm kw-aes128 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime256v1-second $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $priv_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime256v1-second $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__EC-P256__aes128-gcm__kw-aes128__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime256v1-second $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime256v1 $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/cipherText__EC-P384__aes192-gcm__kw-aes192__ECDH-ES__ConcatKDF" \
    "aes192-gcm kw-aes192 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime384v1-second $topfolder/keys/ec/ec-prime384v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-192 $priv_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime384v1-second $topfolder/keys/ec/ec-prime384v1-second-pubkey.$pub_key_format --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__EC-P384__aes192-gcm__kw-aes192__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime384v1-second $topfolder/keys/ec/ec-prime384v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime384v1 $topfolder/keys/ec/ec-prime384v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/cipherText__EC-P521__aes256-gcm__kw-aes256__ECDH-ES__ConcatKDF" \
    "aes256-gcm kw-aes256 concatkdf ecdh-es sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime521v1-second $topfolder/keys/ec/ec-prime521v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime521v1-second $topfolder/keys/ec/ec-prime521v1-second-pubkey.$pub_key_format --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__EC-P521__aes256-gcm__kw-aes256__ECDH-ES__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $priv_key_option:TestKeyName-ec-prime521v1-second $topfolder/keys/ec/ec-prime521v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:TestKeyName-ec-prime521v1 $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"

# DH-ES
execEncTest $res_success \
    "" \
    "xmlenc11-interop-2012.modern/cipherText__DH-2048__aes128-gcm__kw-aes128__dh-es__ConcatKDF" \
    "aes128-gcm kw-aes128 concatkdf dh-es sha256" \
    "agreement-method enc-key dh key-name key-value" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/xmlenc11-interop-2012.modern/cipherText__DH-2048__aes128-gcm__kw-aes128__dh-es__ConcatKDF.data" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format"



##########################################################################
#
# aleksey-xmlenc-01
#
#########################################################################

# ECDH + ConcatKDF + SHA1
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha1_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha1 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha1_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + ConcatKDF + SHA2
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha224_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha224 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha224_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# same test as above but with max encrypted key level=1 should fail
extra_message="Negative test: max encrypted key level=1 is not enough"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 1 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"


execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha384_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha384 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha512_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha512 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + ConcatKDF + SHA512: optional leading KA-Nonce must be accepted (xmlenc-core1 AgreementMethodType).
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha512_kw_aes256_aes128gcm_kanonce" \
    "kw-aes256 ecdh-es concatkdf sha512 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha512_kw_aes256_aes128gcm_kanonce.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + ConcatKDF + SHA3
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_224_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha3-224 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_224_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_256_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha3-256 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_384_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha3-384 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_512_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es concatkdf sha3-512 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_concatkdf_sha3_512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH-P384 + ConcatKDF + SHA384 + KW-AES192 + AES192-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p384_concatkdf_sha384_kw_aes192_aes192gcm" \
    "aes192-gcm kw-aes192 ecdh-es concatkdf sha384" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime384v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime384v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-192 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime384v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime384v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p384_concatkdf_sha384_kw_aes192_aes192gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime384v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime384v1-pubkey.$pub_key_format"

# ECDH-P521 + ConcatKDF + SHA512 + KW-AES256 + AES256-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p521_concatkdf_sha512_kw_aes256_aes256gcm" \
    "aes256-gcm kw-aes256 ecdh-es concatkdf sha512" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime521v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime521v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime521v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p521_concatkdf_sha512_kw_aes256_aes256gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime521v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime521v1-pubkey.$pub_key_format"

# DH-ES + ConcatKDF + SHA256 + KW-AES128 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_dh_concatkdf_sha256_kw_aes128_aes128gcm" \
    "aes128-gcm kw-aes128 concatkdf dh-es sha256" \
    "agreement-method enc-key dh key-name key-value" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_dh_concatkdf_sha256_kw_aes128_aes128gcm.data" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format"

# ECDH + PBKDF2+SHA1
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha1_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es pbkdf2 hmac-sha1 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha1_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + PBKDF2+SHA2
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha224_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es pbkdf2 hmac-sha224 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha224_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es pbkdf2 hmac-sha256 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha384_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es pbkdf2 hmac-sha384 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha512_kw_aes256_aes128gcm" \
    "kw-aes256 ecdh-es pbkdf2 hmac-sha512 aes128-gcm" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_pbkdf2_1000_hmac_sha512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + HKDF + SHA256
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha256_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 ecdh-es hkdf hmac-sha256" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + HKDF + SHA384
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha384_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 ecdh-es hkdf hmac-sha384" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# ECDH + HKDF + SHA512
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha512_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 ecdh-es hkdf hmac-sha512" \
    "agreement-method enc-key ec key-name key-value" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $priv_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-key.$priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_ecdh_p256_hkdf_sha512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $priv_key_option:recipient-key-name $topfolder/keys/ec/ec-prime256v1-second-key.$priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/ec/ec-prime256v1-pubkey.$pub_key_format"

# X25519 + ConcatKDF + SHA2
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 x25519 concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x25519_concatkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format"

extra_message="Negative test: x25519 is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 x25519 concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 --enabled-transforms aes128-gcm,kw-aes256,concatkdf,sha256"

# X448 + ConcatKDF + SHA2
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 x448 concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x448_concatkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format"

extra_message="Negative test: x448 is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_concatkdf_sha256_kw_aes256_aes128gcm" \
    "kw-aes256 x448 concatkdf sha256 aes128-gcm" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 --enabled-transforms aes128-gcm,kw-aes256,concatkdf,sha256"

# X25519 + ConcatKDF + SHA384 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_concatkdf_sha384_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x25519 concatkdf sha384" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x25519_concatkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format"

# X448 + ConcatKDF + SHA384 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_concatkdf_sha384_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x448 concatkdf sha384" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x448_concatkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format"

# X25519 + HKDF + SHA256 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha256_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x25519 hkdf hmac-sha256" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format"

# X448 + HKDF + SHA256 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha256_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x448 hkdf hmac-sha256" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha256_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format"

# X25519 + HKDF + SHA384 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha384_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x25519 hkdf hmac-sha384" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format"

# X448 + HKDF + SHA384 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha384_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x448 hkdf hmac-sha384" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha384_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format"

# X25519 + HKDF + SHA512 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha512_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x25519 hkdf hmac-sha512" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x25519_hkdf_sha512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x25519-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x25519-first-pubkey.$pub_key_format"

# X448 + HKDF + SHA512 + KW-AES256 + AES128-GCM
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha512_kw_aes256_aes128gcm" \
    "aes128-gcm kw-aes256 x448 hkdf hmac-sha512" \
    "agreement-method enc-key xdh key-name key-value" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-128 $xdh_priv_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-pubkey.$pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc_xdh_x448_hkdf_sha512_kw_aes256_aes128gcm.data" \
    "--max-encrypted-key-level 3 $xdh_priv_key_option:recipient-key-name $topfolder/keys/xdh/xdh-x448-second-key.$xdh_priv_key_format --pwd secret123 $pub_key_option:originator-key-name $topfolder/keys/xdh/xdh-x448-first-pubkey.$pub_key_format"

# RSA 1.5 with a KeyName (no X509Data lookup needed)
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256-kt-rsa_1_5" \
    "aes256-cbc rsa-1_5" \
    "enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_1_5.data --node-name http://example.org/paymentv2:CreditCard" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

extra_message="Negative test: rsa-1_5 is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-aes256-kt-rsa_1_5" \
    "aes256-cbc rsa-1_5" \
    "enc-key key-name" \
    "--enabled-transforms aes256-cbc $priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

if [ "z$xmlsec_feature_x509_data_lookup" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_subject_name" \
        "aes256-cbc rsa-1_5" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_subject_name.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_issuer_name_serial" \
        "aes256-cbc rsa-1_5" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_issuer_name_serial.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_ski" \
        "aes256-cbc rsa-1_5" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_ski.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha1" \
        "aes256-cbc rsa-1_5 sha1" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha224" \
        "aes256-cbc rsa-1_5 sha224" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha256" \
        "aes256-cbc rsa-1_5 sha256" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha384" \
        "aes256-cbc rsa-1_5 sha384" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha512" \
        "aes256-cbc rsa-1_5 sha512" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_224" \
        "aes256-cbc rsa-1_5 sha3-224" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_256" \
        "aes256-cbc rsa-1_5 sha3-256" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_384" \
        "aes256-cbc rsa-1_5 sha3-384" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_512" \
        "aes256-cbc rsa-1_5 sha3-512" \
        "x509 enc-key" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--session-key aes-256 --pubkey-cert-$cert_format $topfolder/keys/rsa/rsa-4096-cert.$cert_format --xml-data $topfolder/aleksey-xmlenc-01/enc_rsa_1_5_x509_digest_sha3_512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

# same file is encrypted with two keys, test both
# these tests use RSA OAEP with the default MGF1-SHA1 and a different
# (SHA-256) digest, which is only supported by some backends
if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-two-enc-keys" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
    "--session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-two-enc-keys.data --pubkey-cert-$cert_format:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-cert.$cert_format --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-two-enc-keys" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "--session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-two-enc-keys.data --pubkey-cert-$cert_format:TestKeyName-rsa-2048 $topfolder/keys/rsa/rsa-2048-cert.$cert_format --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

# same test as above but with max number of KeyInfo children=1 should fail:
# the <dsig:KeyInfo /> element of the <EncryptedData /> node has two
# <enc:EncryptedKey /> children and the key can only be found in the second one
extra_message="Negative test: max number of KeyInfo children=1 is not enough"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-two-enc-keys" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "--max-key-info-children 1 $priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/large_input" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "--session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/large_input.data --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-element-isolatin1" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "--session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-element-isolatin1.data --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-content-isolatin1" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "x509 enc-key key-name" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
    "--session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-content-isolatin1.data --node-name http://example.org/paymentv2:CreditCard --pubkey-cert-$cert_format:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-cert.$cert_format" \
    "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname.data" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"

# use --enabled-transforms aes128-cbc as unrelated transform so the list is not empty
extra_message="Negative test: tripledes-cbc is disabled (only aes128-cbc enabled), should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --enabled-transforms aes128-cbc"

extra_message="Test '--des-key' option"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname" \
    "tripledes-cbc" \
    "key-name" \
    "--des-key:test-des $topfolder/keys/des/test-des.bin" \
    "--des-key:test-des $topfolder/keys/des/test-des.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname.data" \
    "--des-key:test-des $topfolder/keys/des/test-des.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname2" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname2.data" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"


execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128cbc-keyname" \
    "aes128-cbc" \
    "key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes128cbc-keyname.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

extra_message="Test '--aes-key' option"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128cbc-keyname" \
    "aes128-cbc" \
    "key-name" \
    "--aes-key:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aes-key:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes128cbc-keyname.data" \
    "--aes-key:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes192cbc-keyname" \
    "aes192-cbc" \
    "key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes192cbc-keyname.data" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes192cbc-keyname-ref" \
    "aes192-cbc base64" \
    "key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"


extra_message="Negative test: all cipher references are disabled"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-aes192cbc-keyname-ref" \
    "aes192-cbc base64" \
    "key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --enabled-cipher-reference-uris empty"

# CipherReference with URI="#xpointer(/)" and Base64 as the first transform:
# unlike URI="#id", no XPointer transform is prepended, so
# xmlSecTransformCtxPrepare() must insert the tag-stripping
# (xmlSecTransformRemoveXmlTagsC14NId) transform before Base64; with plain
# inclusive C14N the ciphertext text is fed raw XML tags and Base64 fails
# on '<' (see PR #1648).
#
# The .xml is generated from the same-named .tmpl (CipherValue version) by
# encrypting the .data file and moving the resulting CipherValue text into
# <Root>; a CipherReference template itself does not write the ciphertext
# anywhere on encrypt (see xmlSecEncCtxUriEncrypt()).
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256gcm-cipherref-xpointer-base64" \
    "aes256-gcm base64" \
    "" \
    "--lax-key-search --aeskey $topfolder/keys/aes/test-aes256.bin --id-attr:Id Root"

# CipherReference with URI="#ciphertext" (a barename "#id") and Base64 as the
# first transform: unlike URI="#xpointer(/)", SetUri() prepends an XPointer
# transform, so when Base64 is appended xmlSecTransformConnect() must insert
# the tag-stripping (xmlSecTransformRemoveXmlTagsC14NId) transform between
# them; with plain inclusive C14N the referenced element's tags are fed to
# Base64 and it fails on '<'.
#
# The .xml is generated from the same-named .tmpl (CipherValue version) by
# encrypting the .data file and moving the resulting CipherValue text into
# the referenced <CipherValue Id="ciphertext"/> element (split across a
# child element, which the tag-stripping transform concatenates back).
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256gcm-cipherref-id-base64" \
    "aes256-gcm base64" \
    "" \
    "--lax-key-search --aeskey $topfolder/keys/aes/test-aes256.bin --id-attr:Id CipherValue"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256cbc-keyname" \
    "aes256-cbc" \
    "key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes256cbc-keyname.data" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128gcm-keyname" \
    "aes128-gcm" \
    "key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes128gcm-keyname.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes192gcm-keyname" \
    "aes192-gcm" \
    "key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes192gcm-keyname.data" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256gcm-keyname" \
    "aes256-gcm" \
    "key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes256gcm-keyname.data" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128gcm-empty-data" \
    "aes128-gcm" \
    "key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-aes128gcm-empty-data.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia128cbc-keyname" \
    "camellia128-cbc" \
    "key-name" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia128cbc-keyname.data" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia192cbc-keyname" \
    "camellia192-cbc" \
    "key-name" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia192cbc-keyname.data" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia256cbc-keyname" \
    "camellia256-cbc" \
    "key-name" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia256cbc-keyname.data" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin"


extra_message="Test '--camellia-key' option"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia256cbc-keyname" \
    "camellia256-cbc" \
    "key-name" \
    "--camellia-key:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin" \
    "--camellia-key:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia256cbc-keyname.data" \
    "--camellia-key:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin"

# use --enabled-transforms aes128-cbc as unrelated transform so the list is not empty
extra_message="Negative test: camellia128-cbc is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-camellia128cbc-keyname" \
    "camellia128-cbc" \
    "key-name" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin --enabled-transforms aes128-cbc"

extra_message="Negative test: camellia192-cbc is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-camellia192cbc-keyname" \
    "camellia192-cbc" \
    "key-name" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin --enabled-transforms aes128-cbc"

extra_message="Negative test: camellia256-cbc is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-camellia256cbc-keyname" \
    "camellia256-cbc" \
    "key-name" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin --enabled-transforms aes128-cbc"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia256-keyname" \
    "camellia128-cbc camellia256-cbc" \
    "enc-key camellia key-name" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin --session-key camellia-128 --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia256-keyname.data" \
    "--camelliakey:test-camellia256 $topfolder/keys/camellia/test-camellia256.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia128-keyname" \
    "camellia128-cbc kw-camellia128" \
    "enc-key camellia key-name" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin --session-key camellia-128 --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia128-keyname.data" \
    "--camelliakey:test-camellia128 $topfolder/keys/camellia/test-camellia128.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia192-keyname" \
    "camellia128-cbc kw-camellia192" \
    "enc-key camellia key-name" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin --session-key camellia-128 --binary-data $topfolder/aleksey-xmlenc-01/enc-camellia128cbc-kw-camellia192-keyname.data" \
    "--camelliakey:test-camellia192 $topfolder/keys/camellia/test-camellia192.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128cbc-kw-des3-keyname" \
    "aes128-cbc kw-tripledes" \
    "enc-key des key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --session-key aes-128 --binary-data $topfolder/aleksey-xmlenc-01/enc-aes128cbc-kw-des3-keyname.data" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"

# use --enabled-transforms aes128-cbc as unrelated transform so the list is not empty
extra_message="Negative test: kw-tripledes is disabled, should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-aes128cbc-kw-des3-keyname" \
    "aes128-cbc kw-tripledes" \
    "enc-key des key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --enabled-transforms aes128-cbc"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20-keyname" \
    "chacha20" \
    "key-name" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20-keyname.data" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin"

# use --enabled-transforms aes128-cbc as unrelated transform so the list is not empty
extra_message="Negative test: chacha20 is disabled (only aes128-cbc enabled), should fail"
execEncTest $res_fail \
    "" \
    "aleksey-xmlenc-01/enc-chacha20-keyname" \
    "chacha20" \
    "key-name" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin --enabled-transforms aes128-cbc"

extra_message="Test '--chacha20-key' option"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20-keyname" \
    "chacha20" \
    "key-name" \
    "--chacha20-key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin" \
    "--chacha20-key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20-keyname.data" \
    "--chacha20-key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20-keyname-missing-nonce" \
    "chacha20" \
    "key-name" \
    "" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20-keyname-missing-nonce.data" \
    "--chacha20key:test-chacha20 $topfolder/keys/chacha20/test-chacha20.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20poly1305-keyname" \
    "chacha20-poly1305" \
    "key-name" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20poly1305-keyname.data" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20poly1305-keyname-missing-nonce" \
    "chacha20-poly1305" \
    "key-name" \
    "" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20poly1305-keyname-missing-nonce.data" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-chacha20poly1305-aad-keyname" \
    "chacha20-poly1305" \
    "key-name" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin --binary-data $topfolder/aleksey-xmlenc-01/enc-chacha20poly1305-aad-keyname.data" \
    "--chacha20key:test-chacha20poly1305 $topfolder/keys/chacha20/test-chacha20poly1305.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname-content" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --xml-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname-content.data --node-id Test" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname-element" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --xml-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname-element.data --node-id Test" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-keyname-element-root" \
    "tripledes-cbc" \
    "key-name" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin --xml-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-keyname-element-root.data --node-id Test" \
    "--deskey:test-des $topfolder/keys/des/test-des.bin"

execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-des3cbc-aes192-keyname" \
    "tripledes-cbc aes192-cbc" \
    "enc-key aes des key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --session-key des-192 --binary-data $topfolder/aleksey-xmlenc-01/enc-des3cbc-aes192-keyname.data" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1-params" \
        "aes256-cbc rsa-oaep-mgf1p sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1-params.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    # the OAEP digest and the default MGF1-SHA1 digest both resolve to the
    # sha1 digest transform, which is registered disabled by default; the
    # explicit --enabled-transforms list omits it, so the decryption must
    # fail with a "transform is disabled" error
    extra_message="Negative test: sha1 is disabled, should fail"
    execEncTest $res_fail \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123 --enabled-transforms aes256-cbc,rsa-oaep-mgf1p"

    # verify that XML debug output is correct and contains the expected elements and values
    execEncPrintXmlDebugTest \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    # various digest and default mgf1 (sha1)
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_md5" \
        "aes256-cbc rsa-oaep-mgf1p md5 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_md5.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_ripemd160" \
        "aes256-cbc rsa-oaep-mgf1p ripemd160 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_ripemd160.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224" \
        "aes256-cbc rsa-oaep-mgf1p sha224 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384" \
        "aes256-cbc rsa-oaep-mgf1p sha384 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    # various digest and mgf1=sha512
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_md5_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p md5 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_md5_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_ripemd160_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p ripemd160 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_ripemd160_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha224 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha384 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    # digest=sha512 and various mgf1
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha224" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha224" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha384" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha384" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_sha3" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    # SHA3 digest variants with default mgf1 (sha1)
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_224" \
        "aes256-cbc rsa-oaep-mgf1p sha3-224 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_256" \
        "aes256-cbc rsa-oaep-mgf1p sha3-256 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_384" \
        "aes256-cbc rsa-oaep-mgf1p sha3-384 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_512" \
        "aes256-cbc rsa-oaep-mgf1p sha3-512 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha3_512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi


# same algo for both digest and MGF1
if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1_mgf1_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1_mgf1_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha224" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224_mgf1_sha224" \
        "aes256-cbc rsa-oaep-mgf1p sha224 sha224" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha224_mgf1_sha224.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"

    # XMLEnc 1.1 transform with a non-empty <OAEPparams> label
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_enc11_sha256-params" \
        "aes256-cbc rsa-oaep-enc11 sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_enc11_sha256-params.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha384" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384_mgf1_sha384" \
        "aes256-cbc rsa-oaep-mgf1p sha384 sha384" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha384_mgf1_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha512" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha512_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"

    # RSA OAEP XMLEnc 1.1 transform (exactly same as 1.0 but different URL)
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_enc11_sha512_mgf1_sha512" \
        "aes256-cbc rsa-oaep-enc11 sha512 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_enc11_sha512_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key$priv_key_suffix.$priv_key_format --pwd secret123"
fi

# same test but decrypt using two different keys
if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-two-recipients" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "x509 enc-key key-name" \
        "--lax-key-search $priv_key_option:pub1 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123" \
        "--pubkey-cert-$cert_format:pub1 $topfolder/keys/rsa/rsa-2048-cert.$cert_format --pubkey-cert-$cert_format:pub2 $topfolder/keys/rsa/rsa-4096-cert.$cert_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-two-recipients.data" \
        "--lax-key-search $priv_key_option:pub1 $topfolder/keys/rsa/rsa-2048-key.$priv_key_format --pwd secret123"
    execEncTest $res_success \
        "" \
        "aleksey-xmlenc-01/enc-two-recipients" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "x509 enc-key key-name" \
        "--lax-key-search $priv_key_option:pub1 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "--pubkey-cert-$cert_format:pub1 $topfolder/keys/rsa/rsa-2048-cert.$cert_format --pubkey-cert-$cert_format:pub2 $topfolder/keys/rsa/rsa-4096-cert.$cert_format --session-key aes-256 --xml-data $topfolder/aleksey-xmlenc-01/enc-two-recipients.data" \
        "--lax-key-search $priv_key_option:pub1 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

##########################################################################
#
# ML-KEM (Key Encapsulation Mechanism via enc:EncryptedKey)
#
##########################################################################
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256-kt-ml-kem-512" \
    "aes256-cbc ml-kem-512" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-ml-kem-512.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256-kt-ml-kem-768" \
    "aes256-cbc ml-kem-768" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-ml-kem-768.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256-kt-ml-kem-1024" \
    "aes256-cbc ml-kem-1024" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256-kt-ml-kem-1024.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512" \
    "aes128-gcm ml-kem-512" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-512 $topfolder/keys/ml-kem/ml-kem-512-key.$mlkem_priv_key_format --pwd secret123"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes192gcm-kt-ml-kem-768" \
    "aes192-gcm ml-kem-768" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes192gcm-kt-ml-kem-768.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-768 $topfolder/keys/ml-kem/ml-kem-768-key.$mlkem_priv_key_format --pwd secret123"
execEncTest $res_success \
    "" \
    "aleksey-xmlenc-01/enc-aes256gcm-kt-ml-kem-1024" \
    "aes256-gcm ml-kem-1024" \
    "enc-key key-name" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123" \
    "$mlkem_pub_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-pubkey.$mlkem_pub_key_format --xml-data $topfolder/aleksey-xmlenc-01/enc-aes256gcm-kt-ml-kem-1024.data --node-name http://example.org/paymentv2:CreditCard" \
    "$mlkem_priv_key_option:TestKeyName-ml-kem-1024 $topfolder/keys/ml-kem/ml-kem-1024-key.$mlkem_priv_key_format --pwd secret123"


##########################################################################
#
# merlin-xmlenc-five
#
##########################################################################

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-data-aes128-cbc" \
    "aes128-cbc" \
    "key-name" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin --binary-data $topfolder/merlin-xmlenc-five/encrypt-data-aes128-cbc.data" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-content-tripledes-cbc" \
    "tripledes-cbc" \
    "enc-key key-name" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin --xml-data $topfolder/merlin-xmlenc-five/encrypt-content-tripledes-cbc.data --node-id Payment" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-content-aes256-cbc-prop" \
    "aes256-cbc" \
    "enc-key key-name" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin --xml-data $topfolder/merlin-xmlenc-five/encrypt-content-aes256-cbc-prop.data --node-id Payment" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-element-aes192-cbc-ref" \
    "aes192-cbc base64 xpath" \
    "key-name" \
    "--aeskey:jeb $topfolder/merlin-xmlenc-five/keys/aes/jeb.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-element-aes128-cbc-rsa-1_5" \
    "aes128-cbc rsa-1_5" \
    "enc-key key-name x509" \
    "--lax-key-search $priv_key_option $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret --verification-gmt-time 2003-01-01+10:00:00" \
    "--session-key aes-128 $priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --xml-data $topfolder/merlin-xmlenc-five/encrypt-element-aes128-cbc-rsa-1_5.data --node-id Purchase --pwd secret" \
    "$priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "merlin-xmlenc-five/encrypt-data-tripledes-cbc-rsa-oaep-mgf1p" \
        "tripledes-cbc rsa-oaep-mgf1p sha1" \
        "enc-key key-name x509" \
        "--lax-key-search $priv_key_option $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret" \
        "--session-key des-192 $priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --binary-data $topfolder/merlin-xmlenc-five/encrypt-data-tripledes-cbc-rsa-oaep-mgf1p.data --pwd secret" \
        "$priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "merlin-xmlenc-five/encrypt-data-tripledes-cbc-rsa-oaep-mgf1p-sha256" \
        "tripledes-cbc rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "--lax-key-search $priv_key_option $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret" \
        "--session-key des-192 $priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --binary-data $topfolder/merlin-xmlenc-five/encrypt-data-tripledes-cbc-rsa-oaep-mgf1p-sha256.data --pwd secret" \
        "$priv_key_option:merlin-rsa-key $topfolder/merlin-xmlenc-five/rsapriv.$priv_key_format --pwd secret"
fi

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-data-aes256-cbc-kw-tripledes" \
    "aes256-cbc kw-tripledes" \
    "enc-key key-name" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin --session-key aes-256 --binary-data $topfolder/merlin-xmlenc-five/encrypt-data-aes256-cbc-kw-tripledes.data" \
    "--deskey:bob $topfolder/merlin-xmlenc-five/keys/des/bob.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-content-aes128-cbc-kw-aes192" \
    "aes128-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:jeb $topfolder/merlin-xmlenc-five/keys/aes/jeb.bin" \
    "--aeskey:jeb $topfolder/merlin-xmlenc-five/keys/aes/jeb.bin --session-key aes-128 --node-name urn:example:po:PaymentInfo --xml-data $topfolder/merlin-xmlenc-five/encrypt-content-aes128-cbc-kw-aes192.data" \
    "--aeskey:jeb $topfolder/merlin-xmlenc-five/keys/aes/jeb.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-data-aes192-cbc-kw-aes256" \
    "aes192-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin --session-key aes-192 --binary-data $topfolder/merlin-xmlenc-five/encrypt-data-aes192-cbc-kw-aes256.data" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-element-tripledes-cbc-kw-aes128" \
    "tripledes-cbc kw-aes128" \
    "enc-key key-name" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin  --session-key des-192 --node-name urn:example:po:PaymentInfo --xml-data $topfolder/merlin-xmlenc-five/encrypt-element-tripledes-cbc-kw-aes128.data" \
    "--aeskey:job $topfolder/merlin-xmlenc-five/keys/aes/job.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five/encrypt-element-aes256-cbc-retrieved-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name retrieval-method" \
    "--aeskey:jed $topfolder/merlin-xmlenc-five/keys/aes/jed.bin"


#merlin-xmlenc-five/encrypt-element-aes256-cbc-carried-kw-aes256.xml
#merlin-xmlenc-five/decryption-transform-except.xml
#merlin-xmlenc-five/decryption-transform.xml

#merlin-xmlenc-five/encrypt-element-aes256-cbc-kw-aes256-dh-ripemd160.xml
#merlin-xmlenc-five/encrypt-content-aes192-cbc-dh-sha512.xml
#merlin-xmlenc-five/encsig-hmac-sha256-dh.xml
#merlin-xmlenc-five/encsig-hmac-sha256-kw-tripledes-dh.xml


##########################################################################
#
# merlin-xmlenc-five.modern
#
##########################################################################

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-data-aes128-cbc" \
    "aes128-cbc" \
    "key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --binary-data $topfolder/merlin-xmlenc-five.modern/encrypt-data-aes128-cbc.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-content-aes256-cbc" \
    "aes256-cbc" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-content-aes256-cbc.data --node-id Payment" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-content-aes256-cbc-prop" \
    "aes256-cbc" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-content-aes256-cbc-prop.data --node-id Payment" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes192-cbc-ref" \
    "aes192-cbc base64 xpath" \
    "key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-rsa-oaep-sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --binary-data $topfolder/merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-rsa-oaep-sha256.data" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "merlin-xmlenc-five.modern/encrypt-element-aes128-cbc-rsa-oaep-sha256" \
        "aes128-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-128 --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-element-aes128-cbc-rsa-oaep-sha256.data --node-id Purchase" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-rsa-oaep-mgf1p-sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name x509" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --binary-data $topfolder/merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-rsa-oaep-mgf1p-sha256.data" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --session-key aes-256 --binary-data $topfolder/merlin-xmlenc-five.modern/encrypt-data-aes256-cbc-kw-aes256.data" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-content-aes128-cbc-kw-aes192" \
    "aes128-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --session-key aes-128 --node-name urn:example:po:PaymentInfo --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-content-aes128-cbc-kw-aes192.data" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-data-aes192-cbc-kw-aes256" \
    "aes192-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --session-key aes-192 --binary-data $topfolder/merlin-xmlenc-five.modern/encrypt-data-aes192-cbc-kw-aes256.data" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-kw-aes128" \
    "aes256-cbc kw-aes128" \
    "enc-key key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --session-key aes-256 --node-name urn:example:po:PaymentInfo --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-kw-aes128.data" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-retrieved-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name retrieval-method" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

# The same document with the "Type" attribute of the <dsig:RetrievalMethod/> element
# changed to Type="...#X509Data" while the referenced element is still the
# <xenc:EncryptedKey/> element. The cipher data is not affected (the key info is not
# authenticated), so the decryption has to fail on the key data type mismatch rather
# than silently accepting a different key data class.
extra_message="Negative test: RetrievalMethod/@Type does not match the referenced key data, should fail"
execEncTest $res_fail \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-retrieved-kw-aes256-type-mismatch" \
    "aes256-cbc kw-aes256" \
    "retrieval-method x509 enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

# The same document is decrypted successfully when the mismatch check is turned off with
# the --keyinfo-flags option (the pre-1.3.14 lax behaviour).
extra_message="RetrievalMethod/@Type mismatch is accepted because --keyinfo-flags turns the check off"
execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-retrieved-kw-aes256-type-mismatch" \
    "aes256-cbc kw-aes256" \
    "retrieval-method x509 enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --keyinfo-flags no-retrieval-method-stop-on-mismatch-href"

#
# DH-ES key agreement (RFC 5114 group 3 keys). The data key is derived from
# the AgreementMethod, so encryption uses the first private key (plus the
# second public key) and decryption uses the second private key (plus the
# first public key).
#
execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-content-aes192-cbc-dh-sha256" \
    "aes192-cbc dh-es concatkdf sha256" \
    "agreement-method dh key-name key-value" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format" \
    "$dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-content-aes192-cbc-dh-sha256.data --node-id Payment" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format"

execEncTest $res_success \
    "" \
    "merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-kw-aes256-dh-sha256" \
    "aes256-cbc kw-aes256 dh-es concatkdf sha256" \
    "agreement-method enc-key dh key-name key-value" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format" \
    "--max-encrypted-key-level 3 --session-key aes-256 $dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/merlin-xmlenc-five.modern/encrypt-element-aes256-cbc-kw-aes256-dh-sha256.data --node-id Purchase" \
    "--max-encrypted-key-level 3 $dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format"

##########################################################################
#
# phaos-xmlenc-three-01
#
##########################################################################

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-3des-kt-rsa1_5" \
    "tripledes-cbc rsa-1_5" \
    "enc-key key-name x509" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
    "--session-key des-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-3des-kt-rsa1_5.data --node-name http://example.org/paymentv2:CreditCard" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha1" \
        "tripledes-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key des-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha256" \
        "tripledes-cbc rsa-oaep-mgf1p sha256 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key des-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha512" \
        "tripledes-cbc rsa-oaep-mgf1p sha512 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key des-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-3des-kt-rsa_oaep_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"
fi

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-aes128-kt-rsa1_5" \
    "aes128-cbc rsa-1_5" \
    "enc-key key-name x509" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
    "--session-key aes-128 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes128-kt-rsa1_5.data --node-name http://example.org/paymentv2:CreditCard" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-element-aes128-kt-rsa_oaep_sha1" \
        "aes128-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key aes-128 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes128-kt-rsa_oaep_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-element-aes192-kt-rsa_oaep_sha1" \
        "aes192-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key aes-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes192-kt-rsa_oaep_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"
fi

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-text-aes192-kt-rsa1_5" \
    "aes192-cbc rsa-1_5" \
    "enc-key key-name x509" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
    "--session-key aes-192 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-text-aes192-kt-rsa1_5.data --node-name http://example.org/paymentv2:CreditCard" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-content-aes256-kt-rsa1_5" \
    "aes256-cbc rsa-1_5" \
    "enc-key key-name retrieval-method x509" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
    "--session-key aes-256 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-content-aes256-kt-rsa1_5.data --node-name http://example.org/paymentv2:CreditCard" \
    "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"


extra_message="Negative test: missing key"
execEncTest $res_fail \
    "" \
    "phaos-xmlenc-three-01/enc-content-aes256-kt-rsa1_5" \
    "aes256-cbc rsa-1_5" \
    "enc-key key-name retrieval-method x509" \
    "$pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --enabled-retrieval-method-uris empty"

if [ "z$xmlsec_feature_rsa_oaep_sha1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01/enc-text-aes256-kt-rsa_oaep_sha1" \
        "aes256-cbc rsa-oaep-mgf1p sha1 sha1" \
        "enc-key key-name x509" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret" \
        "--session-key aes-256 $pub_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/keys/rsa/my-rsa-key$rsa_pub_key_suffix.$pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01/enc-text-aes256-kt-rsa_oaep_sha1.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:my-rsa-key $topfolder/phaos-xmlenc-three-01/rsa-priv-key.$priv_key_format --pwd secret"
fi

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-3des-kw-3des" \
    "tripledes-cbc kw-tripledes" \
    "enc-key key-name" \
    "--deskey:my-tripledes-key $topfolder/phaos-xmlenc-three-01/keys/des/my-tripledes-key.bin" \
    "--session-key des-192 --deskey:my-tripledes-key $topfolder/phaos-xmlenc-three-01/keys/des/my-tripledes-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-3des-kw-3des.data --node-name http://example.org/paymentv2:CreditCard" \
    "--deskey:my-tripledes-key $topfolder/phaos-xmlenc-three-01/keys/des/my-tripledes-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-content-aes128-kw-3des" \
    "aes128-cbc kw-tripledes" \
    "enc-key key-name" \
    "--deskey:my-3des-key $topfolder/phaos-xmlenc-three-01/keys/des/my-3des-key.bin" \
    "--session-key aes-128 --deskey:my-3des-key $topfolder/phaos-xmlenc-three-01/keys/des/my-3des-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-content-aes128-kw-3des.data --node-name http://example.org/paymentv2:CreditCard" \
    "--deskey:my-3des-key $topfolder/phaos-xmlenc-three-01/keys/des/my-3des-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-aes128-kw-aes128" \
    "aes128-cbc kw-aes128" \
    "enc-key key-name" \
    "--aeskey:my-aes128-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes128-key.bin" \
    "--session-key aes-128 --aeskey:my-aes128-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes128-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes128-kw-aes128.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes128-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes128-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-aes128-kw-aes256" \
    "aes128-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin" \
    "--session-key aes-128 --aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes128-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-content-3des-kw-aes192" \
    "tripledes-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin" \
    "--session-key des-192 --aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-content-3des-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-content-aes192-kw-aes256" \
    "aes192-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin" \
    "--session-key aes-192 --aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-content-aes192-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-aes192-kw-aes192" \
    "aes192-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin" \
    "--session-key aes-192 --aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes192-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-element-aes256-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin" \
    "--session-key aes-256 --aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-element-aes256-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-text-3des-kw-aes256" \
    "tripledes-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin" \
    "--session-key des-192 --aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-text-3des-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes256-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes256-key.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01/enc-text-aes128-kw-aes192" \
    "aes128-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin" \
    "--session-key aes-128 --aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin --xml-data $topfolder/phaos-xmlenc-three-01/enc-text-aes128-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:my-aes192-key $topfolder/phaos-xmlenc-three-01/keys/aes/my-aes192-key.bin"

extra_message="Negative test: bad alg enc element"
execEncTest $res_fail \
    "" \
    "phaos-xmlenc-three-01/bad-alg-enc-element-aes128-kw-3des" \
    "aes128-cbc kw-tripledes" \
    "enc-key key-name" \
    "--deskey:my-tripledes-key $topfolder/phaos-xmlenc-three-01/keys/des/my-tripledes-key.bin"


#phaos-xmlenc-three-01/enc-element-3des-ka-dh.xml
#phaos-xmlenc-three-01/enc-element-aes128-ka-dh.xml
#phaos-xmlenc-three-01/enc-element-aes192-ka-dh.xml
#phaos-xmlenc-three-01/enc-element-aes256-ka-dh.xml


##########################################################################
#
# phaos-xmlenc-three-01.modern
#
##########################################################################

if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes128-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes128-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-128 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes128-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes192-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes192-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-192 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes192-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-text-aes192-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes192-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-192 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-text-aes192-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:Number" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-content-aes256-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-content-aes256-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-text-aes256-kt-rsa_oaep_sha256_mgf1_sha256" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha256" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-text-aes256-kt-rsa_oaep_sha256_mgf1_sha256.data --node-name http://example.org/paymentv2:Number" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha384" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha384_mgf1_sha384" \
        "aes256-cbc rsa-oaep-mgf1p sha384 sha384" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha384_mgf1_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"

    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes128-kt-rsa_oaep_sha384_mgf1_sha384" \
        "aes128-cbc rsa-oaep-mgf1p sha384 sha384" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-128 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes128-kt-rsa_oaep_sha384_mgf1_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha256" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha256_mgf1_sha512" \
        "aes256-cbc rsa-oaep-mgf1p sha256 sha512" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha256_mgf1_sha512.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

if [ "z$xmlsec_feature_rsa_oaep_sha512" = "zyes" -a "z$xmlsec_feature_rsa_oaep_different_digest_and_mgf1" = "zyes" ] ; then
    execEncTest $res_success \
        "" \
        "phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha512_mgf1_sha384" \
        "aes256-cbc rsa-oaep-mgf1p sha512 sha384" \
        "enc-key key-name" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123" \
        "$pub_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-pubkey$rsa_pub_key_suffix.$pub_key_format --session-key aes-256 --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kt-rsa_oaep_sha512_mgf1_sha384.data --node-name http://example.org/paymentv2:CreditCard" \
        "$priv_key_option:TestKeyName-rsa-4096 $topfolder/keys/rsa/rsa-4096-key.$priv_key_format --pwd secret123"
fi

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes256-kw-aes192" \
    "aes256-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--session-key aes-256 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-content-aes128-kw-aes192" \
    "aes128-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--session-key aes-128 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-content-aes128-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes128-kw-aes128" \
    "aes128-cbc kw-aes128" \
    "enc-key key-name" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin" \
    "--session-key aes-128 --aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes128-kw-aes128.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes128 $topfolder/keys/aes/test-aes128.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes128-kw-aes256" \
    "aes128-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--session-key aes-128 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes128-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-content-aes256-kw-aes192" \
    "aes256-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--session-key aes-256 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-content-aes256-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-content-aes192-kw-aes256" \
    "aes192-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--session-key aes-192 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-content-aes192-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes192-kw-aes192" \
    "aes192-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--session-key aes-192 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes192-kw-aes192.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes256-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--session-key aes-256 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-kw-aes256.data --node-name http://example.org/paymentv2:CreditCard" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-text-aes256-kw-aes256" \
    "aes256-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin" \
    "--session-key aes-256 --aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-text-aes256-kw-aes256.data --node-name http://example.org/paymentv2:Number" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-text-aes128-kw-aes192" \
    "aes128-cbc kw-aes192" \
    "enc-key key-name" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin" \
    "--session-key aes-128 --aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-text-aes128-kw-aes192.data --node-name http://example.org/paymentv2:Number" \
    "--aeskey:test-aes192 $topfolder/keys/aes/test-aes192.bin"

#
# DH-ES key agreement (RFC 5114 group 3 keys). These replace the four legacy
# key-agreement files (enc-element-{3des,aes128,aes192,aes256}-ka-dh); the
# 3DES variant is covered by the aes256 test. The data key is derived from
# the AgreementMethod, so encryption uses the first private key (plus the
# second public key) and decryption uses the second private key (plus the
# first public key).
#
execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes128-ka-dh-sha256" \
    "aes128-cbc dh-es concatkdf sha256" \
    "agreement-method dh key-name key-value" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format" \
    "$dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes128-ka-dh-sha256.data --node-name http://example.org/paymentv2:CreditCard" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes192-ka-dh-sha256" \
    "aes192-cbc dh-es concatkdf sha256" \
    "agreement-method dh key-name key-value" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format" \
    "$dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes192-ka-dh-sha256.data --node-name http://example.org/paymentv2:CreditCard" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format"

execEncTest $res_success \
    "" \
    "phaos-xmlenc-three-01.modern/enc-element-aes256-ka-dh-sha256" \
    "aes256-cbc dh-es concatkdf sha256" \
    "agreement-method dh key-name key-value" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format" \
    "$dhx_priv_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-pubkey.$dhx_pub_key_format --xml-data $topfolder/phaos-xmlenc-three-01.modern/enc-element-aes256-ka-dh-sha256.data --node-name http://example.org/paymentv2:CreditCard" \
    "$dhx_priv_key_option:dhx-rfc5114-3-second $topfolder/keys/dhx/dhx-rfc5114-3-second-key.$dhx_priv_key_format $dhx_pub_key_option:dhx-rfc5114-3-first $topfolder/keys/dhx/dhx-rfc5114-3-first-pubkey.$dhx_pub_key_format"

extra_message="Negative test: missing key"
execEncTest $res_fail \
    "" \
    "phaos-xmlenc-three-01.modern/enc-content-aes256-kt-rsa_oaep_sha256_mgf1_sha256" \
    "aes256-cbc rsa-oaep-mgf1p sha256 sha1" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin --enabled-retrieval-method-uris empty"

extra_message="Negative test: bad alg enc element"
execEncTest $res_fail \
    "" \
    "phaos-xmlenc-three-01.modern/bad-alg-enc-element-aes128-kw-aes256" \
    "aes128-cbc kw-aes256" \
    "enc-key key-name" \
    "--aeskey:test-aes256 $topfolder/keys/aes/test-aes256.bin"


echo "--------- AES-GCM tests include both positive and negative tests ----------"
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- detailed log is written to $logfile"
fi
##########################################################################
#
# AES-GCM
#
# IV length=96, AAD length=0 and tag length=128
##########################################################################
aesgcm_key_lengths="128 192 256"
aesgcm_plaintext_lengths="104 128 256 408"
aesgcm_vectors="01 02 03 04 05 06 07 08 09 10 11 12 13 14 15"
for aesgcm_k_l in $aesgcm_key_lengths ; do
    for aesgcm_pt_l in $aesgcm_plaintext_lengths ; do
        for aesgcm_v in $aesgcm_vectors ; do
            base_test_name="nist-aesgcm/aes${aesgcm_k_l}/aes${aesgcm_k_l}-gcm-96-${aesgcm_pt_l}-0-128-${aesgcm_v}"
            # KeyName in the test files uses the vector number without a leading zero
            aesgcm_key_name="key-aes${aesgcm_k_l}-gcm-96-${aesgcm_pt_l}-0-128-${aesgcm_v#0}"
            # If the corresponding *.data file is missing then we expect the test to fail
            if [ -f "$topfolder/$base_test_name.xml" -a ! -f "$topfolder/$base_test_name.data" ] ; then
                execEncTest "$res_fail" \
                    "" \
                    "$base_test_name" \
                    "aes${aesgcm_k_l}-gcm" \
                    "" \
                    "--aeskey:$aesgcm_key_name $topfolder/nist-aesgcm/keys/$aesgcm_key_name.bin" \
                    "" \
                    ""
            else
                # generate binary file out of base64
                DECODE="-d"
                if [ "`uname`" = "Darwin" ]; then
                    DECODE="-D"
                fi
                cat "$topfolder/$base_test_name.data" | base64 $DECODE > $tmpfile.3
                execEncTest "$res_success" \
                    "" \
                    "$base_test_name" \
                    "aes${aesgcm_k_l}-gcm" \
                    "" \
                    "--aeskey:$aesgcm_key_name $topfolder/nist-aesgcm/keys/$aesgcm_key_name.bin" \
                    "--aeskey:$aesgcm_key_name $topfolder/nist-aesgcm/keys/$aesgcm_key_name.bin --binary-data $tmpfile.3" \
                    "--aeskey:$aesgcm_key_name $topfolder/nist-aesgcm/keys/$aesgcm_key_name.bin" \
                    "base64"
            fi
        done
    done
done

##########################################################################
##########################################################################
##########################################################################
echo "--- testEnc finished" >> $logfile
echo "--- testEnc finished"
if [ -z "$XMLSEC_TEST_REPRODUCIBLE" ]; then
    echo "--- detailed log is written to $logfile"
fi
