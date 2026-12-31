use assert_matches::assert_matches;
use ic_crypto_internal_basic_sig_ml_dsa_65::*;
use ic_types::crypto::CryptoError;
use wycheproof::mldsa_verify::{Test, TestGroup, TestName, TestSet};

#[test]
fn should_pass_wycheproof_tests() {
    let test_set = TestSet::load(TestName::MlDsa65Verify).expect("Unable to load test data");
    assert!(!test_set.test_groups.is_empty());
    for test_group in &test_set.test_groups {
        execute_test_group(test_group);
    }
}

fn execute_test_group(test_group: &TestGroup) {
    let from_raw = PublicKey::from_raw(&test_group.pubkey);
    let from_der = PublicKey::from_der_spki(&test_group.der);
    match (from_raw, from_der) {
        (Ok(public_key), Ok(public_key_from_der)) => {
            assert_eq!(public_key, public_key_from_der);
            assert_eq!(public_key.serialize_raw(), *test_group.pubkey);
            assert_eq!(public_key.serialize_der(), *test_group.der);
            for test in &test_group.tests {
                verify_signature(&public_key, test);
            }
        }
        (
            Err(CryptoError::MalformedPublicKey { .. }),
            Err(CryptoError::MalformedPublicKey { .. }),
        ) => {
            assert_ne!(test_group.pubkey.len(), PUBLIC_KEY_BYTES);
            for test in &test_group.tests {
                assert!(test.result.must_fail(), "Test failed: {test:?}");
            }
        }
        results => panic!("Inconsistent key parsing: {results:?}"),
    }
}

fn verify_signature(public_key: &PublicKey, test: &Test) {
    let result = public_key.verify(&test.msg, &test.sig);
    let has_context = test.ctx.as_ref().is_some_and(|ctx| !ctx.is_empty());

    // Signatures are over the empty context, so a signature over any other
    // context must be rejected even if Wycheproof marks it valid.
    if has_context || test.result.must_fail() {
        assert_matches!(
            result,
            Err(CryptoError::MalformedSignature { .. } | CryptoError::SignatureVerification { .. }),
            "Test failed: {test:?}"
        );
    } else {
        assert_eq!(result, Ok(()), "Test failed: {test:?}");
    }
}
