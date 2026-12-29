//! Runs in every build. An unknown `--cfg` is ignored by rustc, so a misspelled test root cfg would quietly build the
//! release engine and compile the test-root tests out, and the job would still pass. The test-root legs set
//! K9O_EXPECT_TEST_ROOT=1 and the release legs 0; this fails when the engine under test is not the one asked for.

#[test]
fn the_engine_is_the_one_the_job_asked_for() {
    let test_root = k9o_keep_core::trust::uses_test_trust_root();
    match std::env::var("K9O_EXPECT_TEST_ROOT").as_deref() {
        Ok("1") => {
            assert!(test_root, "K9O_EXPECT_TEST_ROOT=1 but the engine embeds the production roots: the k9o_test_trust_root cfg did not reach rustc");
            assert_ne!(Some(k9o_keep_core::trust::trust_root_pins()), k9o_keep_core::trust::production_root_pins());
        }
        Ok("0") => {
            assert!(!test_root, "K9O_EXPECT_TEST_ROOT=0 but the engine embeds the test roots");
            assert_eq!(Some(k9o_keep_core::trust::trust_root_pins()), k9o_keep_core::trust::production_root_pins());
        }
        Ok(other) => panic!("K9O_EXPECT_TEST_ROOT must be 0 or 1, got {other:?}"),
        Err(_) => {}
    }
}
