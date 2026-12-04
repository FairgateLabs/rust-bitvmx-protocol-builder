//! Security PoC tests for bitvmx-protocol-builder (see SECURITY_FINDINGS.md).
//!
//! One module per finding, named `poc_sec_NN_<slug>`. Every test name starts with
//! `poc_sec_NN_`, so one finding's group can be selected with that prefix.
//!
//! Convention: each test asserts the SECURE / INTENDED behaviour, so on the audited
//! commit a FAILING test means the finding reproduces. Tests whose name ends in
//! `_control` are positive controls or impact bounds and are expected to PASS.
//!
//! Run all:      cargo test --test security_poc -- --nocapture --test-threads=1
//! Run a group:  cargo test --test security_poc -- --nocapture --test-threads=1 poc_sec_01_
//!
//! These describe working misbehaviours. Keep them off public branches until the fixes
//! land.

mod harness;

mod poc_sec_01_stale_sighash_signed;
mod poc_sec_02_index_input_stale_vout;
mod poc_sec_03_p2wsh_sighash_wrong_script_code;
mod poc_sec_04_leaf_selection;
mod poc_sec_05_keypath_skip_ignored;
mod poc_sec_06_sign_signs_stored_digest;
mod poc_sec_07_untrusted_deserialization;
mod poc_sec_08_multiple_recover_outputs;
mod poc_sec_09_csv_sequence_mismatch;
mod poc_sec_10_winternitz_keep_message_unspendable;
mod poc_sec_11_external_txid_dropped;
mod poc_sec_12_amount_invariants;
mod poc_sec_13_add_connection_not_atomic;
mod poc_sec_14_colon_in_tx_name;
mod poc_sec_16_studio_yaml_path_traversal;
mod poc_sec_17_speedup_input_value_burned;
mod poc_sec_18_index_getter_panics;
mod poc_sec_19_kickoff_missing_trailing_true;
mod poc_sec_20_stage3_selection_key_overwritten;
