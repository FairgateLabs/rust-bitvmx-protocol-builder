//! SEC-16: Studio YAML export writes `<output_dir>/<protocol_name>.yaml` with the raw
//! protocol name (`Path::join`). A name with `../` (or an absolute path) escapes the
//! export directory. `Protocol::visualize()` triggers this automatically whenever
//! PROTOCOL_BUILDER_EXPORT_DIR is set.
//!
//! FAILS while the finding reproduces.

use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    graph::studio_yaml::StudioExportSettings,
    tests::utils::{TemporaryDir, TestContext},
};

#[test]
fn poc_sec_16_studio_yaml_path_traversal() {
    let tc = TestContext::new("poc_sec_16").unwrap();
    let k = tc.key_manager().derive_keypair(BitcoinKeyType::P2wpkh, 0).unwrap();
    let root = TemporaryDir::new("poc_sec_16_root");
    let export_dir = root.path("exports");
    let escaped = root.path("escaped_sec_16.yaml");

    let mut p = Protocol::new("../escaped_sec_16");
    ProtocolBuilder {}.add_p2wpkh_output(&mut p, "tx", 1_000, &k).unwrap();
    let r = p.export_studio_yaml(StudioExportSettings::default().with_output_dir(&export_dir));
    println!("export result ok={} ; file written outside export dir: {} ({})", r.is_ok(), escaped.exists(), escaped.display());
    assert!(!escaped.exists(), "export escaped the configured directory");
}
