use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use fw_manifest_guard::demo::{make_malleable_ed25519_sig, run_demo};
use fw_manifest_guard::model::{AuditReport, FlashRegion, RootPolicy, Severity, TrustedKey};
use fw_manifest_guard::rules::{to_sarif, RULES};
use fw_manifest_guard::strict_json::{
    canonical_signing_bytes_from_serde, parse_strict_json_bytes, StrictJsonError, MAX_JSON_BYTES,
};
use fw_manifest_guard::verifier::{
    audit_directory, check_root_policy, load_root_policy_bytes, verify_manifest_bytes,
    VerifyOptions,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const FIXED_NOW: i64 = 1_797_696_000;

fn key_from_label(label: &str) -> SigningKey {
    let hash = Sha256::digest(label.as_bytes());
    let seed: [u8; 32] = hash.into();
    SigningKey::from_bytes(&seed)
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 6];
    getrandom::getrandom(&mut nonce).expect("csprng");
    let dir = std::env::temp_dir().join(format!("fmg-test-{tag}-{}", hex::encode(nonce)));
    fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

struct CleanupGuard(PathBuf);
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_root_and_keys() -> (RootPolicy, SigningKey, SigningKey, SigningKey) {
    let k1 = key_from_label("test-signer-alpha");
    let k2 = key_from_label("test-signer-beta");
    let k3 = key_from_label("test-signer-revoked");
    let root = RootPolicy {
        schema_version: 1,
        trusted_keys: vec![
            TrustedKey {
                key_id: "k1".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k1.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: false,
            },
            TrustedKey {
                key_id: "k2".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k2.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: false,
            },
            TrustedKey {
                key_id: "k3".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k3.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: true,
            },
        ],
        threshold: 2,
        allowed_device_classes: vec!["ilo-node".to_string()],
        allowed_hardware_compat: vec!["rev-a".to_string(), "rev-b".to_string()],
        flash_regions: vec![
            FlashRegion {
                name: "boot".to_string(),
                base_offset: 0,
                size_bytes: 65536,
            },
            FlashRegion {
                name: "app".to_string(),
                base_offset: 65536,
                size_bytes: 1_048_576,
            },
        ],
        min_sequence_number: 10,
        min_security_version: 5,
        max_manifest_ttl_secs: 7 * 24 * 3600,
        max_payload_bytes: 1_048_576,
        max_decompression_ratio: 10,
        reference_time_epoch: FIXED_NOW,
        allow_unsigned: false,
    };
    (root, k1, k2, k3)
}

fn sign_manifest(mut val: Value, signers: &[(&str, &SigningKey)]) -> Vec<u8> {
    let obj = val.as_object_mut().expect("object");
    obj.remove("signatures");
    let signing_bytes =
        canonical_signing_bytes_from_serde(&Value::Object(obj.clone())).expect("canonical");
    let mut sigs = Vec::new();
    for (id, sk) in signers {
        let sig = sk.sign(&signing_bytes);
        sigs.push(json!({
            "key_id": id,
            "alg": "Ed25519",
            "sig_hex": hex::encode(sig.to_bytes())
        }));
    }
    obj.insert("signatures".to_string(), Value::Array(sigs));
    serde_json::to_vec(&val).expect("serialize")
}

fn base_manifest(payload_sha: &str, payload_len: u64) -> Value {
    json!({
        "schema_version": 1,
        "manifest_id": "m-100",
        "device_class": "ilo-node",
        "hardware_compat": ["rev-a"],
        "sequence_number": 10,
        "security_version": 5,
        "firmware_version": "2.1.0",
        "issued_at_epoch": FIXED_NOW - 10,
        "expires_at_epoch": FIXED_NOW + 3600,
        "payloads": [
            {
                "target_path": "fw/image.bin",
                "size_bytes": payload_len,
                "sha256": payload_sha,
                "flash_offset": 65536,
                "image_region": "app",
                "compression": "none",
                "declared_uncompressed_bytes": payload_len
            }
        ],
        "signatures": []
    })
}

fn rule_ids(findings: &[fw_manifest_guard::model::Finding]) -> Vec<String> {
    findings.iter().map(|f| f.rule_id.clone()).collect()
}

#[test]
fn valid_manifest_and_payload_pass_cleanly() {
    let (root, k1, k2, _) = build_root_and_keys();
    let dir = make_temp_dir("clean");
    let _guard = CleanupGuard(dir.clone());
    fs::create_dir_all(dir.join("fw")).unwrap();
    let data = b"hello firmware payload";
    fs::write(dir.join("fw/image.bin"), data).unwrap();
    let sha = hex::encode(Sha256::digest(data));

    let raw = sign_manifest(base_manifest(&sha, data.len() as u64), &[("k1", &k1), ("k2", &k2)]);
    let opts = VerifyOptions {
        payload_dir: Some(dir),
        now_epoch: Some(FIXED_NOW),
        installed_version: Some("2.0.0".to_string()),
    };
    let findings = verify_manifest_bytes(&root, "root.json", &raw, "manifest.json", &opts).unwrap();
    assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
}

#[test]
fn fmg001_and_fmg002_block_unsigned_dup_revoked_alg_and_malleable_sig() {
    let (root, k1, k2, k3) = build_root_and_keys();
    let sha = hex::encode(Sha256::digest(b"abc"));
    let base = base_manifest(&sha, 3);
    let opts = VerifyOptions::default();

    // Unsigned
    let unsigned = serde_json::to_vec(&base).unwrap();
    let f_unsigned = verify_manifest_bytes(&root, "r", &unsigned, "m", &opts).unwrap();
    assert!(rule_ids(&f_unsigned).contains(&"FMG001".to_string()));

    // Duplicate signer key_id
    let dup = sign_manifest(base.clone(), &[("k1", &k1), ("k1", &k1)]);
    let f_dup = verify_manifest_bytes(&root, "r", &dup, "m", &opts).unwrap();
    assert!(rule_ids(&f_dup).contains(&"FMG001".to_string()));

    // Revoked key
    let rev = sign_manifest(base.clone(), &[("k1", &k1), ("k3", &k3)]);
    let f_rev = verify_manifest_bytes(&root, "r", &rev, "m", &opts).unwrap();
    assert!(rule_ids(&f_rev).contains(&"FMG002".to_string()));
    assert!(rule_ids(&f_rev).contains(&"FMG001".to_string()));

    // Unsupported algorithm case mismatch
    let mut bad_alg: Value =
        serde_json::from_slice(&sign_manifest(base.clone(), &[("k1", &k1), ("k2", &k2)])).unwrap();
    bad_alg["signatures"][0]["alg"] = json!("ed25519");
    let f_alg =
        verify_manifest_bytes(&root, "r", &serde_json::to_vec(&bad_alg).unwrap(), "m", &opts)
            .unwrap();
    assert!(rule_ids(&f_alg).contains(&"FMG002".to_string()));

    // Malleable signature S' = S + L (verify_strict rejects non-canonical scalar)
    let mut mall: Value =
        serde_json::from_slice(&sign_manifest(base, &[("k1", &k1), ("k2", &k2)])).unwrap();
    let orig_hex = mall["signatures"][1]["sig_hex"].as_str().unwrap();
    let orig_bytes: [u8; 64] = hex::decode(orig_hex).unwrap().try_into().unwrap();
    let mall_bytes = make_malleable_ed25519_sig(&orig_bytes);
    assert_ne!(orig_bytes, mall_bytes);
    mall["signatures"][1]["sig_hex"] = json!(hex::encode(mall_bytes));
    let f_mall =
        verify_manifest_bytes(&root, "r", &serde_json::to_vec(&mall).unwrap(), "m", &opts).unwrap();
    assert!(rule_ids(&f_mall).contains(&"FMG002".to_string()));
    assert!(rule_ids(&f_mall).contains(&"FMG001".to_string()));
}

#[test]
fn fmg003_fmg004_fmg005_cover_rollback_freeze_and_compat() {
    let (root, k1, k2, _) = build_root_and_keys();
    let sha = hex::encode(Sha256::digest(b"abc"));
    let mut m = base_manifest(&sha, 3);
    m["sequence_number"] = json!(9);
    m["security_version"] = json!(4);
    m["issued_at_epoch"] = json!(FIXED_NOW + 301);
    m["expires_at_epoch"] = json!(FIXED_NOW + 2_000_000);
    m["device_class"] = json!("wrong-device");
    m["hardware_compat"] = json!(["rev-a", "rev-rogue"]);

    let raw = sign_manifest(m, &[("k1", &k1), ("k2", &k2)]);
    let findings =
        verify_manifest_bytes(&root, "r", &raw, "m", &VerifyOptions::default()).unwrap();
    let ids = rule_ids(&findings);
    assert!(ids.contains(&"FMG003".to_string()));
    assert!(ids.contains(&"FMG004".to_string()));
    assert!(ids.contains(&"FMG005".to_string()));

    // Expired manifest
    let mut expired = base_manifest(&sha, 3);
    expired["issued_at_epoch"] = json!(FIXED_NOW - 100);
    expired["expires_at_epoch"] = json!(FIXED_NOW);
    let raw_exp = sign_manifest(expired, &[("k1", &k1), ("k2", &k2)]);
    let f_exp =
        verify_manifest_bytes(&root, "r", &raw_exp, "m", &VerifyOptions::default()).unwrap();
    assert!(rule_ids(&f_exp).contains(&"FMG004".to_string()));
}

#[test]
fn fmg006_blocks_traversal_windows_names_ads_and_duplicates() {
    let (root, k1, k2, _) = build_root_and_keys();
    let sha = hex::encode(Sha256::digest(b"abc"));
    let bad_paths = [
        "../secret.bin",
        "/abs/fw.bin",
        "dir\\fw.bin",
        "C:/win/fw.bin",
        "fw.bin:stream",
        "fw\u{0000}.bin",
        "sub/CON.bin",
        "sub/lpt9.img",
        "sub/NUL",
        "sub/trailing.",
    ];
    for p in bad_paths {
        let mut m = base_manifest(&sha, 3);
        m["payloads"][0]["target_path"] = json!(p);
        let raw = sign_manifest(m, &[("k1", &k1), ("k2", &k2)]);
        let findings =
            verify_manifest_bytes(&root, "r", &raw, "m", &VerifyOptions::default()).unwrap();
        assert!(
            rule_ids(&findings).contains(&"FMG006".to_string()),
            "expected FMG006 for path '{p}'"
        );
    }

    // Duplicate target_path (case-insensitive)
    let mut dup = base_manifest(&sha, 3);
    dup["payloads"].as_array_mut().unwrap().push(json!({
        "target_path": "FW/IMAGE.BIN",
        "size_bytes": 3,
        "sha256": sha,
        "flash_offset": 65540,
        "image_region": "app",
        "compression": "none",
        "declared_uncompressed_bytes": 3
    }));
    let raw_dup = sign_manifest(dup, &[("k1", &k1), ("k2", &k2)]);
    let f_dup =
        verify_manifest_bytes(&root, "r", &raw_dup, "m", &VerifyOptions::default()).unwrap();
    assert!(rule_ids(&f_dup).contains(&"FMG006".to_string()));
}

#[test]
fn fmg007_blocks_overflow_unknown_oob_and_overlap() {
    let (root, k1, k2, _) = build_root_and_keys();
    let sha = hex::encode(Sha256::digest(b"abcd"));
    let mut m = base_manifest(&sha, 4);
    m["payloads"] = json!([
        {
            "target_path": "a.bin",
            "size_bytes": 16,
            "sha256": sha,
            "flash_offset": u64::MAX - 4,
            "image_region": "app",
            "compression": "none",
            "declared_uncompressed_bytes": 16
        },
        {
            "target_path": "b.bin",
            "size_bytes": 16,
            "sha256": sha,
            "flash_offset": 0,
            "image_region": "unknown",
            "compression": "none",
            "declared_uncompressed_bytes": 16
        },
        {
            "target_path": "c.bin",
            "size_bytes": 64,
            "sha256": sha,
            "flash_offset": 65536,
            "image_region": "app",
            "compression": "none",
            "declared_uncompressed_bytes": 64
        },
        {
            "target_path": "d.bin",
            "size_bytes": 64,
            "sha256": sha,
            "flash_offset": 65568,
            "image_region": "app",
            "compression": "none",
            "declared_uncompressed_bytes": 64
        }
    ]);
    let raw = sign_manifest(m, &[("k1", &k1), ("k2", &k2)]);
    let findings =
        verify_manifest_bytes(&root, "r", &raw, "m", &VerifyOptions::default()).unwrap();
    let fmg007_count = findings.iter().filter(|f| f.rule_id == "FMG007").count();
    assert!(
        fmg007_count >= 3,
        "expected overflow + unknown + overlap FMG007 findings, got {findings:?}"
    );
}

#[test]
fn fmg008_blocks_zero_oversize_bomb_and_bad_sha256() {
    let (root, k1, k2, _) = build_root_and_keys();
    let mut m = base_manifest("zz-not-hex", 0);
    m["payloads"][0]["compression"] = json!("gzip");
    m["payloads"][0]["declared_uncompressed_bytes"] = json!(500);
    let raw = sign_manifest(m, &[("k1", &k1), ("k2", &k2)]);
    let f = verify_manifest_bytes(&root, "r", &raw, "m", &VerifyOptions::default()).unwrap();
    assert!(rule_ids(&f).contains(&"FMG008".to_string()));

    let valid_sha = hex::encode(Sha256::digest(b"abc"));
    let mut bomb = base_manifest(&valid_sha, 10);
    bomb["payloads"][0]["compression"] = json!("zstd");
    bomb["payloads"][0]["declared_uncompressed_bytes"] = json!(101); // 10.1x > 10x
    let raw_bomb = sign_manifest(bomb, &[("k1", &k1), ("k2", &k2)]);
    let f_bomb =
        verify_manifest_bytes(&root, "r", &raw_bomb, "m", &VerifyOptions::default()).unwrap();
    assert!(
        rule_ids(&f_bomb).contains(&"FMG008".to_string()),
        "integer-safe ratio check must catch 101 > 10*10"
    );
}

#[test]
fn fmg009_strict_json_parser_blocks_confusion_vectors() {
    // Escaped duplicate key
    let dup = br#"{"a":1,"\u0061":2}"#;
    assert!(matches!(
        parse_strict_json_bytes(dup, MAX_JSON_BYTES),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Excess nesting depth (>32)
    let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
    assert!(matches!(
        parse_strict_json_bytes(deep.as_bytes(), MAX_JSON_BYTES),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Float rejected
    assert!(matches!(
        parse_strict_json_bytes(br#"{"v":1.5}"#, MAX_JSON_BYTES),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Trailing garbage rejected
    assert!(matches!(
        parse_strict_json_bytes(br#"{"v":1} trailing"#, MAX_JSON_BYTES),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Oversized input rejected
    assert!(matches!(
        parse_strict_json_bytes(br#"{"v":1}"#, 4),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Valid UTF-16 surrogate pair accepted
    assert!(parse_strict_json_bytes(br#"{"s":"\uD83D\uDE00"}"#, MAX_JSON_BYTES).is_ok());

    // Negative zero rejected
    assert!(matches!(
        parse_strict_json_bytes(br#"{"z":-0}"#, MAX_JSON_BYTES),
        Err(StrictJsonError::PolicyViolation(_))
    ));

    // Verifier turns policy violation into FMG009 finding
    let (root, _, _, _) = build_root_and_keys();
    let f = verify_manifest_bytes(&root, "r", dup, "dup.json", &VerifyOptions::default()).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "FMG009");
    assert_eq!(f[0].level, Severity::Error);
}

#[test]
fn fmg010_catches_missing_size_and_digest_mismatch() {
    let (root, k1, k2, _) = build_root_and_keys();
    let dir = make_temp_dir("artifact");
    let _guard = CleanupGuard(dir.clone());
    fs::create_dir_all(dir.join("fw")).unwrap();
    let good = b"real-image-bytes";
    let sha = hex::encode(Sha256::digest(good));
    let raw = sign_manifest(base_manifest(&sha, good.len() as u64), &[("k1", &k1), ("k2", &k2)]);
    let opts = VerifyOptions {
        payload_dir: Some(dir.clone()),
        now_epoch: Some(FIXED_NOW),
        installed_version: None,
    };

    // Missing artifact
    let f_miss = verify_manifest_bytes(&root, "r", &raw, "m", &opts).unwrap();
    assert!(rule_ids(&f_miss).contains(&"FMG010".to_string()));

    // Wrong bytes / size mismatch
    fs::write(dir.join("fw/image.bin"), b"corrupt").unwrap();
    let f_bad = verify_manifest_bytes(&root, "r", &raw, "m", &opts).unwrap();
    let count = f_bad.iter().filter(|x| x.rule_id == "FMG010").count();
    assert_eq!(count, 2, "expected size and sha256 FMG010 findings");
}

#[test]
fn fmg011_and_fmg012_cover_weak_root_semver_and_extension_fields() {
    let (mut root, k1, k2, _) = build_root_and_keys();
    root.allow_unsigned = true;
    root.threshold = 1;
    root.max_manifest_ttl_secs = 400 * 24 * 3600;
    root.max_decompression_ratio = 50;
    root.trusted_keys.push(root.trusted_keys[0].clone()); // duplicate key_id
    let root_findings = check_root_policy(&root, "weak.json");
    assert!(root_findings
        .iter()
        .any(|f| f.rule_id == "FMG011" && f.level == Severity::Error));
    assert!(root_findings
        .iter()
        .filter(|f| f.rule_id == "FMG011" && f.level == Severity::Warning)
        .count()
        >= 3);

    // Clean root + metadata notes (downgrade semver + unknown field)
    let (clean_root, _, _, _) = build_root_and_keys();
    let sha = hex::encode(Sha256::digest(b"abc"));
    let mut m = base_manifest(&sha, 3);
    m["custom_ext"] = json!("vendor-tag");
    let raw = sign_manifest(m, &[("k1", &k1), ("k2", &k2)]);
    let opts = VerifyOptions {
        payload_dir: None,
        now_epoch: Some(FIXED_NOW),
        installed_version: Some("3.0.0".to_string()),
    };
    let findings = verify_manifest_bytes(&clean_root, "r", &raw, "m", &opts).unwrap();
    let notes: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "FMG012" && f.level == Severity::Note)
        .collect();
    assert_eq!(notes.len(), 2, "expected downgrade note + unknown extension note");
}

#[test]
fn load_root_policy_rejects_bad_schema_and_audit_dir_handles_mixed_files() {
    assert!(load_root_policy_bytes(br#"{"schema_version":2}"#, "bad.json").is_err());
    let (root, k1, k2, _) = build_root_and_keys();
    let dir = make_temp_dir("audit");
    let _guard = CleanupGuard(dir.clone());
    let sha = hex::encode(Sha256::digest(b"abc"));
    let ok_bytes = sign_manifest(base_manifest(&sha, 3), &[("k1", &k1), ("k2", &k2)]);
    fs::write(dir.join("01_clean.json"), ok_bytes).unwrap();
    fs::write(dir.join("02_dup.json"), br#"{"a":1,"a":2}"#).unwrap();
    fs::write(dir.join("ignore.txt"), b"not json").unwrap();

    let res = audit_directory(&root, PathBuf::from("root.json").as_path(), &dir, &VerifyOptions::default())
        .unwrap();
    assert_eq!(res.files_scanned, 2);
    assert!(res.findings.iter().any(|f| f.rule_id == "FMG009"));

    let report = AuditReport::new("audit-dir", "dir", res.files_scanned, res.symlinks_skipped, res.findings, true);
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().len(), 12);
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), report.findings.len());
}

#[test]
fn demo_and_cli_binary_exit_codes() {
    let demo = run_demo().expect("demo");
    assert_eq!(demo.false_positives, 0);
    assert_eq!(demo.guard_missed_attacks, 0);
    assert!(demo.guard_caught_attacks >= 10);
    assert!(demo.temp_dir_cleaned);
    assert_eq!(RULES.len(), 12);

    let bin = env!("CARGO_BIN_EXE_fw-manifest-guard");
    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), env!("CARGO_PKG_VERSION"));

    let missing = Command::new(bin)
        .args(["verify", "--root", "does-not-exist-root.json", "--manifest", "does-not-exist.json"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
}
