use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::model::{FlashRegion, RootPolicy, Severity, TrustedKey};
use crate::strict_json::canonical_signing_bytes_from_serde;
use crate::verifier::{verify_manifest_bytes, VerifyOptions};

/// Ed25519 basepoint order L in little-endian bytes:
/// 2^252 + 27742317777372353535851937790883648493.
const ED25519_GROUP_ORDER_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Debug, Clone, Serialize)]
pub struct DemoScenarioResult {
    pub name: String,
    pub kind: &'static str,
    pub expected_rule: Option<String>,
    pub naive_accepted: bool,
    pub guard_accepted: bool,
    pub guard_rules_triggered: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DemoReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub ephemeral_keys_generated: usize,
    pub benign_count: usize,
    pub false_positives: usize,
    pub attack_count: usize,
    pub naive_accepted_attacks: usize,
    pub guard_caught_attacks: usize,
    pub guard_missed_attacks: usize,
    pub rules_exercised: Vec<String>,
    pub temp_dir_cleaned: bool,
    pub scenarios: Vec<DemoScenarioResult>,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Result<Self, String> {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("CSPRNG error: {e}"))?;
        let path = std::env::temp_dir().join(format!("fw-manifest-guard-demo-{}", hex::encode(nonce)));
        fs::create_dir_all(&path).map_err(|e| format!("failed to create temp dir: {e}"))?;
        Ok(Self { path })
    }

    fn cleanup(self) -> bool {
        let _ = fs::remove_dir_all(&self.path);
        !self.path.exists()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn generate_ephemeral_key() -> Result<SigningKey, String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn sign_manifest_value(value: &Value, keys: &[(&str, &SigningKey)]) -> Result<Vec<u8>, String> {
    let mut obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "manifest must be a JSON object".to_string())?;
    obj.remove("signatures");
    let signing_bytes = canonical_signing_bytes_from_serde(&Value::Object(obj.clone()))
        .map_err(|e| e.to_string())?;
    let mut sigs = Vec::with_capacity(keys.len());
    for (key_id, sk) in keys {
        let sig = sk.sign(&signing_bytes);
        sigs.push(json!({
            "key_id": key_id,
            "alg": "Ed25519",
            "sig_hex": hex::encode(sig.to_bytes())
        }));
    }
    obj.insert("signatures".to_string(), Value::Array(sigs));
    serde_json::to_vec(&Value::Object(obj)).map_err(|e| e.to_string())
}

pub fn make_malleable_ed25519_sig(sig_bytes: &[u8; 64]) -> [u8; 64] {
    let mut out = *sig_bytes;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(ED25519_GROUP_ORDER_L[i]) + carry;
        out[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

/// Intentionally weak baseline updater simulation:
/// - Checks only signatures.len() >= threshold (ignores duplicate key_id, revocation, strictness).
/// - Skips anti-rollback, TTL/freshness, device compatibility, target_path, flash overflow/overlap,
///   decompression ratio, strict duplicate-key JSON parsing, and disk artifact re-hashing.
fn naive_updater_accepts(root: &RootPolicy, raw_json: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(raw_json) else {
        return false;
    };
    let sig_count = val
        .get("signatures")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    sig_count >= root.threshold
}

fn build_base_manifest(sha256_hex: &str, size_bytes: u64, now: i64) -> Value {
    json!({
        "schema_version": 1,
        "manifest_id": "demo-fw-2026-001",
        "device_class": "bmc-node-a",
        "hardware_compat": ["hw-rev-1"],
        "sequence_number": 12,
        "security_version": 4,
        "firmware_version": "2.4.0",
        "issued_at_epoch": now - 60,
        "expires_at_epoch": now + 3600,
        "payloads": [
            {
                "target_path": "images/fw.bin",
                "size_bytes": size_bytes,
                "sha256": sha256_hex,
                "flash_offset": 65536,
                "image_region": "fw-main",
                "compression": "none",
                "declared_uncompressed_bytes": size_bytes
            }
        ],
        "signatures": []
    })
}

fn eval_scenario(
    name: &str,
    kind: &'static str,
    expected_rule: Option<&str>,
    root: &RootPolicy,
    manifest_bytes: &[u8],
    payload_dir: &Path,
    now: i64,
) -> Result<DemoScenarioResult, String> {
    let opts = VerifyOptions {
        payload_dir: Some(payload_dir.to_path_buf()),
        now_epoch: Some(now),
        installed_version: None,
    };
    let findings = verify_manifest_bytes(root, "demo-root.json", manifest_bytes, name, &opts)
        .map_err(|e| format!("scenario '{name}' unexpectedly errored: {e}"))?;
    let mut rules: BTreeSet<String> = BTreeSet::new();
    let mut has_error = false;
    for f in &findings {
        if f.level == Severity::Error {
            has_error = true;
        }
        rules.insert(f.rule_id.clone());
    }
    let naive_accepted = naive_updater_accepts(root, manifest_bytes);
    Ok(DemoScenarioResult {
        name: name.to_string(),
        kind,
        expected_rule: expected_rule.map(str::to_string),
        naive_accepted,
        guard_accepted: !has_error,
        guard_rules_triggered: rules.into_iter().collect(),
    })
}

pub fn run_demo() -> Result<DemoReport, String> {
    let temp = TempDirGuard::new()?;
    let payload_dir = temp.path.join("payloads");
    let images_dir = payload_dir.join("images");
    fs::create_dir_all(&images_dir).map_err(|e| format!("failed to create payload dir: {e}"))?;

    let fw_bytes = b"fw-manifest-guard synthetic firmware demo image v2.4.0 (non-secret)\n";
    let fw_path = images_dir.join("fw.bin");
    fs::write(&fw_path, fw_bytes).map_err(|e| format!("failed to write demo payload: {e}"))?;
    let fw_size = fw_bytes.len() as u64;
    let fw_sha = hex::encode(Sha256::digest(fw_bytes));

    let k1 = generate_ephemeral_key()?;
    let k2 = generate_ephemeral_key()?;
    let k3_revoked = generate_ephemeral_key()?;
    let now: i64 = 1_797_696_000;

    let root = RootPolicy {
        schema_version: 1,
        trusted_keys: vec![
            TrustedKey {
                key_id: "release-key-1".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k1.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: false,
            },
            TrustedKey {
                key_id: "release-key-2".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k2.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: false,
            },
            TrustedKey {
                key_id: "revoked-key-3".to_string(),
                alg: "Ed25519".to_string(),
                pub_key_hex: hex::encode(k3_revoked.verifying_key().to_bytes()),
                role: "release".to_string(),
                revoked: true,
            },
        ],
        threshold: 2,
        allowed_device_classes: vec!["bmc-node-a".to_string()],
        allowed_hardware_compat: vec!["hw-rev-1".to_string()],
        flash_regions: vec![FlashRegion {
            name: "fw-main".to_string(),
            base_offset: 65536,
            size_bytes: 1_048_576,
        }],
        min_sequence_number: 10,
        min_security_version: 3,
        max_manifest_ttl_secs: 604_800,
        max_payload_bytes: 1_048_576,
        max_decompression_ratio: 10,
        reference_time_epoch: now,
        allow_unsigned: false,
    };

    let mut scenarios = Vec::new();
    let base = build_base_manifest(&fw_sha, fw_size, now);

    // 0. Benign valid 2-of-2 manifest + matching artifact.
    let benign_bytes = sign_manifest_value(&base, &[("release-key-1", &k1), ("release-key-2", &k2)])?;
    scenarios.push(eval_scenario(
        "benign_quorum_2of2",
        "benign",
        None,
        &root,
        &benign_bytes,
        &payload_dir,
        now,
    )?);

    // 1. FMG001: duplicate key_id used twice to fake quorum.
    let dup_key_sig = sign_manifest_value(&base, &[("release-key-1", &k1), ("release-key-1", &k1)])?;
    scenarios.push(eval_scenario(
        "fmg001_duplicate_signer_quorum",
        "attack",
        Some("FMG001"),
        &root,
        &dup_key_sig,
        &payload_dir,
        now,
    )?);

    // 2. FMG002: revoked signer used to meet threshold.
    let revoked_bytes = sign_manifest_value(
        &base,
        &[("release-key-1", &k1), ("revoked-key-3", &k3_revoked)],
    )?;
    scenarios.push(eval_scenario(
        "fmg002_revoked_signer",
        "attack",
        Some("FMG002"),
        &root,
        &revoked_bytes,
        &payload_dir,
        now,
    )?);

    // 3. FMG002: RFC 8032 malleable signature (S + L) rejected by verify_strict.
    let mut mall_val: Value = serde_json::from_slice(&benign_bytes).map_err(|e| e.to_string())?;
    let sig_hex_orig = mall_val["signatures"][1]["sig_hex"]
        .as_str()
        .ok_or_else(|| "missing sig_hex".to_string())?;
    let sig_raw: [u8; 64] = hex::decode(sig_hex_orig)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "unexpected sig len".to_string())?;
    let malleable = make_malleable_ed25519_sig(&sig_raw);
    mall_val["signatures"][1]["sig_hex"] = Value::String(hex::encode(malleable));
    let mall_bytes = serde_json::to_vec(&mall_val).map_err(|e| e.to_string())?;
    scenarios.push(eval_scenario(
        "fmg002_malleable_signature_s_plus_l",
        "attack",
        Some("FMG002"),
        &root,
        &mall_bytes,
        &payload_dir,
        now,
    )?);

    // 4. FMG003: anti-rollback violation.
    let mut rollback = base.clone();
    rollback["sequence_number"] = json!(5);
    rollback["security_version"] = json!(1);
    let rollback_bytes = sign_manifest_value(
        &rollback,
        &[("release-key-1", &k1), ("release-key-2", &k2)],
    )?;
    scenarios.push(eval_scenario(
        "fmg003_anti_rollback_downgrade",
        "attack",
        Some("FMG003"),
        &root,
        &rollback_bytes,
        &payload_dir,
        now,
    )?);

    // 5. FMG004: expired & excessive TTL.
    let mut expired = base.clone();
    expired["issued_at_epoch"] = json!(now - 2_000_000);
    expired["expires_at_epoch"] = json!(now - 100);
    let expired_bytes = sign_manifest_value(
        &expired,
        &[("release-key-1", &k1), ("release-key-2", &k2)],
    )?;
    scenarios.push(eval_scenario(
        "fmg004_expired_and_ttl",
        "attack",
        Some("FMG004"),
        &root,
        &expired_bytes,
        &payload_dir,
        now,
    )?);

    // 6. FMG005: cross-device mix-and-match.
    let mut cross_dev = base.clone();
    cross_dev["device_class"] = json!("bmc-other-rack");
    cross_dev["hardware_compat"] = json!(["hw-rev-9"]);
    let cross_bytes = sign_manifest_value(
        &cross_dev,
        &[("release-key-1", &k1), ("release-key-2", &k2)],
    )?;
    scenarios.push(eval_scenario(
        "fmg005_cross_device_mismatch",
        "attack",
        Some("FMG005"),
        &root,
        &cross_bytes,
        &payload_dir,
        now,
    )?);

    // 7. FMG006: unsafe traversal + Windows reserved name.
    let mut bad_path = base.clone();
    bad_path["payloads"][0]["target_path"] = json!("../etc/CON.bin");
    let bad_path_bytes = sign_manifest_value(
        &bad_path,
        &[("release-key-1", &k1), ("release-key-2", &k2)],
    )?;
    scenarios.push(eval_scenario(
        "fmg006_path_traversal_reserved",
        "attack",
        Some("FMG006"),
        &root,
        &bad_path_bytes,
        &payload_dir,
        now,
    )?);

    // 8. FMG007: flash offset u64 overflow.
    let mut overflow = base.clone();
    overflow["payloads"][0]["flash_offset"] = json!(u64::MAX - 10);
    let overflow_bytes = sign_manifest_value(
        &overflow,
        &[("release-key-1", &k1), ("release-key-2", &k2)],
    )?;
    scenarios.push(eval_scenario(
        "fmg007_flash_offset_overflow",
        "attack",
        Some("FMG007"),
        &root,
        &overflow_bytes,
        &payload_dir,
        now,
    )?);

    // 9. FMG008: decompression bomb ratio & invalid digest format.
    let mut bomb = base.clone();
    bomb["payloads"][0]["compression"] = json!("zstd");
    bomb["payloads"][0]["declared_uncompressed_bytes"] = json!(fw_size * 1000);
    bomb["payloads"][0]["sha256"] = json!("not-a-valid-sha256");
    let bomb_bytes =
        sign_manifest_value(&bomb, &[("release-key-1", &k1), ("release-key-2", &k2)])?;
    scenarios.push(eval_scenario(
        "fmg008_decompression_bomb_bad_digest",
        "attack",
        Some("FMG008"),
        &root,
        &bomb_bytes,
        &payload_dir,
        now,
    )?);

    // 10. FMG009: duplicate JSON key parser confusion.
    let benign_str = String::from_utf8(benign_bytes.clone()).map_err(|e| e.to_string())?;
    let dup_json = benign_str.replacen(
        "\"sequence_number\":12",
        "\"sequence_number\":1,\"sequence_number\":12",
        1,
    );
    scenarios.push(eval_scenario(
        "fmg009_duplicate_json_key",
        "attack",
        Some("FMG009"),
        &root,
        dup_json.as_bytes(),
        &payload_dir,
        now,
    )?);

    // 11. FMG010: tampered local payload artifact on disk.
    let mut tampered_fw = fw_bytes.to_vec();
    tampered_fw[0] ^= 0x01;
    fs::write(&fw_path, &tampered_fw).map_err(|e| format!("failed to tamper demo payload: {e}"))?;
    scenarios.push(eval_scenario(
        "fmg010_tampered_payload_artifact",
        "attack",
        Some("FMG010"),
        &root,
        &benign_bytes,
        &payload_dir,
        now,
    )?);

    let temp_dir_cleaned = temp.cleanup();

    let mut benign_count = 0usize;
    let mut false_positives = 0usize;
    let mut attack_count = 0usize;
    let mut naive_accepted_attacks = 0usize;
    let mut guard_caught_attacks = 0usize;
    let mut guard_missed_attacks = 0usize;
    let mut rules_exercised = BTreeSet::new();

    for sc in &scenarios {
        for r in &sc.guard_rules_triggered {
            rules_exercised.insert(r.clone());
        }
        if sc.kind == "benign" {
            benign_count += 1;
            if !sc.guard_accepted {
                false_positives += 1;
            }
        } else {
            attack_count += 1;
            if sc.naive_accepted {
                naive_accepted_attacks += 1;
            }
            let matched_expected = sc
                .expected_rule
                .as_ref()
                .map(|r| sc.guard_rules_triggered.contains(r))
                .unwrap_or(true);
            if !sc.guard_accepted && matched_expected {
                guard_caught_attacks += 1;
            } else {
                guard_missed_attacks += 1;
            }
        }
    }

    Ok(DemoReport {
        tool: "fw-manifest-guard",
        version: crate::VERSION,
        ephemeral_keys_generated: 3,
        benign_count,
        false_positives,
        attack_count,
        naive_accepted_attacks,
        guard_caught_attacks,
        guard_missed_attacks,
        rules_exercised: rules_exercised.into_iter().collect(),
        temp_dir_cleaned,
        scenarios,
    })
}
