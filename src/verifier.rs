use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::model::{
    normalize_location, Finding, RootPolicy, Severity, TrustedKey, UpdateManifest,
};
use crate::strict_json::{
    manifest_signing_bytes, parse_strict_json_bytes, read_bounded_file, StrictJsonError,
    StrictValue, MAX_JSON_BYTES,
};

const MAX_CLOCK_SKEW_SECS: i128 = 300;
const MAX_RECOMMENDED_TTL_SECS: u64 = 365 * 24 * 3600;
const MAX_RECOMMENDED_DECOMP_RATIO: u64 = 20;
const MAX_AUDIT_DEPTH: usize = 8;
const STREAM_BUF_BYTES: usize = 64 * 1024;

const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone)]
pub enum VerifyError {
    Io(String),
    MalformedInput(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Io(m) => write!(f, "IO error: {m}"),
            VerifyError::MalformedInput(m) => write!(f, "malformed input: {m}"),
        }
    }
}

impl std::error::Error for VerifyError {}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub payload_dir: Option<PathBuf>,
    pub now_epoch: Option<i64>,
    pub installed_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditDirResult {
    pub files_scanned: usize,
    pub symlinks_skipped: usize,
    pub findings: Vec<Finding>,
}

pub fn load_root_policy_file(path: &Path) -> Result<(RootPolicy, Vec<Finding>), VerifyError> {
    let bytes = read_bounded_file(path, MAX_JSON_BYTES).map_err(|e| match e {
        StrictJsonError::Io(m) => VerifyError::Io(format!("{}: {m}", path.display())),
        other => VerifyError::MalformedInput(format!("{}: {other}", path.display())),
    })?;
    load_root_policy_bytes(&bytes, &path.to_string_lossy())
}

pub fn load_root_policy_bytes(
    bytes: &[u8],
    location: &str,
) -> Result<(RootPolicy, Vec<Finding>), VerifyError> {
    let strict = match parse_strict_json_bytes(bytes, MAX_JSON_BYTES) {
        Ok(v) => v,
        Err(StrictJsonError::PolicyViolation(msg)) => {
            return Err(VerifyError::MalformedInput(format!(
                "root policy violates strict JSON rules (FMG009): {msg}"
            )));
        }
        Err(StrictJsonError::Syntax(msg)) => {
            return Err(VerifyError::MalformedInput(format!(
                "root policy JSON syntax error: {msg}"
            )));
        }
        Err(StrictJsonError::Io(msg)) => return Err(VerifyError::Io(msg)),
    };
    let policy: RootPolicy = serde_json::from_value(strict.to_serde_value()).map_err(|e| {
        VerifyError::MalformedInput(format!("root policy schema mismatch: {e}"))
    })?;
    if policy.schema_version != 1 {
        return Err(VerifyError::MalformedInput(format!(
            "unsupported root policy schema_version {} (expected 1)",
            policy.schema_version
        )));
    }
    let findings = check_root_policy(&policy, location);
    Ok((policy, findings))
}

pub fn check_root_policy(policy: &RootPolicy, location: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let loc = normalize_location(location);

    if policy.allow_unsigned {
        findings.push(Finding::new(
            "FMG011",
            Severity::Error,
            "root policy sets allow_unsigned=true, disabling signature enforcement",
            &loc,
        ));
    }

    if policy.threshold == 0 {
        findings.push(Finding::new(
            "FMG011",
            Severity::Warning,
            "root policy quorum threshold is 0 (no signatures required by threshold)",
            &loc,
        ));
    } else if policy.threshold < 2 {
        findings.push(
            Finding::new(
                "FMG011",
                Severity::Warning,
                "root policy quorum threshold is below recommended minimum of 2",
                &loc,
            )
            .with_detail(format!("threshold={}", policy.threshold)),
        );
    }

    if policy.max_manifest_ttl_secs > MAX_RECOMMENDED_TTL_SECS {
        findings.push(
            Finding::new(
                "FMG011",
                Severity::Warning,
                "root policy max_manifest_ttl_secs exceeds 365 days",
                &loc,
            )
            .with_detail(format!("max_manifest_ttl_secs={}", policy.max_manifest_ttl_secs)),
        );
    }

    if policy.max_decompression_ratio > MAX_RECOMMENDED_DECOMP_RATIO {
        findings.push(
            Finding::new(
                "FMG011",
                Severity::Warning,
                "root policy max_decompression_ratio exceeds recommended limit of 20",
                &loc,
            )
            .with_detail(format!(
                "max_decompression_ratio={}",
                policy.max_decompression_ratio
            )),
        );
    }

    let mut key_counts: HashMap<&str, usize> = HashMap::new();
    for k in &policy.trusted_keys {
        *key_counts.entry(k.key_id.as_str()).or_insert(0) += 1;
    }

    let mut active_unique_valid = HashSet::new();
    let mut dup_reported = HashSet::new();

    for key in &policy.trusted_keys {
        if key.key_id.trim().is_empty() {
            findings.push(Finding::new(
                "FMG002",
                Severity::Error,
                "root policy contains a trusted key with empty key_id",
                &loc,
            ));
            continue;
        }
        let count = key_counts.get(key.key_id.as_str()).copied().unwrap_or(0);
        if count > 1 && dup_reported.insert(key.key_id.as_str()) {
            findings.push(
                Finding::new(
                    "FMG011",
                    Severity::Warning,
                    "root policy contains duplicate key_id entries",
                    &loc,
                )
                .with_detail(format!("key_id={}, count={count}", key.key_id)),
            );
        }

        let valid_key = parse_trusted_ed25519_key(key);
        if let Err(reason) = valid_key {
            findings.push(
                Finding::new(
                    "FMG002",
                    Severity::Error,
                    format!("trusted root key '{}' is invalid: {reason}", key.key_id),
                    &loc,
                )
                .with_detail(format!("alg={}", key.alg)),
            );
        } else if !key.revoked && count == 1 {
            active_unique_valid.insert(key.key_id.as_str());
        }
    }

    if active_unique_valid.len() < policy.threshold {
        findings.push(
            Finding::new(
                "FMG011",
                Severity::Warning,
                "root policy has fewer unique active valid Ed25519 keys than threshold",
                &loc,
            )
            .with_detail(format!(
                "active_valid={}, threshold={}",
                active_unique_valid.len(),
                policy.threshold
            )),
        );
    }

    let mut seen_regions = HashSet::new();
    let mut region_intervals: Vec<(u64, u64, &str)> = Vec::new();
    for region in &policy.flash_regions {
        if region.name.trim().is_empty() {
            findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                "root policy flash region has empty name",
                &loc,
            ));
            continue;
        }
        if !seen_regions.insert(region.name.as_str()) {
            findings.push(
                Finding::new(
                    "FMG007",
                    Severity::Error,
                    format!("root policy defines duplicate flash region '{}'", region.name),
                    &loc,
                ),
            );
        }
        if region.size_bytes == 0 {
            findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                format!("root policy flash region '{}' has zero size", region.name),
                &loc,
            ));
            continue;
        }
        match region.base_offset.checked_add(region.size_bytes) {
            Some(end) => region_intervals.push((region.base_offset, end, region.name.as_str())),
            None => findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                format!(
                    "root policy flash region '{}' overflows u64 (base={} size={})",
                    region.name, region.base_offset, region.size_bytes
                ),
                &loc,
            )),
        }
    }

    region_intervals.sort_by_key(|&(start, end, name)| (start, end, name));
    for pair in region_intervals.windows(2) {
        let (s1, e1, n1) = pair[0];
        let (s2, e2, n2) = pair[1];
        if e1 > s2 {
            findings.push(
                Finding::new(
                    "FMG007",
                    Severity::Error,
                    format!("root policy flash regions '{n1}' and '{n2}' overlap"),
                    &loc,
                )
                .with_detail(format!("[{s1}, {e1}) overlaps [{s2}, {e2})")),
            );
        }
    }

    findings
}

fn parse_trusted_ed25519_key(key: &TrustedKey) -> Result<VerifyingKey, String> {
    if key.alg != "Ed25519" {
        return Err(format!(
            "unsupported algorithm '{}' (expected exact 'Ed25519')",
            key.alg
        ));
    }
    let pk_bytes = decode_fixed_hex::<32>(&key.pub_key_hex, "public key")?;
    VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("invalid Ed25519 public key: {e}"))
}

fn decode_fixed_hex<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], String> {
    let expected_chars = N * 2;
    if raw.len() != expected_chars {
        return Err(format!(
            "invalid {label} hex length {} (expected {expected_chars})",
            raw.len()
        ));
    }
    let bytes = hex::decode(raw).map_err(|e| format!("invalid {label} hex: {e}"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn verify_manifest_file(
    root: &RootPolicy,
    root_loc: &str,
    manifest_path: &Path,
    opts: &VerifyOptions,
) -> Result<Vec<Finding>, VerifyError> {
    let loc = manifest_path.to_string_lossy().to_string();
    let bytes = match read_bounded_file(manifest_path, MAX_JSON_BYTES) {
        Ok(b) => b,
        Err(StrictJsonError::PolicyViolation(msg)) => {
            let mut findings = check_root_policy(root, root_loc);
            findings.push(Finding::new("FMG009", Severity::Error, msg, loc));
            return Ok(findings);
        }
        Err(StrictJsonError::Io(msg)) => {
            return Err(VerifyError::Io(format!("{}: {msg}", manifest_path.display())));
        }
        Err(StrictJsonError::Syntax(msg)) => {
            return Err(VerifyError::MalformedInput(format!(
                "{}: {msg}",
                manifest_path.display()
            )));
        }
    };
    if let Some(ref payload_dir) = opts.payload_dir {
        if !payload_dir.is_dir() {
            return Err(VerifyError::Io(format!(
                "payload directory does not exist or is not a directory: {}",
                payload_dir.display()
            )));
        }
    }
    verify_manifest_bytes(root, root_loc, &bytes, &loc, opts)
}

pub fn verify_manifest_bytes(
    root: &RootPolicy,
    root_loc: &str,
    manifest_bytes: &[u8],
    manifest_loc: &str,
    opts: &VerifyOptions,
) -> Result<Vec<Finding>, VerifyError> {
    let loc = normalize_location(manifest_loc);
    let mut findings = check_root_policy(root, root_loc);

    let strict_val = match parse_strict_json_bytes(manifest_bytes, MAX_JSON_BYTES) {
        Ok(v) => v,
        Err(StrictJsonError::PolicyViolation(msg)) => {
            findings.push(Finding::new("FMG009", Severity::Error, msg, loc));
            return Ok(findings);
        }
        Err(StrictJsonError::Syntax(msg)) => {
            return Err(VerifyError::MalformedInput(format!("{loc}: {msg}")));
        }
        Err(StrictJsonError::Io(msg)) => return Err(VerifyError::Io(msg)),
    };

    if !matches!(strict_val, StrictValue::Object(_)) {
        return Err(VerifyError::MalformedInput(format!(
            "{loc}: manifest root JSON value must be an object"
        )));
    }

    let signing_bytes = manifest_signing_bytes(&strict_val)
        .map_err(|e| VerifyError::MalformedInput(format!("{loc}: {e}")))?;

    let manifest: UpdateManifest = serde_json::from_value(strict_val.to_serde_value())
        .map_err(|e| VerifyError::MalformedInput(format!("{loc}: manifest schema mismatch: {e}")))?;

    if manifest.schema_version != 1 {
        return Err(VerifyError::MalformedInput(format!(
            "{loc}: unsupported manifest schema_version {} (expected 1)",
            manifest.schema_version
        )));
    }

    verify_signatures(root, &manifest, &signing_bytes, &loc, &mut findings);
    verify_anti_rollback(root, &manifest, &loc, &mut findings);
    verify_freshness_and_ttl(root, &manifest, opts.now_epoch, &loc, &mut findings);
    verify_device_compat(root, &manifest, &loc, &mut findings);
    let safe_payload_indices = verify_target_paths(&manifest, &loc, &mut findings);
    verify_flash_bounds(root, &manifest, &loc, &mut findings);
    verify_sizes_and_digests(root, &manifest, &loc, &mut findings);
    if let Some(ref payload_dir) = opts.payload_dir {
        verify_payload_artifacts(
            root,
            &manifest,
            &safe_payload_indices,
            payload_dir,
            &loc,
            &mut findings,
        );
    }
    verify_metadata_notes(&manifest, opts.installed_version.as_deref(), &loc, &mut findings);

    Ok(findings)
}

fn verify_signatures(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    signing_bytes: &[u8],
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let mut key_counts: HashMap<&str, usize> = HashMap::new();
    for k in &root.trusted_keys {
        *key_counts.entry(k.key_id.as_str()).or_insert(0) += 1;
    }
    let mut key_map: HashMap<&str, &TrustedKey> = HashMap::new();
    for k in &root.trusted_keys {
        if key_counts.get(k.key_id.as_str()).copied().unwrap_or(0) == 1 {
            key_map.insert(k.key_id.as_str(), k);
        }
    }

    if manifest.signatures.is_empty() {
        findings.push(Finding::new(
            "FMG001",
            Severity::Error,
            "manifest is unsigned (0 signatures provided)",
            loc,
        ));
        return;
    }

    let mut seen_sig_keys = HashSet::new();
    let mut valid_unique_signers = BTreeSet::new();

    for (idx, sig) in manifest.signatures.iter().enumerate() {
        if !seen_sig_keys.insert(sig.key_id.as_str()) {
            findings.push(
                Finding::new(
                    "FMG001",
                    Severity::Error,
                    format!(
                        "duplicate signature entry for key_id '{}'; duplicate signers count only once toward quorum",
                        sig.key_id
                    ),
                    loc,
                )
                .with_detail(format!("signature_index={idx}")),
            );
        }

        if sig.alg != "Ed25519" {
            findings.push(
                Finding::new(
                    "FMG002",
                    Severity::Error,
                    format!(
                        "signature #{idx} for key '{}' uses unsupported algorithm '{}' (expected exact 'Ed25519')",
                        sig.key_id, sig.alg
                    ),
                    loc,
                ),
            );
            continue;
        }

        let Some(trusted_key) = key_map.get(sig.key_id.as_str()).copied() else {
            let reason = if key_counts.get(sig.key_id.as_str()).copied().unwrap_or(0) > 1 {
                "ambiguous duplicate key_id in root policy"
            } else {
                "unknown key_id not present in root policy"
            };
            findings.push(Finding::new(
                "FMG002",
                Severity::Error,
                format!("signature #{idx} references {reason}: '{}'", sig.key_id),
                loc,
            ));
            continue;
        };

        if trusted_key.revoked {
            findings.push(Finding::new(
                "FMG002",
                Severity::Error,
                format!("signature #{idx} uses revoked key '{}'", sig.key_id),
                loc,
            ));
            continue;
        }

        let verifying_key = match parse_trusted_ed25519_key(trusted_key) {
            Ok(vk) => vk,
            Err(reason) => {
                findings.push(Finding::new(
                    "FMG002",
                    Severity::Error,
                    format!(
                        "signature #{idx} cannot verify against invalid root key '{}': {reason}",
                        sig.key_id
                    ),
                    loc,
                ));
                continue;
            }
        };

        let sig_bytes = match decode_fixed_hex::<64>(&sig.sig_hex, "signature") {
            Ok(b) => b,
            Err(reason) => {
                findings.push(Finding::new(
                    "FMG002",
                    Severity::Error,
                    format!("signature #{idx} for key '{}' is malformed: {reason}", sig.key_id),
                    loc,
                ));
                continue;
            }
        };

        let signature = Signature::from_bytes(&sig_bytes);
        if let Err(err) = verifying_key.verify_strict(signing_bytes, &signature) {
            findings.push(
                Finding::new(
                    "FMG002",
                    Severity::Error,
                    format!(
                        "signature #{idx} for key '{}' failed strict Ed25519 verification",
                        sig.key_id
                    ),
                    loc,
                )
                .with_detail(err.to_string()),
            );
            continue;
        }

        valid_unique_signers.insert(sig.key_id.as_str());
    }

    if valid_unique_signers.len() < root.threshold {
        findings.push(
            Finding::new(
                "FMG001",
                Severity::Error,
                format!(
                    "insufficient unique valid Ed25519 signatures: got {}, required threshold {}",
                    valid_unique_signers.len(),
                    root.threshold
                ),
                loc,
            )
            .with_detail(format!("valid_signers={valid_unique_signers:?}")),
        );
    }
}

fn verify_anti_rollback(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    if manifest.sequence_number < root.min_sequence_number {
        findings.push(
            Finding::new(
                "FMG003",
                Severity::Error,
                format!(
                    "manifest sequence_number {} is below policy minimum {}",
                    manifest.sequence_number, root.min_sequence_number
                ),
                loc,
            ),
        );
    }
    if manifest.security_version < root.min_security_version {
        findings.push(
            Finding::new(
                "FMG003",
                Severity::Error,
                format!(
                    "manifest security_version {} is below policy minimum {}",
                    manifest.security_version, root.min_security_version
                ),
                loc,
            ),
        );
    }
}

fn verify_freshness_and_ttl(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    now_override: Option<i64>,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let now = i128::from(now_override.unwrap_or(root.reference_time_epoch));
    let issued = i128::from(manifest.issued_at_epoch);
    let expires = i128::from(manifest.expires_at_epoch);
    let max_ttl = i128::from(root.max_manifest_ttl_secs);

    if expires <= issued {
        findings.push(Finding::new(
            "FMG004",
            Severity::Error,
            format!(
                "manifest expires_at_epoch ({expires}) must be greater than issued_at_epoch ({issued})"
            ),
            loc,
        ));
    } else if expires - issued > max_ttl {
        findings.push(Finding::new(
            "FMG004",
            Severity::Error,
            format!(
                "manifest lifetime ({}s) exceeds max_manifest_ttl_secs ({}s)",
                expires - issued,
                max_ttl
            ),
            loc,
        ));
    }

    if expires <= now {
        findings.push(Finding::new(
            "FMG004",
            Severity::Error,
            format!("manifest is expired (expires_at_epoch={expires} <= now={now})"),
            loc,
        ));
    }

    if issued > now + MAX_CLOCK_SKEW_SECS {
        findings.push(Finding::new(
            "FMG004",
            Severity::Error,
            format!(
                "manifest issued_at_epoch ({issued}) is more than {MAX_CLOCK_SKEW_SECS}s in the future (now={now})"
            ),
            loc,
        ));
    }
}

fn verify_device_compat(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let allowed_classes: HashSet<&str> = root
        .allowed_device_classes
        .iter()
        .map(String::as_str)
        .collect();
    if manifest.device_class.trim().is_empty()
        || !allowed_classes.contains(manifest.device_class.as_str())
    {
        findings.push(Finding::new(
            "FMG005",
            Severity::Error,
            format!(
                "device_class '{}' is not allowed by root policy",
                manifest.device_class
            ),
            loc,
        ));
    }

    let allowed_hw: HashSet<&str> = root
        .allowed_hardware_compat
        .iter()
        .map(String::as_str)
        .collect();
    if manifest.hardware_compat.is_empty() {
        findings.push(Finding::new(
            "FMG005",
            Severity::Error,
            "manifest hardware_compat list is empty",
            loc,
        ));
    } else {
        for hw in &manifest.hardware_compat {
            if hw.trim().is_empty() || !allowed_hw.contains(hw.as_str()) {
                findings.push(Finding::new(
                    "FMG005",
                    Severity::Error,
                    format!("hardware_compat entry '{hw}' is not allowed by root policy"),
                    loc,
                ));
            }
        }
    }
}

fn verify_target_paths(
    manifest: &UpdateManifest,
    loc: &str,
    findings: &mut Vec<Finding>,
) -> HashSet<usize> {
    let mut safe_indices = HashSet::new();
    let mut seen_lower = HashSet::new();

    for (idx, payload) in manifest.payloads.iter().enumerate() {
        let path = &payload.target_path;
        let mut bad_reason: Option<String> = None;

        if path.is_empty() {
            bad_reason = Some("target_path is empty".to_string());
        } else if path.chars().any(|c| c.is_control()) {
            bad_reason = Some("target_path contains NUL or control character".to_string());
        } else if path.contains('\\') {
            bad_reason = Some("target_path contains backslash".to_string());
        } else if path.starts_with('/') {
            bad_reason = Some("target_path must be relative, not absolute".to_string());
        } else if path.contains(':') {
            bad_reason = Some("target_path contains ':' (drive letter or stream)".to_string());
        } else {
            for seg in path.split('/') {
                if seg.is_empty() || seg == "." || seg == ".." {
                    bad_reason = Some(format!(
                        "target_path contains forbidden segment '{seg}'"
                    ));
                    break;
                }
                if seg.ends_with('.') || seg.ends_with(' ') {
                    bad_reason = Some(format!(
                        "target_path segment '{seg}' ends with dot or space"
                    ));
                    break;
                }
                let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
                if RESERVED_WIN_NAMES.contains(&stem.as_str()) {
                    bad_reason = Some(format!(
                        "target_path segment '{seg}' matches reserved Windows device name"
                    ));
                    break;
                }
            }
        }

        if let Some(reason) = bad_reason {
            findings.push(
                Finding::new(
                    "FMG006",
                    Severity::Error,
                    format!("payload #{idx} has unsafe target_path: {reason}"),
                    loc,
                )
                .with_detail(format!("payload_index={idx}")),
            );
            continue;
        }

        let canonical_key = path.to_ascii_lowercase();
        if !seen_lower.insert(canonical_key) {
            findings.push(Finding::new(
                "FMG006",
                Severity::Error,
                format!("payload #{idx} duplicates target_path '{path}'"),
                loc,
            ));
            continue;
        }

        safe_indices.insert(idx);
    }

    safe_indices
}

fn verify_flash_bounds(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let mut region_map: HashMap<&str, (u64, u64)> = HashMap::new();
    for r in &root.flash_regions {
        if let Some(end) = r.base_offset.checked_add(r.size_bytes) {
            region_map.entry(r.name.as_str()).or_insert((r.base_offset, end));
        }
    }

    let mut intervals_by_region: BTreeMap<&str, Vec<(u64, u64, usize)>> = BTreeMap::new();

    for (idx, payload) in manifest.payloads.iter().enumerate() {
        let Some(payload_end) = payload.flash_offset.checked_add(payload.size_bytes) else {
            findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                format!(
                    "payload #{idx} flash range overflows u64 (offset={} size={})",
                    payload.flash_offset, payload.size_bytes
                ),
                loc,
            ));
            continue;
        };

        let Some(&(reg_start, reg_end)) = region_map.get(payload.image_region.as_str()) else {
            findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                format!(
                    "payload #{idx} references unknown or invalid flash region '{}'",
                    payload.image_region
                ),
                loc,
            ));
            continue;
        };

        if payload.flash_offset < reg_start || payload_end > reg_end {
            findings.push(Finding::new(
                "FMG007",
                Severity::Error,
                format!(
                    "payload #{idx} flash range [{}, {}) exceeds region '{}' [{reg_start}, {reg_end})",
                    payload.flash_offset, payload_end, payload.image_region
                ),
                loc,
            ));
            continue;
        }

        if payload.size_bytes > 0 {
            intervals_by_region
                .entry(payload.image_region.as_str())
                .or_default()
                .push((payload.flash_offset, payload_end, idx));
        }
    }

    for (region, mut intervals) in intervals_by_region {
        intervals.sort_by_key(|&(start, end, idx)| (start, end, idx));
        for pair in intervals.windows(2) {
            let (s1, e1, i1) = pair[0];
            let (s2, e2, i2) = pair[1];
            if e1 > s2 {
                findings.push(
                    Finding::new(
                        "FMG007",
                        Severity::Error,
                        format!(
                            "payload #{i1} and payload #{i2} overlap in flash region '{region}'"
                        ),
                        loc,
                    )
                    .with_detail(format!("[{s1}, {e1}) overlaps [{s2}, {e2})")),
                );
            }
        }
    }
}

fn verify_sizes_and_digests(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    for (idx, payload) in manifest.payloads.iter().enumerate() {
        if payload.size_bytes == 0 {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!("payload #{idx} size_bytes must be greater than 0"),
                loc,
            ));
        } else if payload.size_bytes > root.max_payload_bytes {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!(
                    "payload #{idx} size_bytes ({}) exceeds max_payload_bytes ({})",
                    payload.size_bytes, root.max_payload_bytes
                ),
                loc,
            ));
        }

        if payload.declared_uncompressed_bytes < payload.size_bytes {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!(
                    "payload #{idx} declared_uncompressed_bytes ({}) is smaller than size_bytes ({})",
                    payload.declared_uncompressed_bytes, payload.size_bytes
                ),
                loc,
            ));
        } else if payload.compression == "none"
            && payload.declared_uncompressed_bytes != payload.size_bytes
        {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!(
                    "payload #{idx} has compression='none' but declared_uncompressed_bytes ({}) != size_bytes ({})",
                    payload.declared_uncompressed_bytes, payload.size_bytes
                ),
                loc,
            ));
        } else if payload.size_bytes > 0 {
            let max_allowed =
                u128::from(payload.size_bytes) * u128::from(root.max_decompression_ratio);
            if u128::from(payload.declared_uncompressed_bytes) > max_allowed {
                findings.push(Finding::new(
                    "FMG008",
                    Severity::Error,
                    format!(
                        "payload #{idx} decompression ratio exceeds max_decompression_ratio ({}x)",
                        root.max_decompression_ratio
                    ),
                    loc,
                ).with_detail(format!(
                    "compressed={} uncompressed={}",
                    payload.size_bytes, payload.declared_uncompressed_bytes
                )));
            }
        }

        if payload.compression.trim().is_empty() {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!("payload #{idx} compression field is empty"),
                loc,
            ));
        }

        if decode_fixed_hex::<32>(&payload.sha256, "sha256").is_err() {
            findings.push(Finding::new(
                "FMG008",
                Severity::Error,
                format!(
                    "payload #{idx} sha256 digest is not a valid 64-character hex string"
                ),
                loc,
            ));
        }
    }
}

fn verify_payload_artifacts(
    root: &RootPolicy,
    manifest: &UpdateManifest,
    safe_payload_indices: &HashSet<usize>,
    payload_dir: &Path,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    let canon_root = match fs::canonicalize(payload_dir) {
        Ok(p) => p,
        Err(e) => {
            findings.push(Finding::new(
                "FMG010",
                Severity::Error,
                format!("failed to canonicalize payload directory: {e}"),
                loc,
            ));
            return;
        }
    };

    for (idx, payload) in manifest.payloads.iter().enumerate() {
        if !safe_payload_indices.contains(&idx) {
            continue;
        }

        let mut cursor = payload_dir.to_path_buf();
        let mut rejected = false;
        let parts: Vec<&str> = payload.target_path.split('/').collect();
        for (part_idx, part) in parts.iter().enumerate() {
            cursor.push(part);
            let meta = match fs::symlink_metadata(&cursor) {
                Ok(m) => m,
                Err(_) => {
                    findings.push(Finding::new(
                        "FMG010",
                        Severity::Error,
                        format!(
                            "payload #{idx} artifact missing at '{}'",
                            payload.target_path
                        ),
                        loc,
                    ));
                    rejected = true;
                    break;
                }
            };
            if is_symlink_or_reparse(&meta) {
                findings.push(Finding::new(
                    "FMG010",
                    Severity::Error,
                    format!(
                        "payload #{idx} artifact path '{}' traverses or targets a symlink/reparse point",
                        payload.target_path
                    ),
                    loc,
                ));
                rejected = true;
                break;
            }
            let is_last = part_idx + 1 == parts.len();
            if is_last && !meta.is_file() {
                findings.push(Finding::new(
                    "FMG010",
                    Severity::Error,
                    format!(
                        "payload #{idx} artifact '{}' is not a regular file",
                        payload.target_path
                    ),
                    loc,
                ));
                rejected = true;
                break;
            }
        }
        if rejected {
            continue;
        }

        let canon_file = match fs::canonicalize(&cursor) {
            Ok(p) => p,
            Err(e) => {
                findings.push(Finding::new(
                    "FMG010",
                    Severity::Error,
                    format!("payload #{idx} artifact canonicalize failed: {e}"),
                    loc,
                ));
                continue;
            }
        };

        if !has_safe_prefix(&canon_file, &canon_root) {
            findings.push(Finding::new(
                "FMG010",
                Severity::Error,
                format!(
                    "payload #{idx} artifact '{}' escapes payload directory",
                    payload.target_path
                ),
                loc,
            ));
            continue;
        }

        let mut file = match File::open(&cursor) {
            Ok(f) => f,
            Err(e) => {
                findings.push(Finding::new(
                    "FMG010",
                    Severity::Error,
                    format!("payload #{idx} artifact unreadable: {e}"),
                    loc,
                ));
                continue;
            }
        };

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        let mut total_bytes: u64 = 0;
        let mut read_failed = false;
        let mut oversized = false;

        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > root.max_payload_bytes {
                        oversized = true;
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                Err(e) => {
                    findings.push(Finding::new(
                        "FMG010",
                        Severity::Error,
                        format!("payload #{idx} artifact read error: {e}"),
                        loc,
                    ));
                    read_failed = true;
                    break;
                }
            }
        }

        if read_failed {
            continue;
        }
        if oversized {
            findings.push(Finding::new(
                "FMG010",
                Severity::Error,
                format!(
                    "payload #{idx} artifact '{}' exceeds max_payload_bytes ({})",
                    payload.target_path, root.max_payload_bytes
                ),
                loc,
            ));
            continue;
        }

        if total_bytes != payload.size_bytes {
            findings.push(Finding::new(
                "FMG010",
                Severity::Error,
                format!(
                    "payload #{idx} artifact '{}' size mismatch: disk={} manifest={}",
                    payload.target_path, total_bytes, payload.size_bytes
                ),
                loc,
            ));
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        if let Ok(expected_digest) = decode_fixed_hex::<32>(&payload.sha256, "sha256") {
            if actual_digest != expected_digest {
                findings.push(
                    Finding::new(
                        "FMG010",
                        Severity::Error,
                        format!(
                            "payload #{idx} artifact '{}' SHA-256 mismatch",
                            payload.target_path
                        ),
                        loc,
                    )
                    .with_detail(format!("actual_sha256={}", hex::encode(actual_digest))),
                );
            }
        }
    }
}

fn verify_metadata_notes(
    manifest: &UpdateManifest,
    installed_version: Option<&str>,
    loc: &str,
    findings: &mut Vec<Finding>,
) {
    match Version::parse(&manifest.firmware_version) {
        Ok(manifest_ver) => {
            if let Some(inst_raw) = installed_version {
                match Version::parse(inst_raw) {
                    Ok(inst_ver) => {
                        if manifest_ver < inst_ver {
                            findings.push(Finding::new(
                                "FMG012",
                                Severity::Note,
                                format!(
                                    "manifest firmware_version ({manifest_ver}) is lower than installed version ({inst_ver})"
                                ),
                                loc,
                            ));
                        }
                    }
                    Err(e) => {
                        findings.push(Finding::new(
                            "FMG012",
                            Severity::Note,
                            format!("installed version '{inst_raw}' is not valid semver: {e}"),
                            loc,
                        ));
                    }
                }
            }
        }
        Err(e) => {
            findings.push(Finding::new(
                "FMG012",
                Severity::Note,
                format!(
                    "manifest firmware_version '{}' is not valid semver: {e}",
                    manifest.firmware_version
                ),
                loc,
            ));
        }
    }

    if !manifest.extra.is_empty() {
        let keys: Vec<&str> = manifest.extra.keys().map(String::as_str).collect();
        findings.push(
            Finding::new(
                "FMG012",
                Severity::Note,
                "manifest contains unknown top-level extension fields",
                loc,
            )
            .with_detail(format!("fields={keys:?}")),
        );
    }

    for (idx, p) in manifest.payloads.iter().enumerate() {
        if !p.extra.is_empty() {
            let keys: Vec<&str> = p.extra.keys().map(String::as_str).collect();
            findings.push(
                Finding::new(
                    "FMG012",
                    Severity::Note,
                    format!("payload #{idx} contains unknown extension fields"),
                    loc,
                )
                .with_detail(format!("fields={keys:?}")),
            );
        }
    }

    for (idx, s) in manifest.signatures.iter().enumerate() {
        if !s.extra.is_empty() {
            let keys: Vec<&str> = s.extra.keys().map(String::as_str).collect();
            findings.push(
                Finding::new(
                    "FMG012",
                    Severity::Note,
                    format!("signature #{idx} contains unknown extension fields"),
                    loc,
                )
                .with_detail(format!("fields={keys:?}")),
            );
        }
    }
}

pub fn audit_directory(
    root: &RootPolicy,
    root_path: &Path,
    dir: &Path,
    opts: &VerifyOptions,
) -> Result<AuditDirResult, VerifyError> {
    if !dir.is_dir() {
        return Err(VerifyError::Io(format!(
            "audit directory does not exist or is not a directory: {}",
            dir.display()
        )));
    }
    let root_canon = fs::canonicalize(root_path).ok();
    let root_loc = root_path.to_string_lossy().to_string();
    let mut findings = check_root_policy(root, &root_loc);
    let mut files_scanned = 0usize;
    let mut symlinks_skipped = 0usize;

    let mut manifest_files: Vec<PathBuf> = Vec::new();
    for entry_res in WalkDir::new(dir)
        .follow_links(false)
        .max_depth(MAX_AUDIT_DEPTH)
        .sort_by_file_name()
    {
        let entry = entry_res.map_err(|e| VerifyError::Io(e.to_string()))?;
        let p = entry.path();
        if p == dir {
            continue;
        }
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) => return Err(VerifyError::Io(format!("{}: {e}", p.display()))),
        };
        if entry.path_is_symlink() || is_symlink_or_reparse(&meta) {
            symlinks_skipped += 1;
            continue;
        }
        if meta.is_file() {
            let is_json = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false);
            if !is_json {
                continue;
            }
            if let Some(ref rc) = root_canon {
                if fs::canonicalize(p).ok().as_ref() == Some(rc) {
                    continue;
                }
            }
            manifest_files.push(p.to_path_buf());
        }
    }

    manifest_files.sort();
    for file_path in manifest_files {
        files_scanned += 1;
        let loc = file_path.to_string_lossy().to_string();
        let bytes = match read_bounded_file(&file_path, MAX_JSON_BYTES) {
            Ok(b) => b,
            Err(StrictJsonError::PolicyViolation(msg)) => {
                findings.push(Finding::new("FMG009", Severity::Error, msg, loc));
                continue;
            }
            Err(StrictJsonError::Io(msg)) => {
                return Err(VerifyError::Io(format!("{}: {msg}", file_path.display())));
            }
            Err(StrictJsonError::Syntax(msg)) => {
                return Err(VerifyError::MalformedInput(format!(
                    "{}: {msg}",
                    file_path.display()
                )));
            }
        };
        // Avoid duplicating root policy findings on every manifest file in audit-dir.
        let all = verify_manifest_bytes_without_root_check(root, &bytes, &loc, opts)?;
        findings.extend(all);
    }

    Ok(AuditDirResult {
        files_scanned,
        symlinks_skipped,
        findings,
    })
}

fn verify_manifest_bytes_without_root_check(
    root: &RootPolicy,
    manifest_bytes: &[u8],
    manifest_loc: &str,
    opts: &VerifyOptions,
) -> Result<Vec<Finding>, VerifyError> {
    let loc = normalize_location(manifest_loc);
    let mut findings = Vec::new();
    let strict_val = match parse_strict_json_bytes(manifest_bytes, MAX_JSON_BYTES) {
        Ok(v) => v,
        Err(StrictJsonError::PolicyViolation(msg)) => {
            findings.push(Finding::new("FMG009", Severity::Error, msg, loc));
            return Ok(findings);
        }
        Err(StrictJsonError::Syntax(msg)) => {
            return Err(VerifyError::MalformedInput(format!("{loc}: {msg}")));
        }
        Err(StrictJsonError::Io(msg)) => return Err(VerifyError::Io(msg)),
    };

    if !matches!(strict_val, StrictValue::Object(_)) {
        return Err(VerifyError::MalformedInput(format!(
            "{loc}: manifest root JSON value must be an object"
        )));
    }

    let signing_bytes = manifest_signing_bytes(&strict_val)
        .map_err(|e| VerifyError::MalformedInput(format!("{loc}: {e}")))?;

    let manifest: UpdateManifest = serde_json::from_value(strict_val.to_serde_value())
        .map_err(|e| VerifyError::MalformedInput(format!("{loc}: manifest schema mismatch: {e}")))?;

    if manifest.schema_version != 1 {
        return Err(VerifyError::MalformedInput(format!(
            "{loc}: unsupported manifest schema_version {} (expected 1)",
            manifest.schema_version
        )));
    }

    verify_signatures(root, &manifest, &signing_bytes, &loc, &mut findings);
    verify_anti_rollback(root, &manifest, &loc, &mut findings);
    verify_freshness_and_ttl(root, &manifest, opts.now_epoch, &loc, &mut findings);
    verify_device_compat(root, &manifest, &loc, &mut findings);
    let safe_payload_indices = verify_target_paths(&manifest, &loc, &mut findings);
    verify_flash_bounds(root, &manifest, &loc, &mut findings);
    verify_sizes_and_digests(root, &manifest, &loc, &mut findings);
    if let Some(ref payload_dir) = opts.payload_dir {
        verify_payload_artifacts(
            root,
            &manifest,
            &safe_payload_indices,
            payload_dir,
            &loc,
            &mut findings,
        );
    }
    verify_metadata_notes(&manifest, opts.installed_version.as_deref(), &loc, &mut findings);

    Ok(findings)
}

pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn has_safe_prefix(candidate: &Path, root: &Path) -> bool {
    let mut c_comps = candidate.components();
    for r_comp in root.components() {
        if c_comps.next() != Some(r_comp) {
            return false;
        }
    }
    // Ensure remaining components are normal names only (no parent traversal).
    c_comps.all(|c| matches!(c, Component::Normal(_)))
}
