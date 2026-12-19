use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Note,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleDef {
    pub id: &'static str,
    pub name: &'static str,
    pub default_level: Severity,
    pub short_description: &'static str,
    pub full_description: &'static str,
    pub tags: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub level: Severity,
    pub message: String,
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        level: Severity,
        message: impl Into<String>,
        location: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            level,
            message: message.into(),
            location: normalize_location(&location.into()),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

pub fn normalize_location(raw: &str) -> String {
    raw.replace('\\', "/")
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditSummary {
    pub total: usize,
    pub error: usize,
    pub warning: usize,
    pub note: usize,
    pub by_rule: BTreeMap<String, usize>,
}

impl AuditSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = Self {
            total: findings.len(),
            ..Self::default()
        };
        for f in findings {
            match f.level {
                Severity::Error => s.error += 1,
                Severity::Warning => s.warning += 1,
                Severity::Note => s.note += 1,
            }
            *s.by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
        }
        s
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub command: String,
    pub target: String,
    pub ok: bool,
    pub files_scanned: usize,
    pub symlinks_skipped: usize,
    pub summary: AuditSummary,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    pub fn new(
        command: impl Into<String>,
        target: impl Into<String>,
        files_scanned: usize,
        symlinks_skipped: usize,
        findings: Vec<Finding>,
        strict: bool,
    ) -> Self {
        let summary = AuditSummary::from_findings(&findings);
        let ok = if strict {
            summary.error == 0 && summary.warning == 0
        } else {
            summary.error == 0
        };
        Self {
            tool: "fw-manifest-guard",
            version: crate::VERSION,
            command: command.into(),
            target: normalize_location(&target.into()),
            ok,
            files_scanned,
            symlinks_skipped,
            summary,
            findings,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootPolicy {
    pub schema_version: u64,
    pub trusted_keys: Vec<TrustedKey>,
    pub threshold: usize,
    pub allowed_device_classes: Vec<String>,
    pub allowed_hardware_compat: Vec<String>,
    pub flash_regions: Vec<FlashRegion>,
    pub min_sequence_number: u64,
    pub min_security_version: u64,
    pub max_manifest_ttl_secs: u64,
    pub max_payload_bytes: u64,
    pub max_decompression_ratio: u64,
    pub reference_time_epoch: i64,
    #[serde(default)]
    pub allow_unsigned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    pub alg: String,
    pub pub_key_hex: String,
    pub role: String,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashRegion {
    pub name: String,
    pub base_offset: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u64,
    pub manifest_id: String,
    pub device_class: String,
    pub hardware_compat: Vec<String>,
    pub sequence_number: u64,
    pub security_version: u64,
    pub firmware_version: String,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub payloads: Vec<PayloadSpec>,
    pub signatures: Vec<SignatureEntry>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadSpec {
    pub target_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub flash_offset: u64,
    pub image_region: String,
    pub compression: String,
    pub declared_uncompressed_bytes: u64,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub key_id: String,
    pub alg: String,
    pub sig_hex: String,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}
