use serde_json::{json, Value};

use crate::model::{AuditReport, RuleDef, Severity};

pub const RULES: &[RuleDef] = &[
    RuleDef {
        id: "FMG001",
        name: "InsufficientQuorum",
        default_level: Severity::Error,
        short_description: "Missing or insufficient unique valid Ed25519 signatures.",
        full_description: "The update manifest is unsigned, repeats the same key_id to inflate signature count, or fails to reach the root policy quorum threshold of unique active Ed25519 signers.",
        tags: &["security", "cryptography", "quorum", "supply-chain"],
    },
    RuleDef {
        id: "FMG002",
        name: "InvalidOrRevokedSignature",
        default_level: Severity::Error,
        short_description: "Unknown, revoked, unsupported-algorithm, malformed, or malleable Ed25519 signature/key.",
        full_description: "Signature or trusted root key uses an unsupported algorithm (anything other than exact 'Ed25519'), unknown or revoked key_id, malformed hex/byte length, or fails RFC 8032 strict verification (verify_strict).",
        tags: &["security", "cryptography", "ed25519"],
    },
    RuleDef {
        id: "FMG003",
        name: "AntiRollbackViolation",
        default_level: Severity::Error,
        short_description: "Sequence number or security version regressed below policy minimum.",
        full_description: "The manifest sequence_number or security_version is lower than the root policy floor, risking downgrade/rollback attacks.",
        tags: &["security", "anti-rollback", "firmware"],
    },
    RuleDef {
        id: "FMG004",
        name: "FreezeOrTtlViolation",
        default_level: Severity::Error,
        short_description: "Manifest expired, issued too far in the future, inverted window, or exceeds max TTL.",
        full_description: "expires_at_epoch <= issued_at_epoch, expires_at_epoch <= now, lifetime exceeds max_manifest_ttl_secs, or issued_at_epoch exceeds now + 300s clock skew allowance.",
        tags: &["security", "freshness", "tuf"],
    },
    RuleDef {
        id: "FMG005",
        name: "DeviceCompatMismatch",
        default_level: Severity::Error,
        short_description: "Device class or hardware compatibility list does not match policy allowlist.",
        full_description: "Prevents cross-device mix-and-match firmware installation by enforcing exact device_class and hardware_compat allowlist membership.",
        tags: &["security", "targeting", "suit"],
    },
    RuleDef {
        id: "FMG006",
        name: "UnsafeTargetPath",
        default_level: Severity::Error,
        short_description: "Unsafe or duplicate payload target_path.",
        full_description: "Rejects traversal ('..'), absolute paths, backslashes, Windows drive letters or streams, NUL/control characters, trailing dots/spaces, reserved Windows device names (CON/PRN/AUX/NUL/COM1..9/LPT1..9), and duplicate target paths.",
        tags: &["security", "path-traversal", "firmware"],
    },
    RuleDef {
        id: "FMG007",
        name: "FlashBoundsViolation",
        default_level: Severity::Error,
        short_description: "Flash offset integer overflow, unknown region, out-of-bounds write, or overlapping ranges.",
        full_description: "Uses checked u64 arithmetic to block flash_offset + size_bytes overflow, unknown or overlapping flash_regions, writes outside region boundaries, and overlapping payload intervals in the same region.",
        tags: &["security", "memory-safety", "bounds", "firmware"],
    },
    RuleDef {
        id: "FMG008",
        name: "PayloadSizeOrDigestInvalid",
        default_level: Severity::Error,
        short_description: "Invalid payload size, decompression bomb ratio, or malformed SHA-256 digest.",
        full_description: "Rejects zero or oversized payloads, declared_uncompressed_bytes < size_bytes, mismatched uncompressed size when compression is 'none', integer-safe ratio exceeding max_decompression_ratio, and non-64-hex SHA-256 digests.",
        tags: &["security", "dos", "integrity"],
    },
    RuleDef {
        id: "FMG009",
        name: "ParserConfusionViolation",
        default_level: Severity::Error,
        short_description: "Duplicate JSON keys, excess nesting depth, floats, BOM, trailing data, or oversized file.",
        full_description: "Enforces an unambiguous canonical JSON subset to block parser differential attacks between signature verification and firmware ingestion.",
        tags: &["security", "parser-confusion", "canonicalization"],
    },
    RuleDef {
        id: "FMG010",
        name: "PayloadArtifactMismatch",
        default_level: Severity::Error,
        short_description: "Local payload artifact missing, symlink/reparse escape, size mismatch, or SHA-256 mismatch.",
        full_description: "When --payload-dir is supplied, walks path components without following symlinks or reparse points, enforces canonical root containment, and verifies streamed SHA-256 and byte length.",
        tags: &["security", "integrity", "symlink"],
    },
    RuleDef {
        id: "FMG011",
        name: "RootPolicyHygiene",
        default_level: Severity::Warning,
        short_description: "Weak or unsafe root policy configuration (allow_unsigned=true is error).",
        full_description: "Flags allow_unsigned=true (error), threshold < 2, duplicate key_id in root, fewer active valid keys than threshold, max_manifest_ttl_secs > 365 days, or max_decompression_ratio > 20.",
        tags: &["security", "policy", "hardening"],
    },
    RuleDef {
        id: "FMG012",
        name: "MetadataNote",
        default_level: Severity::Note,
        short_description: "Informational semver downgrade note, invalid semver, or unknown extension fields.",
        full_description: "Reports firmware_version lower than --installed-version, non-semver firmware_version strings, or unknown top-level/nested extension keys preserved in canonical signing bytes.",
        tags: &["informational", "metadata", "semver"],
    },
];

pub fn to_sarif(report: &AuditReport) -> Value {
    let rules_json: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "fullDescription": { "text": r.full_description },
                "defaultConfiguration": { "level": r.default_level.as_str() },
                "properties": { "tags": r.tags }
            })
        })
        .collect();

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let text = match &f.detail {
                Some(d) => format!("{} ({})", f.message, d),
                None => f.message.clone(),
            };
            json!({
                "ruleId": f.rule_id,
                "level": f.level.as_str(),
                "message": { "text": text },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.location
                            }
                        }
                    }
                ]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": "https://github.com/dddd56656/rust-fw-manifest-guard",
                        "rules": rules_json
                    }
                },
                "results": results_json
            }
        ]
    })
}
