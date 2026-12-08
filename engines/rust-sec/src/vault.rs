use crate::scanner::validate_safe_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

fn default_mime_type() -> String {
    "text/plain".to_string()
}

/// Immutable hash-chained entry stored in `evidence/manifest.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEntry {
    pub evidence_id: String,
    pub sha256: String,
    pub tool_name: String,
    pub args_summary: String,
    pub timestamp: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub rel_path: String,
    pub byte_size: u64,
    #[serde(default = "default_mime_type")]
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultVerifyResult {
    pub valid: bool,
    pub entries_checked: usize,
    pub errors: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn canonical_entry_hash(entry: &EvidenceEntry) -> Result<String, String> {
    let val = serde_json::to_value(entry).map_err(|e| e.to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "Entry did not serialize to a JSON object".to_string())?;
    let mut sorted = BTreeMap::new();
    for (k, v) in obj {
        if k != "entry_hash" {
            sorted.insert(k.clone(), v.clone());
        }
    }
    let encoded = serde_json::to_string(&sorted).map_err(|e| e.to_string())?;
    Ok(sha256_hex(encoded.as_bytes()))
}

/// Verify `prev_hash` linkage, `entry_hash` integrity, and on-disk SHA-256 of every artifact.
pub fn verify_vault_chain(run_dir: &str, manifest_rel_path: Option<&str>) -> VaultVerifyResult {
    let mut errors = Vec::new();
    let rel_manifest = manifest_rel_path.unwrap_or("evidence/manifest.jsonl");

    let manifest_path = match validate_safe_path(run_dir, rel_manifest, false) {
        Ok(p) => p,
        Err(err) => {
            return VaultVerifyResult {
                valid: false,
                entries_checked: 0,
                errors: vec![format!("Unsafe manifest path {rel_manifest:?}: {err}")],
            };
        }
    };

    if !manifest_path.is_file() {
        return VaultVerifyResult {
            valid: true,
            entries_checked: 0,
            errors,
        };
    }

    let file = match fs::File::open(&manifest_path) {
        Ok(f) => f,
        Err(err) => {
            return VaultVerifyResult {
                valid: false,
                entries_checked: 0,
                errors: vec![format!(
                    "Failed to open manifest '{}': {err}",
                    manifest_path.display()
                )],
            };
        }
    };

    let reader = BufReader::new(file);
    let mut expected_prev = "GENESIS".to_string();
    let mut checked = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_num = idx + 1;
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                errors.push(format!("Line {line_num}: failed to read line ({err})"));
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let entry: EvidenceEntry = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(err) => {
                errors.push(format!("Line {line_num}: invalid manifest JSON ({err})"));
                continue;
            }
        };
        checked += 1;

        if entry.prev_hash != expected_prev {
            errors.push(format!(
                "{}: prev_hash mismatch (expected {}, got {})",
                entry.evidence_id, expected_prev, entry.prev_hash
            ));
        }

        match canonical_entry_hash(&entry) {
            Ok(computed) => {
                if computed != entry.entry_hash {
                    errors.push(format!(
                        "{}: entry_hash mismatch (manifest row edited)",
                        entry.evidence_id
                    ));
                }
            }
            Err(err) => {
                errors.push(format!(
                    "{}: failed to compute canonical entry_hash ({err})",
                    entry.evidence_id
                ));
            }
        }

        match validate_safe_path(run_dir, &entry.rel_path, false) {
            Ok(artifact_path) => verify_artifact_file(&entry, &artifact_path, &mut errors),
            Err(err) => {
                errors.push(format!(
                    "{}: unsafe artifact path {:?} ({err})",
                    entry.evidence_id, entry.rel_path
                ));
            }
        }

        expected_prev = entry.entry_hash;
    }

    VaultVerifyResult {
        valid: errors.is_empty(),
        entries_checked: checked,
        errors,
    }
}

fn verify_artifact_file(entry: &EvidenceEntry, artifact_path: &Path, errors: &mut Vec<String>) {
    if !artifact_path.is_file() {
        errors.push(format!(
            "{}: missing artifact {}",
            entry.evidence_id, entry.rel_path
        ));
        return;
    }
    match fs::read(artifact_path) {
        Ok(bytes) => {
            let actual_sha = sha256_hex(&bytes);
            if actual_sha != entry.sha256 {
                errors.push(format!(
                    "{}: artifact SHA-256 mismatch (expected {}, got {})",
                    entry.evidence_id, entry.sha256, actual_sha
                ));
            }
        }
        Err(err) => {
            errors.push(format!(
                "{}: failed to read artifact {} ({err})",
                entry.evidence_id, entry.rel_path
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_run(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rust_sec_vault_{name}_{nanos}"));
        fs::create_dir_all(dir.join("evidence").join("raw")).unwrap();
        dir
    }

    fn build_entry(
        run_dir: &Path,
        id: &str,
        rel_path: &str,
        content: &[u8],
        prev_hash: &str,
    ) -> EvidenceEntry {
        let artifact_path = run_dir.join(rel_path);
        fs::write(&artifact_path, content).unwrap();
        let mut entry = EvidenceEntry {
            evidence_id: id.to_string(),
            sha256: sha256_hex(content),
            tool_name: "unit_test".to_string(),
            args_summary: "test=1".to_string(),
            timestamp: "2026-12-08T00:00:00+00:00".to_string(),
            prev_hash: prev_hash.to_string(),
            entry_hash: String::new(),
            rel_path: rel_path.to_string(),
            byte_size: content.len() as u64,
            mime_type: "text/plain".to_string(),
        };
        entry.entry_hash = canonical_entry_hash(&entry).unwrap();
        entry
    }

    #[test]
    fn verify_vault_chain_empty_manifest_is_valid() {
        let run_dir = make_temp_run("empty");
        let res = verify_vault_chain(&run_dir.to_string_lossy(), None);
        assert!(res.valid);
        assert_eq!(res.entries_checked, 0);
        assert!(res.errors.is_empty());
        let _ = fs::remove_dir_all(&run_dir);
    }

    #[test]
    fn verify_vault_chain_valid_two_entries() {
        let run_dir = make_temp_run("valid");
        let e1 = build_entry(&run_dir, "EV-0001", "evidence/raw/EV-0001.txt", b"hello", "GENESIS");
        let e2 = build_entry(
            &run_dir,
            "EV-0002",
            "evidence/raw/EV-0002.txt",
            b"world",
            &e1.entry_hash,
        );
        let manifest = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e2).unwrap()
        );
        fs::write(run_dir.join("evidence").join("manifest.jsonl"), manifest).unwrap();

        let res = verify_vault_chain(&run_dir.to_string_lossy(), None);
        assert!(res.valid, "errors: {:?}", res.errors);
        assert_eq!(res.entries_checked, 2);
        let _ = fs::remove_dir_all(&run_dir);
    }

    #[test]
    fn verify_vault_chain_detects_tampered_artifact_and_hash() {
        let run_dir = make_temp_run("tamper");
        let e1 = build_entry(&run_dir, "EV-0001", "evidence/raw/EV-0001.txt", b"hello", "GENESIS");
        let manifest = format!("{}\n", serde_json::to_string(&e1).unwrap());
        fs::write(run_dir.join("evidence").join("manifest.jsonl"), manifest).unwrap();
        fs::write(run_dir.join("evidence/raw/EV-0001.txt"), b"tampered").unwrap();

        let res = verify_vault_chain(&run_dir.to_string_lossy(), None);
        assert!(!res.valid);
        assert_eq!(res.entries_checked, 1);
        assert!(res
            .errors
            .iter()
            .any(|e| e.contains("artifact SHA-256 mismatch")));
        let _ = fs::remove_dir_all(&run_dir);
    }

    #[test]
    fn verify_vault_chain_rejects_traversal_rel_path() {
        let run_dir = make_temp_run("traversal");
        let mut entry = EvidenceEntry {
            evidence_id: "EV-0001".to_string(),
            sha256: sha256_hex(b"x"),
            tool_name: "unit_test".to_string(),
            args_summary: String::new(),
            timestamp: "2026-12-08T00:00:00+00:00".to_string(),
            prev_hash: "GENESIS".to_string(),
            entry_hash: String::new(),
            rel_path: "../outside.txt".to_string(),
            byte_size: 1,
            mime_type: "text/plain".to_string(),
        };
        entry.entry_hash = canonical_entry_hash(&entry).unwrap();
        fs::write(
            run_dir.join("evidence").join("manifest.jsonl"),
            format!("{}\n", serde_json::to_string(&entry).unwrap()),
        )
        .unwrap();

        let res = verify_vault_chain(&run_dir.to_string_lossy(), None);
        assert!(!res.valid);
        assert!(res.errors.iter().any(|e| e.contains("unsafe artifact path")));
        let _ = fs::remove_dir_all(&run_dir);
    }
}
