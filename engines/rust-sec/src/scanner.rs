use regex::Regex;
use serde::Serialize;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// Error returned when a path confinement or security check fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityViolation {
    pub message: String,
}

impl SecurityViolation {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SecurityViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecurityViolation {}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScanFinding {
    pub kind: String,
    pub category: String,
    pub start: usize,
    pub end: usize,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub clean: bool,
    pub finding_count: usize,
    pub findings: Vec<ScanFinding>,
    pub scrubbed_text: String,
}

struct ScanRule {
    kind: &'static str,
    category: &'static str,
    replacement: &'static str,
    regex: Regex,
}

static SCAN_RULES: OnceLock<Vec<ScanRule>> = OnceLock::new();

fn scan_rules() -> &'static [ScanRule] {
    SCAN_RULES.get_or_init(|| {
        vec![
            ScanRule {
                kind: "github_token",
                category: "secret",
                replacement: "[REDACTED_GITHUB_TOKEN]",
                regex: Regex::new(r"gh[pousr]_[A-Za-z0-9_]{16,}").expect("valid github regex"),
            },
            ScanRule {
                kind: "gitlab_token",
                category: "secret",
                replacement: "[REDACTED_GITLAB_TOKEN]",
                regex: Regex::new(r"glpat-[A-Za-z0-9_-]{12,}").expect("valid gitlab regex"),
            },
            ScanRule {
                kind: "slack_token",
                category: "secret",
                replacement: "[REDACTED_SLACK_TOKEN]",
                regex: Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").expect("valid slack regex"),
            },
            ScanRule {
                kind: "huggingface_token",
                category: "secret",
                replacement: "[REDACTED_HF_TOKEN]",
                regex: Regex::new(r"hf_[A-Za-z0-9]{16,}").expect("valid hf regex"),
            },
            ScanRule {
                kind: "api_key",
                category: "secret",
                replacement: "[REDACTED_API_KEY]",
                regex: Regex::new(r"sk-[A-Za-z0-9_-]{20,}").expect("valid sk regex"),
            },
            ScanRule {
                kind: "gemini_key",
                category: "secret",
                replacement: "[REDACTED_GEMINI_KEY]",
                regex: Regex::new(r"AIza[0-9A-Za-z_-]{16,}").expect("valid gemini regex"),
            },
            ScanRule {
                kind: "xai_key",
                category: "secret",
                replacement: "[REDACTED_XAI_KEY]",
                regex: Regex::new(r"xai-[A-Za-z0-9_-]{16,}").expect("valid xai regex"),
            },
            ScanRule {
                kind: "groq_key",
                category: "secret",
                replacement: "[REDACTED_GROQ_KEY]",
                regex: Regex::new(r"gsk_[A-Za-z0-9]{48,}").expect("valid groq regex"),
            },
            ScanRule {
                kind: "aws_access_key",
                category: "secret",
                replacement: "[REDACTED_AWS_KEY]",
                regex: Regex::new(r"AKIA[0-9A-Z]{16}").expect("valid aws regex"),
            },
            ScanRule {
                kind: "jwt",
                category: "secret",
                replacement: "[REDACTED_JWT]",
                regex: Regex::new(
                    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
                )
                .expect("valid jwt regex"),
            },
            ScanRule {
                kind: "bearer_token",
                category: "secret",
                replacement: "Bearer [REDACTED_TOKEN]",
                regex: Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_\-\.~+/]+=*")
                    .expect("valid bearer regex"),
            },
            ScanRule {
                kind: "private_key_pem",
                category: "secret",
                replacement: "[REDACTED_PRIVATE_KEY]",
                regex: Regex::new(
                    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
                )
                .expect("valid pem regex"),
            },
            ScanRule {
                kind: "windows_user_path",
                category: "local_path",
                replacement: "[REDACTED_PATH]",
                regex: Regex::new(r"[a-zA-Z]:[/\\][Uu]sers[/\\][^/\s\\]+")
                    .expect("valid win path regex"),
            },
            ScanRule {
                kind: "posix_home_path",
                category: "local_path",
                replacement: "[REDACTED_PATH]",
                regex: Regex::new(r"/(?:home|Users)/[^/\s]+").expect("valid posix path regex"),
            },
            ScanRule {
                kind: "dangerous_shell_metachar",
                category: "dangerous_pattern",
                replacement: "",
                regex: Regex::new(r"(?:\$\([^)]+\)|`[^`]+`|;\s*(?:rm|curl|wget|powershell|cmd|bash|sh)\b)")
                    .expect("valid shell danger regex"),
            },
            ScanRule {
                kind: "path_traversal",
                category: "dangerous_pattern",
                replacement: "",
                regex: Regex::new(r"(?:\.\.[/\\]){2,}").expect("valid traversal regex"),
            },
        ]
    })
}

fn masked_preview(matched: &str, category: &str) -> String {
    if category == "dangerous_pattern" {
        let end = matched
            .char_indices()
            .nth(40)
            .map(|(i, _)| i)
            .unwrap_or(matched.len());
        return matched[..end].to_string();
    }
    let chars: Vec<char> = matched.chars().collect();
    if chars.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

fn base_dir_variants(base_dir: &str) -> Vec<String> {
    let p = Path::new(base_dir);
    let mut variants = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !variants.contains(&s) {
            variants.push(s);
        }
    };

    push_unique(base_dir.to_string());
    push_unique(base_dir.replace('\\', "/"));
    push_unique(base_dir.replace('/', "\\"));
    if let Ok(canon) = fs::canonicalize(p) {
        let canon_str = canon.to_string_lossy().into_owned();
        let stripped = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str).to_string();
        push_unique(stripped.clone());
        push_unique(stripped.replace('\\', "/"));
    }
    variants.sort_by(|a, b| b.len().cmp(&a.len()));
    variants
}

/// Scan text for secrets, API keys, local paths, and dangerous patterns, returning findings and scrubbed output.
pub fn scan_secrets(
    text: &str,
    base_dir: Option<&str>,
    sensitive_patterns: &[String],
) -> ScanResult {
    if text.is_empty() {
        return ScanResult {
            clean: true,
            finding_count: 0,
            findings: Vec::new(),
            scrubbed_text: String::new(),
        };
    }

    let mut findings = Vec::new();
    let mut scrubbed = text.to_string();

    for pat in sensitive_patterns {
        if pat.len() > 3 {
            for (idx, matched) in text.match_indices(pat.as_str()) {
                findings.push(ScanFinding {
                    kind: "custom_sensitive_pattern".to_string(),
                    category: "custom".to_string(),
                    start: idx,
                    end: idx + matched.len(),
                    preview: masked_preview(matched, "custom"),
                });
            }
            scrubbed = scrubbed.replace(pat.as_str(), "[REDACTED]");
        }
    }

    if let Some(dir) = base_dir.filter(|s| !s.trim().is_empty()) {
        for variant in base_dir_variants(dir) {
            let escaped = regex::escape(&variant);
            let pattern = if cfg!(windows) {
                format!("(?i){escaped}")
            } else {
                escaped
            };
            if let Ok(re) = Regex::new(&pattern) {
                for m in re.find_iter(&scrubbed) {
                    findings.push(ScanFinding {
                        kind: "workspace_path".to_string(),
                        category: "local_path".to_string(),
                        start: m.start(),
                        end: m.end(),
                        preview: "[WORKSPACE]".to_string(),
                    });
                }
                scrubbed = re.replace_all(&scrubbed, "[WORKSPACE]").into_owned();
            }
        }
    }

    for rule in scan_rules() {
        for m in rule.regex.find_iter(&scrubbed) {
            findings.push(ScanFinding {
                kind: rule.kind.to_string(),
                category: rule.category.to_string(),
                start: m.start(),
                end: m.end(),
                preview: masked_preview(m.as_str(), rule.category),
            });
        }
        if !rule.replacement.is_empty() {
            scrubbed = rule.regex.replace_all(&scrubbed, rule.replacement).into_owned();
        }
    }

    let finding_count = findings.len();
    ScanResult {
        clean: finding_count == 0,
        finding_count,
        findings,
        scrubbed_text: scrubbed,
    }
}

/// Canonicalize an existing or non-existing path by resolving the deepest existing ancestor
/// and normalizing remaining lexical components.
fn canonicalize_allowing_missing(path: &Path) -> io::Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }

    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    loop {
        if cur.exists() {
            let mut resolved = fs::canonicalize(cur)?;
            for part in suffix.into_iter().rev() {
                if part == "." {
                    continue;
                } else if part == ".." {
                    if !resolved.pop() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Path escapes filesystem root",
                        ));
                    }
                } else {
                    resolved.push(part);
                }
            }
            return Ok(resolved);
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                suffix.push(name.to_os_string());
                cur = parent;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("No existing ancestor for path: {}", path.display()),
                ));
            }
        }
    }
}

/// Validate that `target_path` resides safely within `base_dir`.
///
/// Rejects empty/whitespace/NUL paths, traversal outside `base_dir`, and
/// (unless `allow_root` is true) paths resolving to `base_dir` itself.
pub fn validate_safe_path(
    base_dir: &str,
    target_path: &str,
    allow_root: bool,
) -> Result<PathBuf, SecurityViolation> {
    if base_dir.trim().is_empty() || base_dir.contains('\0') {
        return Err(SecurityViolation::new(format!(
            "Invalid base directory: {base_dir:?}"
        )));
    }
    if target_path.trim().is_empty() || target_path.contains('\0') {
        return Err(SecurityViolation::new(format!(
            "Invalid target path: {target_path:?}"
        )));
    }

    let base_resolved = fs::canonicalize(Path::new(base_dir)).map_err(|e| {
        SecurityViolation::new(format!(
            "Failed to canonicalize base directory '{base_dir}': {e}"
        ))
    })?;

    let target_p = Path::new(target_path);
    let raw_candidate = if target_p.is_absolute() {
        target_p.to_path_buf()
    } else {
        // Reject Windows drive-relative prefixes like `C:foo` or `\foo` on non-root
        let has_prefix = target_p
            .components()
            .any(|c| matches!(c, Component::Prefix(_)));
        if has_prefix {
            target_p.to_path_buf()
        } else {
            base_resolved.join(target_p)
        }
    };

    let candidate = canonicalize_allowing_missing(&raw_candidate).map_err(|e| {
        SecurityViolation::new(format!(
            "Failed to resolve target path '{target_path}': {e}"
        ))
    })?;

    if !candidate.starts_with(&base_resolved) {
        return Err(SecurityViolation::new(format!(
            "Path traversal detected: '{target_path}' escapes base directory '{}'",
            base_resolved.display()
        )));
    }

    if !allow_root && candidate == base_resolved {
        return Err(SecurityViolation::new(format!(
            "Target path resolves to base directory itself: '{target_path}'"
        )));
    }

    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rust_sec_test_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_secrets_detects_and_scrubs_tokens_and_paths() {
        let input = "token=ghp_1234567890abcdef123456 and key=AIzaSyDummyKey1234567890 at C:\\Users\\alice\\repo";
        let res = scan_secrets(input, None, &[]);
        assert!(!res.clean);
        assert!(res.finding_count >= 3);
        assert!(res.scrubbed_text.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(res.scrubbed_text.contains("[REDACTED_GEMINI_KEY]"));
        assert!(res.scrubbed_text.contains("[REDACTED_PATH]"));
        assert!(!res.scrubbed_text.contains("ghp_1234567890abcdef123456"));
    }

    #[test]
    fn scan_secrets_detects_dangerous_patterns_and_custom() {
        let input = "cmd=$(cat /etc/passwd) secret=my_super_secret_val";
        let res = scan_secrets(input, None, &["my_super_secret_val".to_string()]);
        assert!(!res.clean);
        assert!(res
            .findings
            .iter()
            .any(|f| f.category == "dangerous_pattern"));
        assert!(res.findings.iter().any(|f| f.category == "custom"));
        assert!(res.scrubbed_text.contains("[REDACTED]"));
    }

    #[test]
    fn scan_secrets_clean_input() {
        let res = scan_secrets("All tests passed: 12/12", None, &[]);
        assert!(res.clean);
        assert_eq!(res.finding_count, 0);
        assert_eq!(res.scrubbed_text, "All tests passed: 12/12");
    }

    #[test]
    fn validate_safe_path_allows_valid_and_blocks_traversal() {
        let base = make_temp_dir("path_check");
        let sub = base.join("evidence");
        fs::create_dir_all(&sub).unwrap();
        let base_str = base.to_string_lossy().into_owned();

        let ok = validate_safe_path(&base_str, "evidence/EV-0001.txt", false);
        assert!(ok.is_ok());

        assert!(validate_safe_path(&base_str, "../outside.txt", false).is_err());
        assert!(validate_safe_path(&base_str, "", false).is_err());
        assert!(validate_safe_path(&base_str, "bad\0path", false).is_err());
        assert!(validate_safe_path(&base_str, ".", false).is_err());
        assert!(validate_safe_path(&base_str, ".", true).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
