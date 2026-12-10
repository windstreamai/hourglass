use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/hourglass-cli must live two levels below workspace root")
        .to_path_buf()
}

fn forbidden_tokens() -> Vec<(&'static str, String)> {
    // Constructed dynamically so this test file itself contains zero literal matches.
    vec![
        ("proprietary token prefix", ["ws", "fi", "_"].concat()),
        (
            "internal dev subdomain suffix",
            ["-dev", ".", "wind", "stream", ".", "ai"].concat(),
        ),
        (
            "internal staging subdomain suffix",
            ["-staging", ".", "wind", "stream", ".", "ai"].concat(),
        ),
        (
            "internal sandbox-exec hostname prefix",
            ["sandbox", "-exec"].concat(),
        ),
        ("proprietary charter id prefix", ["-charter", "-v"].concat()),
        (
            "proprietary capability token prompt",
            ["wind", "stream", " inference capability token"].concat(),
        ),
        (
            "proprietary session binding message",
            ["bound ", "wind", " stream session"].concat(),
        ),
        (
            "proprietary route error message",
            ["wind", "stream", " coding route"].concat(),
        ),
        ("live Wind Stream key literal", ["ws", "_live_"].concat()),
        (
            "live Wind Stream org key literal",
            ["wso", "_live_"].concat(),
        ),
    ]
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    if !path.exists() {
        return;
    }
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }

    let entries = fs::read_dir(path).unwrap_or_else(|err| {
        panic!("failed to read directory {}: {err}", path.display());
    });

    for entry in entries {
        let entry = entry.expect("valid directory entry");
        let child = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if name_str == "target" || name_str == "node_modules" || name_str.starts_with('.') {
            continue;
        }

        if child.is_dir() {
            collect_files(&child, out);
        } else if child.is_file() {
            out.push(child);
        }
    }
}

fn has_long_live_key_literal(line: &str) -> Option<&'static str> {
    let prefixes = [
        ("OpenAI project key literal", ["sk-", "proj-"].concat()),
        ("Anthropic key literal", ["sk-", "ant-"].concat()),
        ("GitHub PAT literal", ["gh", "p_"].concat()),
    ];
    for (label, prefix) in &prefixes {
        let mut rest = line;
        while let Some(idx) = rest.find(prefix.as_str()) {
            let after = &rest[idx + prefix.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if token_len >= 12 {
                return Some(label);
            }
            rest = &rest[idx + prefix.len()..];
        }
    }
    None
}

#[test]
fn workspace_contains_no_proprietary_internal_or_live_secret_tokens() {
    let root = workspace_root();
    let targets = [
        root.join("crates"),
        root.join("bridges"),
        root.join("examples"),
        root.join(".github"),
        root.join("README.md"),
        root.join("CONTRIBUTING.md"),
        root.join("providers.toml"),
        root.join("openapi.json"),
    ];

    let mut files = Vec::new();
    for target in &targets {
        collect_files(target, &mut files);
    }
    files.sort();

    assert!(
        !files.is_empty(),
        "OSS hygiene scan found no files under {}",
        root.display()
    );

    let tokens = forbidden_tokens();
    let domain_needle = ["wind", "stream", ".", "ai"].concat();
    let allowed_public_urls = [
        ["https://ai.", &domain_needle].concat(),
        ["https://trail.", &domain_needle].concat(),
    ];
    let public_apex_url = ["https://", &domain_needle].concat();

    let mut violations = Vec::new();
    let mut scanned = 0usize;

    for file in &files {
        if file.ends_with("oss_hygiene.rs") {
            continue;
        }
        let Ok(contents) = fs::read_to_string(file) else {
            continue;
        };
        scanned += 1;

        let rel = file.strip_prefix(&root).unwrap_or(file);
        let is_readme = rel == Path::new("README.md");

        for (line_idx, line) in contents.lines().enumerate() {
            let lowered = line.to_ascii_lowercase();

            for (label, needle) in &tokens {
                if lowered.contains(needle) {
                    violations.push(format!(
                        "{}:{} matched forbidden {label} ({needle})",
                        rel.display(),
                        line_idx + 1
                    ));
                }
            }

            if let Some(label) = has_long_live_key_literal(line) {
                violations.push(format!(
                    "{}:{} matched forbidden {label}",
                    rel.display(),
                    line_idx + 1
                ));
            }

            if lowered.contains(&domain_needle) {
                let mut scrubbed = lowered.clone();
                for allowed in &allowed_public_urls {
                    scrubbed = scrubbed.replace(allowed.as_str(), "");
                }
                if is_readme {
                    scrubbed = scrubbed.replace(public_apex_url.as_str(), "");
                }
                if scrubbed.contains(&domain_needle) {
                    violations.push(format!(
                        "{}:{} contains non-allowlisted domain reference",
                        rel.display(),
                        line_idx + 1
                    ));
                }
            }
        }
    }

    assert!(
        scanned > 0,
        "OSS hygiene scan read zero UTF-8 files under {}",
        root.display()
    );

    assert!(
        violations.is_empty(),
        "OSS hygiene violation(s) detected across {scanned} files:\n{}",
        violations.join("\n")
    );
}
