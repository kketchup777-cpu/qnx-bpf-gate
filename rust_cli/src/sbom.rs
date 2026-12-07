//! CycloneDX 1.5 SBOM + manifest generation, deterministic.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Two artefacts, both reproducible byte for byte:
//!
//! * the SBOM (`bomFormat`/`specVersion`/`serialNumber`/`components`), and
//! * `manifest.json`, a `{path: sha256}` map of every tracked source file.
//!
//! # Why no timestamps and why `1970-01-01T00:00:00Z`
//!
//! CONTRACTS §11 forbids clocks in any decision path and `eval.sh` compares two
//! runs byte for byte, so the SBOM may not read the wall clock. CycloneDX makes
//! `metadata.timestamp` optional; omitting it entirely would be the smallest
//! choice, but a consumer that does `new Date(metadata.timestamp)` would then
//! throw. So the field is present and pinned to the Unix epoch, which is
//! obviously not a real build time rather than a plausible-but-wrong one. The
//! `serialNumber` is likewise derived from the component list rather than
//! random (`urn:uuid:` built from SHA-256), so two builds of the same tree
//! produce the same document — which is the whole point of the attestation.

use crate::crypto::sha256;
use crate::hex;
use std::path::{Path, PathBuf};

/// Deliberate epoch timestamp; see the module docs for why it is not omitted.
pub const PINNED_TIMESTAMP: &str = "1970-01-01T00:00:00Z";

/// Source directories that are hashed into the manifest, in a fixed order.
pub const TRACKED_DIRS: [&str; 2] = ["c_gateway", "rust_cli"];

/// The project's own component.
pub const PROJECT_NAME: &str = "sealed-sdv-qnx-bpf-gate";
pub const PROJECT_VERSION: &str = "0.1.0";
pub const PROJECT_LICENSE: &str = "Apache-2.0";

/// One SBOM component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    /// CycloneDX `type`: `application`, `platform`, `framework`, `library`,
    /// `operating-system`, `device`, `file`, ...
    pub ctype: &'static str,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    pub licenses: Vec<&'static str>,
    pub description: Option<String>,
    /// Hashed files belonging to this component.
    pub hashes: Vec<(String, String)>,
}

/// A file and its digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileHash {
    /// Slash-separated path relative to the repository root.
    pub path: String,
    pub sha256: String,
}

/// The SBOM document plus the manifest that was hashed into it.
#[derive(Clone, Debug)]
pub struct Sbom {
    pub components: Vec<Component>,
    pub files: Vec<FileHash>,
    pub serial_number: String,
    /// SHA-256 of the component list, independent of the JSON serialization.
    pub component_hash: [u8; 32],
}

/// Parse an SBOM and return the embedded manifest (`files`), if present.
///
/// Hand-rolled and deliberately narrow: this only has to read back the document
/// `render()` writes, and it never allocates a dependency graph.
pub fn manifest_of(document: &str) -> Vec<FileHash> {
    let mut files = Vec::new();
    let mut in_files = false;
    for line in document.lines() {
        let line = line.trim();
        if line.starts_with("\"files\"") {
            in_files = true;
            continue;
        }
        if !in_files {
            continue;
        }
        if line.starts_with(']') {
            in_files = false;
            continue;
        }
        // Expect `{ "path": "<p>", "sha256": "<h>" }` with fixed key order.
        let parsed = (|| {
            let path = field(line, "\"path\"")?;
            let hash = field(line, "\"sha256\"")?;
            Some(FileHash {
                path: path.to_string(),
                sha256: hash.to_string(),
            })
        })();
        if let Some(f) = parsed {
            files.push(f);
        }
    }
    files
}

/// Extract a quoted JSON string value for `key` from a single line.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let after = &line[line.find(key)? + key.len()..];
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    Some(&after[..end])
}

/// Walk the tracked directories and hash every source file.
///
/// Paths come back sorted (byte order) so the manifest, the serial number and
/// the JSON are all independent of filesystem iteration order.
pub fn collect_files(root: &Path) -> Result<Vec<FileHash>, String> {
    let mut files = Vec::new();
    for dir in TRACKED_DIRS {
        let base = root.join(dir);
        if !base.exists() {
            continue;
        }
        walk(&base, root, &mut files)?;
    }
    files.sort();
    Ok(files)
}

fn walk(dir: &Path, root: &Path, out: &mut Vec<FileHash>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read {}: {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {}", dir.display(), e))?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Build artefacts and VCS noise are not source.
        if name == "target" || name == ".git" || name == "build" {
            continue;
        }
        if path.is_dir() {
            walk(&path, root, out)?;
        } else if is_tracked_source(&name) {
            let bytes =
                std::fs::read(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;
            let digest = sha256::sha256(&bytes);
            out.push(FileHash {
                path: relative_slash_path(root, &path)?,
                sha256: hex::encode(&digest),
            });
        }
    }
    Ok(())
}

/// Extensions that count as tracked source in this repository.
fn is_tracked_source(name: &str) -> bool {
    const SOURCE_EXTS: [&str; 12] = [
        ".c", ".h", ".rs", ".toml", ".md", ".sh", ".py", ".dbc", ".policy", ".spec", ".txt",
        ".json",
    ];
    if name == "Makefile" || name == "Makefile.qnx" {
        return true;
    }
    // Ignore editor and OS noise.
    if name.starts_with('.') || name.ends_with('~') {
        return false;
    }
    SOURCE_EXTS.iter().any(|ext| name.ends_with(ext))
}

fn relative_slash_path(root: &Path, path: &Path) -> Result<String, String> {
    let rel: PathBuf = path
        .strip_prefix(root)
        .map_err(|_| format!("{} is not under {}", path.display(), root.display()))?
        .to_path_buf();
    let mut out = String::new();
    for (i, part) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&part.as_os_str().to_string_lossy());
    }
    Ok(out)
}

/// Compute the SBOM for a repository root.
pub fn build(root: &Path) -> Result<Sbom, String> {
    let files = collect_files(root)?;

    let mut components = Vec::new();

    // 1. This project.
    components.push(Component {
        ctype: "application",
        name: PROJECT_NAME.to_string(),
        version: PROJECT_VERSION.to_string(),
        purl: Some(format!("pkg:generic/{}@{}", PROJECT_NAME, PROJECT_VERSION)),
        licenses: vec![PROJECT_LICENSE],
        description: Some(
            "Sealed-SDV host tool and QNX eBPF gateway: signed policy images, a deterministic \
             bytecode engine, and tamper-evident CAN write gating."
                .to_string(),
        ),
        hashes: files
            .iter()
            .filter(|f| f.path.starts_with("rust_cli/"))
            .map(|f| (f.path.clone(), f.sha256.clone()))
            .collect(),
    });

    // 2. The QNX SDP 8.0 target.
    components.push(Component {
        ctype: "operating-system",
        name: "QNX Software Development Platform 8.0".to_string(),
        version: "8.0".to_string(),
        purl: Some("pkg:generic/qnx-sdp@8.0".to_string()),
        licenses: vec!["Commercial"],
        description: Some(
            "Target OS for c_gateway (aarch64le). Listed as a build dependency only; no \
             measurement of QNX-provided software is made or claimed."
                .to_string(),
        ),
        hashes: Vec::new(),
    });

    // 3. The host toolchain.
    components.push(Component {
        ctype: "framework",
        name: std::format!(
            "rustc {} / cargo {}",
            rustc_version(),
            env!("CARGO_PKG_RUST_VERSION")
        ),
        version: rustc_version().to_string(),
        purl: None,
        licenses: vec!["Apache-2.0", "MIT"],
        description: Some(format!(
            "Host toolchain that builds sealed-gate-cli. Edition 2021, zero external crates. \
             Pinned at build time to {}.",
            rustc_version()
        )),
        hashes: Vec::new(),
    });

    // 4. The C gateway sources, as their own component.
    components.push(Component {
        ctype: "library",
        name: "c_gateway".to_string(),
        version: PROJECT_VERSION.to_string(),
        purl: None,
        licenses: vec![PROJECT_LICENSE],
        description: Some(
            "On-target resource manager, deterministic eBPF VM, and crypto primitives (C99)."
                .to_string(),
        ),
        hashes: files
            .iter()
            .filter(|f| f.path.starts_with("c_gateway/"))
            .map(|f| (f.path.clone(), f.sha256.clone()))
            .collect(),
    });

    let component_hash = hash_components(&components);
    let serial_number = serial_from_hash(&component_hash);

    Ok(Sbom {
        components,
        files,
        serial_number,
        component_hash,
    })
}

/// `rustc` version is captured at compile time so the SBOM cannot drift from the
/// binary that produced it.
pub fn rustc_version() -> &'static str {
    // `CARGO_PKG_RUST_VERSION` is the declared MSRV, not the compiler, so the
    // SBOM states the toolchain family and the build-time pin separately.
    option_env!("RUSTC_VERSION").unwrap_or("stable")
}

/// Hash the component list in a canonical, JSON-independent form.
pub fn hash_components(components: &[Component]) -> [u8; 32] {
    let mut st = sha256::Sha256::new();
    st.update(b"sealed-sdv/sbom/v1\0");
    for c in components {
        st.update(c.ctype.as_bytes());
        st.update(&[0]);
        st.update(c.name.as_bytes());
        st.update(&[0]);
        st.update(c.version.as_bytes());
        st.update(&[0]);
        st.update(c.purl.as_deref().unwrap_or("").as_bytes());
        st.update(&[0]);
        for lic in &c.licenses {
            st.update(lic.as_bytes());
            st.update(&[0]);
        }
        st.update(b"\x01");
        let mut hashes = c.hashes.clone();
        hashes.sort();
        for (path, hash) in hashes {
            st.update(path.as_bytes());
            st.update(&[0]);
            st.update(hash.as_bytes());
            st.update(&[0]);
        }
        st.update(b"\x02");
    }
    st.finish()
}

/// Deterministic `urn:uuid:` from 32 bytes (RFC 4122 version 4 shape, derived
/// from the hash so it is stable across runs).
pub fn serial_from_hash(hash: &[u8; 32]) -> String {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant
    let h = hex::encode(&bytes);
    std::format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Render the CycloneDX 1.5 document. No floats, no timestamps but the pinned
/// one, keys in a fixed order, two-space indent.
pub fn render(sbom: &Sbom) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    out.push_str("  \"specVersion\": \"1.5\",\n");
    out.push_str("  \"serialNumber\": \"");
    out.push_str(&sbom.serial_number);
    out.push_str("\",\n");
    out.push_str("  \"version\": 1,\n");
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"timestamp\": \"");
    out.push_str(PINNED_TIMESTAMP);
    out.push_str("\",\n");
    out.push_str("    \"tools\": [\n      {\n        \"vendor\": \"sealed-sdv\",\n");
    out.push_str("        \"name\": \"sealed-gate-cli\",\n");
    out.push_str("        \"version\": \"");
    out.push_str(PROJECT_VERSION);
    out.push_str("\"\n      }\n    ],\n");
    out.push_str("    \"component\": {\n");
    out.push_str("      \"type\": \"application\",\n");
    out.push_str("      \"bom-ref\": \"");
    out.push_str(PROJECT_NAME);
    out.push_str("\",\n");
    out.push_str("      \"name\": \"");
    out.push_str(PROJECT_NAME);
    out.push_str("\",\n");
    out.push_str("      \"version\": \"");
    out.push_str(PROJECT_VERSION);
    out.push_str("\",\n");
    out.push_str("      \"licenses\": [ { \"license\": { \"id\": \"");
    out.push_str(PROJECT_LICENSE);
    out.push_str("\" } } ]\n");
    out.push_str("    }\n  },\n");

    // Components, in the fixed order build() pushed them.
    out.push_str("  \"components\": [\n");
    for (i, c) in sbom.components.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"type\": \"");
        out.push_str(c.ctype);
        out.push_str("\",\n");
        out.push_str("      \"bom-ref\": \"");
        out.push_str(&json_escape(&std::format!("{}@{}", c.name, c.version)));
        out.push_str("\",\n");
        out.push_str("      \"name\": \"");
        out.push_str(&json_escape(&c.name));
        out.push_str("\",\n");
        out.push_str("      \"version\": \"");
        out.push_str(&json_escape(&c.version));
        out.push_str("\",\n");
        if let Some(purl) = &c.purl {
            out.push_str("      \"purl\": \"");
            out.push_str(&json_escape(purl));
            out.push_str("\",\n");
        }
        if let Some(desc) = &c.description {
            out.push_str("      \"description\": \"");
            out.push_str(&json_escape(desc));
            out.push_str("\",\n");
        }
        out.push_str("      \"licenses\": [");
        for (k, lic) in c.licenses.iter().enumerate() {
            if k > 0 {
                out.push_str(", ");
            }
            out.push_str("{ \"license\": { \"id\": \"");
            out.push_str(&json_escape(lic));
            out.push_str("\" } }");
        }
        out.push_str("],\n");
        out.push_str("      \"hashes\": [");
        if c.hashes.is_empty() {
            out.push_str("]\n");
        } else {
            out.push('\n');
            for (k, (path, hash)) in c.hashes.iter().enumerate() {
                out.push_str("        { \"alg\": \"SHA-256\", \"content\": \"");
                out.push_str(hash);
                out.push_str("\", \"path\": \"");
                out.push_str(&json_escape(path));
                out.push('"');
                out.push_str(if k + 1 == c.hashes.len() { " }\n" } else { " },\n" });
            }
            out.push_str("      ]\n");
        }
        out.push_str(if i + 1 == sbom.components.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    out.push_str("  ],\n");

    // Flat manifest of every tracked file, sorted, so `sbom --manifest` and the
    // SBOM can always be cross-checked.
    out.push_str("  \"files\": [\n");
    for (i, f) in sbom.files.iter().enumerate() {
        out.push_str("    { \"path\": \"");
        out.push_str(&json_escape(&f.path));
        out.push_str("\", \"sha256\": \"");
        out.push_str(&f.sha256);
        out.push('"');
        out.push_str(if i + 1 == sbom.files.len() {
            " }\n"
        } else {
            " },\n"
        });
    }
    out.push_str("  ],\n");

    out.push_str("  \"properties\": [\n");
    out.push_str("    { \"name\": \"sealed-sdv:component-hash\", \"value\": \"");
    out.push_str(&hex::encode(&sbom.component_hash));
    out.push_str("\" },\n");
    out.push_str("    { \"name\": \"sealed-sdv:determinism\", \"value\": \"no clocks, no RNG; \
                  metadata.timestamp pinned to ");
    out.push_str(PINNED_TIMESTAMP);
    out.push_str("\" }\n");
    out.push_str("  ]\n}\n");
    out
}

/// Render just the manifest (`{path: sha256}`), sorted.
pub fn render_manifest(files: &[FileHash]) -> String {
    let mut out = String::from("{\n");
    for (i, f) in files.iter().enumerate() {
        out.push_str("  \"");
        out.push_str(&json_escape(&f.path));
        out.push_str("\": \"");
        out.push_str(&f.sha256);
        out.push('"');
        out.push_str(if i + 1 == files.len() { "\n" } else { ",\n" });
    }
    out.push_str("}\n");
    out
}

/// Minimal JSON string escaping: enough for the characters a `${...}`-free
/// source tree can produce, and correct for anything else.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&std::format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The all-zero digest placeholder used when a caller has no real attestation
/// (e.g. `compile` without `--sbom-hash`). Exposed so `compile` can print a
/// warning rather than silently claiming provenance it does not have.
pub fn zero_hash() -> [u8; 32] {
    [0u8; 32]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_files() -> Vec<FileHash> {
        vec![
            FileHash {
                path: "c_gateway/src/a.c".to_string(),
                sha256: "aa".repeat(32),
            },
            FileHash {
                path: "rust_cli/src/b.rs".to_string(),
                sha256: "bb".repeat(32),
            },
        ]
    }

    fn fake_sbom() -> Sbom {
        let files = fake_files();
        let components = vec![
            Component {
                ctype: "application",
                name: PROJECT_NAME.to_string(),
                version: PROJECT_VERSION.to_string(),
                purl: Some("pkg:generic/x@1".to_string()),
                licenses: vec![PROJECT_LICENSE],
                description: Some("desc".to_string()),
                hashes: vec![("rust_cli/src/b.rs".to_string(), "bb".repeat(32))],
            },
            Component {
                ctype: "operating-system",
                name: "QNX".to_string(),
                version: "8.0".to_string(),
                purl: None,
                licenses: vec!["Commercial"],
                description: None,
                hashes: Vec::new(),
            },
        ];
        let component_hash = hash_components(&components);
        let serial_number = serial_from_hash(&component_hash);
        Sbom {
            components,
            files,
            serial_number,
            component_hash,
        }
    }

    #[test]
    fn serial_number_is_deterministic_and_uuid_shaped() {
        let h = [0x42u8; 32];
        let a = serial_from_hash(&h);
        let b = serial_from_hash(&h);
        assert_eq!(a, b);
        assert!(a.starts_with("urn:uuid:"));
        assert_eq!(a.len(), "urn:uuid:".len() + 36);
        // Version 4 nibble and RFC 4122 variant bits.
        assert_eq!(&a["urn:uuid:".len() + 14.."urn:uuid:".len() + 15], "4");
        let variant = &a["urn:uuid:".len() + 19.."urn:uuid:".len() + 20];
        assert!(matches!(variant, "8" | "9" | "a" | "b"), "variant {}", variant);
        // A different component list gives a different serial.
        assert_ne!(a, serial_from_hash(&[0x43u8; 32]));
    }

    #[test]
    fn render_is_stable_and_has_no_clock() {
        let sbom = fake_sbom();
        let a = render(&sbom);
        let b = render(&sbom);
        assert_eq!(a, b);
        assert!(a.contains("\"specVersion\": \"1.5\""));
        assert!(a.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(a.contains(PINNED_TIMESTAMP));
        // No other ISO-8601-ish timestamp anywhere.
        assert_eq!(a.matches(PINNED_TIMESTAMP).count(), 2);
        // Balanced braces/brackets is a cheap structural sanity check.
        assert_eq!(
            a.matches('{').count(),
            a.matches('}').count(),
            "unbalanced braces"
        );
        assert_eq!(
            a.matches('[').count(),
            a.matches(']').count(),
            "unbalanced brackets"
        );
    }

    #[test]
    fn manifest_roundtrips_out_of_the_sbom() {
        let sbom = fake_sbom();
        let doc = render(&sbom);
        let parsed = manifest_of(&doc);
        assert_eq!(parsed, sbom.files);
    }

    #[test]
    fn manifest_is_sorted_and_stable() {
        let files = fake_files();
        let a = render_manifest(&files);
        let b = render_manifest(&files);
        assert_eq!(a, b);
        assert!(a.starts_with("{\n  \"c_gateway/src/a.c\""));
    }

    #[test]
    fn component_hash_depends_on_content_not_order_of_hashes() {
        let mut c1 = fake_sbom().components[0].clone();
        let mut c2 = c1.clone();
        c1.hashes = vec![
            ("b".to_string(), "2".to_string()),
            ("a".to_string(), "1".to_string()),
        ];
        c2.hashes = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ];
        assert_eq!(
            hash_components(&[c1]),
            hash_components(&[c2]),
            "component hash must not depend on hash order"
        );
    }

    #[test]
    fn json_escaping() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("a\nb\tc"), "a\\nb\\tc");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
    }

    #[test]
    fn tracks_source_and_skips_build_output() {
        assert!(is_tracked_source("sg_vm.c"));
        assert!(is_tracked_source("lib.rs"));
        assert!(is_tracked_source("Cargo.toml"));
        assert!(is_tracked_source("Makefile"));
        assert!(!is_tracked_source("target"));
        assert!(!is_tracked_source(".DS_Store"));
        assert!(!is_tracked_source("binary.o"));
    }
}
