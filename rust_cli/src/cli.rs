//! argv parsing and subcommand dispatch (CONTRACTS §9).
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Grammar, exactly:
//!
//! ```text
//! sealed-gate-cli keygen  --private <p> --public <p>
//! sealed-gate-cli sbom    [--out <json>] [--manifest <json>]
//! sealed-gate-cli compile --spec <s> --key <priv> --out <sealed>
//!                         [--raw <bin>] [--asm <txt>] [--sbom-hash <hex>]
//!                         [--dbc-hash <hex>] [--toolchain-hash <hex>]
//! sealed-gate-cli verify  --sealed <f> --pub <f> [--json]
//! sealed-gate-cli attack  --out <jsonl> --count <n> --seed <n>
//!                         [--profile mix|spoof|flood|malformed]
//! sealed-gate-cli view    --telemetry <jsonl> [--once] [--json <out.json>]
//!                         [--html <out.html> [--spec <s>] [--refresh-s <n>]
//!                          [--evidence <text>] [--source <label>]]
//! sealed-gate-cli selftest
//! ```
//!
//! Exit codes: `0` ok, `1` verification/self-test failure, `2` usage error.
//! Usage errors are never reported as verification failures (and vice versa):
//! `eval.sh` distinguishes them.

use crate::seal::{self, BLOB_DBC, BLOB_SBOM, BLOB_TOOLCHAIN};
use crate::spec::{self, Spec};
use crate::{attack, bpf, hex, html, report, sbom, verifier, view};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Fully parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Keygen {
        private: PathBuf,
        public: PathBuf,
    },
    Sbom {
        out: Option<PathBuf>,
        manifest: Option<PathBuf>,
    },
    Compile {
        spec: PathBuf,
        key: PathBuf,
        out: PathBuf,
        raw: Option<PathBuf>,
        asm: Option<PathBuf>,
        sbom_hash: Option<[u8; 32]>,
        dbc_hash: Option<[u8; 32]>,
        toolchain_hash: Option<[u8; 32]>,
    },
    Verify {
        sealed: PathBuf,
        public: PathBuf,
        json: bool,
    },
    Attack {
        out: PathBuf,
        count: u64,
        seed: u64,
        profile: attack::Profile,
    },
    View {
        telemetry: PathBuf,
        once: bool,
        json: Option<PathBuf>,
        /// `--html OUT`: also write the self-contained dashboard.
        html: Option<PathBuf>,
        /// `--spec`: the policy source the limit band comes from.
        spec: Option<PathBuf>,
        /// `--refresh-s N`: meta-refresh period for a live render.
        refresh_s: Option<u32>,
        /// `--evidence "TEXT"`: the suite result line for the evidence card.
        evidence: Option<String>,
        /// Operator-supplied provenance for the HTML header.
        source: Option<String>,
    },
    Selftest,
}

/// Usage text, printed on a usage error and by `--help`.
pub const USAGE: &str = "\
sealed-gate-cli — Sealed-SDV policy compiler, sealer and verifier (std only, no crates)

Usage:
  sealed-gate-cli keygen  --private <p> --public <p>
  sealed-gate-cli sbom    [--out <json>] [--manifest <json>]
  sealed-gate-cli compile --spec <s> --key <priv> --out <sealed>
                          [--raw <bin>] [--asm <txt>] [--sbom-hash <hex>]
                          [--dbc-hash <hex>] [--toolchain-hash <hex>]
  sealed-gate-cli verify  --sealed <f> --pub <f> [--json]
  sealed-gate-cli attack  --out <jsonl> --count <n> --seed <n>
                          [--profile mix|spoof|flood|malformed]
  sealed-gate-cli view    --telemetry <jsonl> [--once] [--json <out.json>]
                          [--html <out.html> [--spec <s>] [--refresh-s <n>]
                           [--evidence <text>] [--source <label>]]
  sealed-gate-cli selftest

Exit codes:
  0  ok
  1  verification or self-test failure
  2  usage error
";

/// Collected flags for one subcommand.
#[derive(Default, Debug)]
struct Args {
    /// Flags that take a value, in the order they appeared.
    valued: Vec<(String, String)>,
    /// Bare switches.
    flags: Vec<String>,
}

impl Args {
    fn take(&mut self, name: &str) -> Option<String> {
        let pos = self.valued.iter().position(|(k, _)| k == name)?;
        Some(self.valued.remove(pos).1)
    }

    fn required(&mut self, name: &str) -> crate::CliResult<String> {
        self.take(name)
            .ok_or_else(|| crate::CliError::usage(std::format!("missing required {}", name)))
    }

    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    fn reject_unknown(&self, known_valued: &[&str], known_flags: &[&str]) -> crate::CliResult<()> {
        for (key, _) in &self.valued {
            if !known_valued.contains(&key.as_str()) {
                return Err(crate::CliError::usage(std::format!(
                    "unknown option {} (expected one of {})",
                    key,
                    known_valued.join(", ")
                )));
            }
        }
        for key in &self.flags {
            if !known_flags.contains(&key.as_str()) {
                return Err(crate::CliError::usage(std::format!(
                    "unknown option {} (expected one of {})",
                    key,
                    known_flags.join(", ")
                )));
            }
        }
        Ok(())
    }

    fn reject_duplicates(&self) -> crate::CliResult<()> {
        let mut seen: Vec<&str> = Vec::new();
        for (key, _) in &self.valued {
            if seen.contains(&key.as_str()) {
                return Err(crate::CliError::usage(std::format!(
                    "option {} given more than once",
                    key
                )));
            }
            seen.push(key);
        }
        let mut seen_flags: Vec<&str> = Vec::new();
        for key in &self.flags {
            if seen_flags.contains(&key.as_str()) {
                return Err(crate::CliError::usage(std::format!(
                    "option {} given more than once",
                    key
                )));
            }
            seen_flags.push(key);
        }
        Ok(())
    }
}

/// Options that always take a value.
const VALUED_OPTIONS: [&str; 21] = [
    "--private",
    "--public",
    "--out",
    "--manifest",
    "--spec",
    "--key",
    "--raw",
    "--asm",
    "--sbom-hash",
    "--dbc-hash",
    "--toolchain-hash",
    "--sealed",
    "--pub",
    "--count",
    "--seed",
    "--profile",
    "--telemetry",
    "--html",
    "--refresh-s",
    "--evidence",
    "--source",
];

/// Parse argv (without the program name).
pub fn parse(argv: &[String]) -> crate::CliResult<Command> {
    if argv.is_empty() {
        return Err(crate::CliError::usage("no subcommand given"));
    }
    let sub = argv[0].as_str();
    if sub == "--help" || sub == "-h" || sub == "help" {
        return Err(crate::CliError::usage(USAGE));
    }
    let mut args = Args::default();
    let mut i = 1usize;
    while i < argv.len() {
        let token = argv[i].as_str();
        if token == "--json" {
            // `verify --json` is a switch; `view --json <out>` takes a file.
            if sub == "view" {
                let value = argv
                    .get(i + 1)
                    .ok_or_else(|| crate::CliError::usage("--json needs an output path"))?;
                args.valued.push(("--json".to_string(), value.clone()));
                i += 2;
                continue;
            }
            args.flags.push("--json".to_string());
            i += 1;
            continue;
        }
        if token == "--once" || token == "--help" {
            args.flags.push(token.to_string());
            i += 1;
            continue;
        }
        if token.starts_with("--") {
            if !VALUED_OPTIONS.contains(&token) {
                return Err(crate::CliError::usage(std::format!(
                    "unknown option {}",
                    token
                )));
            }
            let value = argv.get(i + 1).ok_or_else(|| {
                crate::CliError::usage(std::format!("{} needs a value", token))
            })?;
            if value.starts_with("--") {
                return Err(crate::CliError::usage(std::format!(
                    "{} needs a value, got {}",
                    token,
                    value
                )));
            }
            args.valued.push((token.to_string(), value.clone()));
            i += 2;
            continue;
        }
        return Err(crate::CliError::usage(std::format!(
            "unexpected argument {:?}; options must start with --",
            token
        )));
    }

    args.reject_duplicates()?;
    match sub {
        "keygen" => {
            args.reject_unknown(&["--private", "--public"], &[])?;
            Ok(Command::Keygen {
                private: PathBuf::from(args.required("--private")?),
                public: PathBuf::from(args.required("--public")?),
            })
        }
        "sbom" => {
            args.reject_unknown(&["--out", "--manifest"], &[])?;
            Ok(Command::Sbom {
                out: args.take("--out").map(PathBuf::from),
                manifest: args.take("--manifest").map(PathBuf::from),
            })
        }
        "compile" => {
            args.reject_unknown(
                &[
                    "--spec",
                    "--key",
                    "--out",
                    "--raw",
                    "--asm",
                    "--sbom-hash",
                    "--dbc-hash",
                    "--toolchain-hash",
                ],
                &[],
            )?;
            let spec_path = PathBuf::from(args.required("--spec")?);
            let key = PathBuf::from(args.required("--key")?);
            let out = PathBuf::from(args.required("--out")?);
            let raw = args.take("--raw").map(PathBuf::from);
            let asm = args.take("--asm").map(PathBuf::from);
            let sbom_hash = parse_optional_hash(&mut args, "--sbom-hash")?;
            let dbc_hash = parse_optional_hash(&mut args, "--dbc-hash")?;
            let toolchain_hash = parse_optional_hash(&mut args, "--toolchain-hash")?;
            Ok(Command::Compile {
                spec: spec_path,
                key,
                out,
                raw,
                asm,
                sbom_hash,
                dbc_hash,
                toolchain_hash,
            })
        }
        "verify" => {
            args.reject_unknown(&["--sealed", "--pub"], &["--json"])?;
            Ok(Command::Verify {
                sealed: PathBuf::from(args.required("--sealed")?),
                public: PathBuf::from(args.required("--pub")?),
                json: args.has("--json"),
            })
        }
        "attack" => {
            args.reject_unknown(&["--out", "--count", "--seed", "--profile"], &[])?;
            let out = PathBuf::from(args.required("--out")?);
            let count = parse_u64(&args.required("--count")?, 0, 10_000_000, "--count")?;
            let seed = parse_u64(&args.required("--seed")?, 0, u64::MAX, "--seed")?;
            let profile = match args.take("--profile") {
                None => attack::Profile::Mix,
                Some(text) => attack::Profile::parse(&text).ok_or_else(|| {
                    crate::CliError::usage(std::format!(
                        "--profile {:?} is not mix|spoof|flood|malformed",
                        text
                    ))
                })?,
            };
            Ok(Command::Attack {
                out,
                count,
                seed,
                profile,
            })
        }
        "view" => {
            args.reject_unknown(
                &[
                    "--telemetry",
                    "--json",
                    "--html",
                    "--spec",
                    "--refresh-s",
                    "--evidence",
                    "--source",
                ],
                &["--once"],
            )?;
            let refresh_s = match args.take("--refresh-s") {
                None => None,
                Some(text) => Some(
                    parse_u64(&text, 1, 86_400, "--refresh-s")?
                        .try_into()
                        .map_err(|_| {
                            crate::CliError::usage("--refresh-s is out of range".to_string())
                        })?,
                ),
            };
            let source = args.take("--source");
            let html = args.take("--html").map(PathBuf::from);
            if source.is_some() && html.is_none() {
                return Err(crate::CliError::usage("--source requires --html"));
            }
            Ok(Command::View {
                telemetry: PathBuf::from(args.required("--telemetry")?),
                once: args.has("--once"),
                json: args.take("--json").map(PathBuf::from),
                html,
                source,
                spec: args.take("--spec").map(PathBuf::from),
                refresh_s,
                evidence: args.take("--evidence"),
            })
        }
        "selftest" => {
            args.reject_unknown(&[], &[])?;
            Ok(Command::Selftest)
        }
        other => Err(crate::CliError::usage(std::format!(
            "unknown subcommand {:?} (expected keygen, sbom, compile, verify, attack, view, \
             selftest)",
            other
        ))),
    }
}

fn parse_u64(text: &str, min: u64, max: u64, what: &str) -> crate::CliResult<u64> {
    let value: u64 = text
        .parse()
        .map_err(|_| crate::CliError::usage(std::format!("{} {:?} is not an integer", what, text)))?;
    if value < min || value > max {
        return Err(crate::CliError::usage(std::format!(
            "{} {} is outside {}..={}",
            what, value, min, max
        )));
    }
    Ok(value)
}

fn parse_optional_hash(args: &mut Args, name: &str) -> crate::CliResult<Option<[u8; 32]>> {
    let text = match args.take(name) {
        None => return Ok(None),
        Some(t) => t,
    };
    let bytes = hex::decode_exact(text.trim(), 32)
        .map_err(|e| crate::CliError::usage(std::format!("{}: {}", name, e)))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(Some(out))
}

/// Run a parsed command, writing human output to `out` and machine output to
/// the files it names. Returns the intended exit code.
pub fn run(command: Command, out: &mut dyn Write) -> crate::CliResult<()> {
    match command {
        Command::Keygen { private, public } => cmd_keygen(&private, &public, out),
        Command::Sbom {
            out: sbom_out,
            manifest,
        } => cmd_sbom(sbom_out.as_deref(), manifest.as_deref(), out),
        Command::Compile {
            spec,
            key,
            out: sealed_path,
            raw,
            asm,
            sbom_hash,
            dbc_hash,
            toolchain_hash,
        } => cmd_compile(
            &spec,
            &key,
            &sealed_path,
            raw.as_deref(),
            asm.as_deref(),
            sbom_hash,
            dbc_hash,
            toolchain_hash,
            out,
        ),
        Command::Verify {
            sealed,
            public,
            json,
        } => cmd_verify(&sealed, &public, json, out),
        Command::Attack {
            out: path,
            count,
            seed,
            profile,
        } => cmd_attack(&path, count, seed, profile, out),
        Command::View {
            telemetry,
            once,
            json,
            html,
            spec,
            refresh_s,
            evidence,
            source,
        } => cmd_view(
            &telemetry,
            once,
            json.as_deref(),
            html.as_deref(),
            spec.as_deref(),
            refresh_s,
            evidence.as_deref(),
            source.as_deref(),
            out,
        ),
        Command::Selftest => crate::selftest::run(out),
    }
}

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

fn cmd_keygen(private: &Path, public: &Path, out: &mut dyn Write) -> crate::CliResult<()> {
    // CONTRACTS §9: the private file holds a 32-byte Ed25519 seed as hex.
    // There is no RNG in this crate by design (CONTRACTS §11), so the seed is
    // derived from the OS entropy source *once*, here, at the operator's
    // explicit request — never on a decision path.
    let seed = os_seed()?;
    let pubkey = crate::crypto::ed25519::public_key(&seed);
    crate::write_key_hex(private, &seed)?;
    crate::write_key_hex(public, &pubkey)?;
    writeln!(
        out,
        "KEYGEN private={} public={} public_key={}",
        private.display(),
        public.display(),
        hex::encode(&pubkey)
    )
    .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    writeln!(
        out,
        "NOTE keep the private seed offline; the gateway only needs the public key"
    )
    .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    Ok(())
}

/// Read 32 bytes from the OS entropy source.
///
/// This is the only nondeterminism in the tool and it is confined to `keygen`,
/// which the operator invokes deliberately; no other command reads it.
fn os_seed() -> crate::CliResult<[u8; 32]> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    let path = Path::new("/dev/urandom");
    let mut file = std::fs::File::open(path)
        .map_err(|e| crate::CliError::io("open", path, e))?;
    file.read_exact(&mut seed)
        .map_err(|e| crate::CliError::io("read", path, e))?;
    Ok(seed)
}

// ---------------------------------------------------------------------------
// sbom
// ---------------------------------------------------------------------------

/// Repository root, i.e. the parent of `rust_cli/`.
pub fn repo_root() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is rust_cli/ at build time; at run time we are
    // usually invoked from inside the repo, so walk up from the binary's
    // grandparent as well and prefer whichever contains `c_gateway/`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if manifest.join("c_gateway").exists() {
        return manifest;
    }
    if let Some(parent) = manifest.parent() {
        return parent.to_path_buf();
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn cmd_sbom(
    out_path: Option<&Path>,
    manifest: Option<&Path>,
    out: &mut dyn Write,
) -> crate::CliResult<()> {
    let root = repo_root();
    let generated = sbom::build(&root).map_err(crate::CliError::fail)?;
    let document = sbom::render(&generated);
    let manifest_text = sbom::render_manifest(&generated.files);

    let default_out = root.join("sbom").join("cyclonedx.json");
    let sbom_path = out_path.map(Path::to_path_buf).unwrap_or(default_out);
    crate::write_file(&sbom_path, document.as_bytes())?;

    let manifest_path = manifest.map(Path::to_path_buf);
    if let Some(path) = &manifest_path {
        crate::write_file(path, manifest_text.as_bytes())?;
    }

    // The SBOM's own digest is what `compile --sbom-hash` wants.
    let digest = crate::crypto::sha256::sha256(document.as_bytes());
    writeln!(
        out,
        "SBOM out={} files={} components={} serial={} sha256={}",
        sbom_path.display(),
        generated.files.len(),
        generated.components.len(),
        generated.serial_number,
        hex::encode(&digest)
    )
    .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    if let Some(path) = &manifest_path {
        writeln!(out, "MANIFEST out={} entries={}", path.display(), generated.files.len())
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// compile
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn cmd_compile(
    spec_path: &Path,
    key_path: &Path,
    sealed_path: &Path,
    raw: Option<&Path>,
    asm: Option<&Path>,
    sbom_hash: Option<[u8; 32]>,
    dbc_hash: Option<[u8; 32]>,
    toolchain_hash: Option<[u8; 32]>,
    out: &mut dyn Write,
) -> crate::CliResult<()> {
    let source = crate::read_text(spec_path)?;
    let parsed: Spec = spec::parse(&source).map_err(|e| {
        crate::CliError::fail(std::format!("{}: {}", spec_path.display(), e))
    })?;

    // initial_hash = first 32 bytes of SHA-256 over the canonical spec text.
    let source_digest = crate::crypto::sha256::sha256(source.as_bytes());

    let program = spec::compile(&parsed, source_digest);
    let blob = bpf::build(&program);

    // Refuse to emit anything the C verifier would reject.
    let loaded = bpf::load(&blob).map_err(|(status, detail)| {
        crate::CliError::fail(std::format!(
            "internal: emitted blob fails the loader ({}): {}",
            status.name(),
            detail
        ))
    })?;
    let report = verifier::verify(&loaded).map_err(|e| {
        crate::CliError::fail(std::format!(
            "refusing to emit: static verifier rejected the program: {}",
            e
        ))
    })?;

    let seed = crate::read_key_hex(key_path, "private key")?;
    let blobs = [
        sbom_hash.unwrap_or_else(|| zero_or_warn("--sbom-hash", out)),
        dbc_hash.unwrap_or_else(|| zero_or_warn("--dbc-hash", out)),
        toolchain_hash.unwrap_or_else(|| zero_or_warn("--toolchain-hash", out)),
    ];
    let sealed = seal::seal(&blob, &seed, &blobs).map_err(crate::CliError::fail)?;

    // Write every requested artefact, sealed file last so a partial failure
    // never leaves a `.sealed` the gateway would accept.
    if let Some(path) = raw {
        crate::write_file(path, &blob)?;
    }
    if let Some(path) = asm {
        let listing = spec::render_listing(&parsed, &program, &source_digest);
        crate::write_file(path, listing.as_bytes())?;
    }
    crate::write_file(sealed_path, &sealed)?;

    let policy_hash = crate::crypto::sha256::sha256(&blob);
    let payload_hash32 = bpf::policy_hash32(&program.insns);
    writeln!(
        out,
        "COMPILED spec={} sealed={} bytes={} policy_hash={} policy_hash32=0x{:08x}",
        spec_path.display(),
        sealed_path.display(),
        sealed.len(),
        hex::encode(&policy_hash),
        payload_hash32
    )
    .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    writeln!(
        out,
        "PROGRAM insns={} rules={} budget={} frame_reads={} ctx_policy={} initial_hash={}",
        report.insn_count,
        program.rule_start.len(),
        program.budget,
        report.frame_reads,
        program.ctx_policy,
        hex::encode(&source_digest[..4])
    )
    .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    Ok(())
}

/// Warn once, on stdout, that an attestation blob is unset.
fn zero_or_warn(name: &str, out: &mut dyn Write) -> [u8; 32] {
    let _ = writeln!(
        out,
        "WARN {} not supplied; attestation blob is the all-zero digest and is bound into the signature",
        name
    );
    sbom::zero_hash()
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

fn cmd_verify(
    sealed_path: &Path,
    pub_path: &Path,
    as_json: bool,
    out: &mut dyn Write,
) -> crate::CliResult<()> {
    let public = crate::read_key_hex(pub_path, "public key")?;
    let bytes = crate::read_file(sealed_path)?;

    let emit = |out: &mut dyn Write, text: String| -> crate::CliResult<()> {
        writeln!(out, "{}", text)
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))
    };

    match seal::open(&public, &bytes) {
        Ok(opened) => {
            // The envelope can be intact while the *payload* is not a loadable
            // policy image; report that separately instead of implying OK.
            match bpf::load(&opened.payload) {
                Ok(loaded) => match verifier::verify(&loaded) {
                    Ok(vreport) => {
                        let hash32 = bpf::policy_hash32(&loaded.insns);
                        if as_json {
                            let mut o = report::Object::new();
                            o.bool("ok", true)
                                .str("policy_hash", &hex::encode(&opened.policy_hash))
                                .str("signer", &hex::encode(&opened.header.signer_pub))
                                .uint("payload_len", opened.payload.len() as u64)
                                .uint("insn_count", loaded.header.insn_count as u64)
                                .uint("rule_count", loaded.header.rule_count as u64)
                                .uint("budget", loaded.header.budget as u64)
                                .uint("frame_reads", vreport.frame_reads as u64)
                                .raw("policy_hash32", &hash32.to_string())
                                .str("sbom_sha256", &hex::encode(&opened.header.blob_hashes[BLOB_SBOM]))
                                .str("dbc_sha256", &hex::encode(&opened.header.blob_hashes[BLOB_DBC]))
                                .str(
                                    "toolchain_sha256",
                                    &hex::encode(&opened.header.blob_hashes[BLOB_TOOLCHAIN]),
                                );
                            emit(out, o.finish())?;
                        } else {
                            emit(
                                out,
                                std::format!(
                                    "OK sealed={} payload_len={} insn_count={} rules={} budget={} \
                                     policy_hash={} policy_hash32=0x{:08x} signer={}",
                                    sealed_path.display(),
                                    opened.payload.len(),
                                    loaded.header.insn_count,
                                    loaded.header.rule_count,
                                    loaded.header.budget,
                                    hex::encode(&opened.policy_hash),
                                    hash32,
                                    hex::encode(&opened.header.signer_pub)
                                ),
                            )?;
                        }
                        Ok(())
                    }
                    Err(e) => {
                        let msg = std::format!(
                            "FAIL {}: sealed envelope is valid but the payload fails the static \
                             verifier: {}",
                            sealed_path.display(),
                            e
                        );
                        report_fail(as_json, &msg, out)
                    }
                },
                Err((status, detail)) => {
                    let msg = std::format!(
                        "FAIL {}: sealed envelope is valid but the payload is not a loadable \
                         policy image ({}): {}",
                        sealed_path.display(),
                        status.name(),
                        detail
                    );
                    report_fail(as_json, &msg, out)
                }
            }
        }
        Err(e) => {
            let msg = std::format!("FAIL {}: {}", sealed_path.display(), e);
            report_fail(as_json, &msg, out)
        }
    }
}

/// Report a verification failure exactly once.
///
/// The message is printed here (human form, or the JSON object with `--json`),
/// then returned as a `CliError` whose text is empty so `main` does not echo it
/// a second time. `main` still uses `code` for the exit status.
fn report_fail(as_json: bool, message: &str, out: &mut dyn Write) -> crate::CliResult<()> {
    if as_json {
        let mut o = report::Object::new();
        o.bool("ok", false).str("error", message);
        writeln!(out, "{}", o.finish())
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    } else {
        writeln!(out, "{}", message)
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    }
    Err(crate::CliError {
        code: crate::exit::FAIL,
        message: String::new(),
    })
}

// ---------------------------------------------------------------------------
// attack
// ---------------------------------------------------------------------------

fn cmd_attack(
    path: &Path,
    count: u64,
    seed: u64,
    profile: attack::Profile,
    out: &mut dyn Write,
) -> crate::CliResult<()> {
    let frames = attack::generate(profile, seed, count);
    let mut text = String::with_capacity(frames.len() * 64);
    for frame in &frames {
        text.push_str(&frame.to_json());
        text.push('\n');
    }
    crate::write_file(path, text.as_bytes())?;
    writeln!(out, "{}", attack::summary(profile, seed, &frames))
        .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// view
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn cmd_view(
    telemetry: &Path,
    once: bool,
    json: Option<&Path>,
    html: Option<&Path>,
    spec_path: Option<&Path>,
    refresh_s: Option<u32>,
    evidence: Option<&str>,
    source: Option<&str>,
    out: &mut dyn Write,
) -> crate::CliResult<()> {
    // The HTML dashboard is a whole-file render, so it always reads the file
    // once; tail mode is only for the terminal table.
    if let Some(path) = html {
        let (records, summary) = view::read_records(telemetry)?;
        let link = match spec_path {
            None => None,
            Some(p) => {
                let text = crate::read_text(p)?;
                // The provenance digest only feeds the sigblock trailer and does
                // not enter the instruction block, so it cannot move the hash the
                // band is keyed on. Zero is the honest value: this render knows
                // nothing about the signer's source provenance.
                let link = html::link_spec(&text, [0u8; 32]).map_err(|e| {
                    crate::CliError::usage(std::format!("--spec {}: {}", p.display(), e))
                })?;
                Some(link)
            }
        };
        let inputs = html::Inputs {
            telemetry_name: file_label(telemetry),
            records: &records,
            summary: &summary,
            evidence,
            spec: link.as_ref(),
            spec_name: spec_path.map(file_label),
            refresh: refresh_s,
            target: source.or_else(|| {
                // Only identify the repository's own fixture, not an arbitrary
                // file whose name happens to be golden-telemetry.jsonl.
                let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../fixtures/dashboard/golden-telemetry.jsonl");
                (telemetry.canonicalize().ok()? == fixture.canonicalize().ok()?)
                    .then_some("synthetic dashboard fixture")
            }),
        };
        let page = html::render(&inputs);
        html::write(path, &page)?;
        // The counts come from the same reduction the page was built from, not
        // from the markup: the page carries two charts, so counting occurrences
        // in it would report every seam twice.
        writeln!(out, "WROTE html={} {}", path.display(), html::summary_line(&inputs))
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
        if let Some(json) = json {
            crate::write_file(json, html::to_json(&inputs).as_bytes())?;
        }
        if summary.bad_lines > 0 {
            writeln!(out, "WARN {} malformed telemetry line(s)", summary.bad_lines)
                .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
        }
        return Ok(());
    }

    if once {
        let run = view::read_once(telemetry)?;
        let table = view::render_table(&run, telemetry)?;
        write!(out, "{}", table)
            .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
        if let Some(path) = json {
            crate::write_file(path, run.summary.to_json().as_bytes())?;
        }
        if run.summary.bad_lines > 0 {
            // Malformed telemetry is an operator problem, but it is not a
            // verification failure: the frames that did parse are still shown.
            writeln!(out, "WARN {} malformed telemetry line(s)", run.summary.bad_lines)
                .map_err(|e| crate::CliError::io("write", Path::new("<stdout>"), e))?;
        }
        return Ok(());
    }

    // Tail mode: poll the file until stdin closes.
    let poll = std::time::Duration::from_millis(200);
    let run = view::tail(telemetry, out, poll, None)?;
    if let Some(path) = json {
        crate::write_file(path, run.summary.to_json().as_bytes())?;
    }
    Ok(())
}

/// Last path component, for a header that must not print a home directory.
fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_every_documented_form() {
        assert_eq!(
            parse(&argv(&["keygen", "--private", "a", "--public", "b"])).unwrap(),
            Command::Keygen {
                private: PathBuf::from("a"),
                public: PathBuf::from("b"),
            }
        );
        assert_eq!(
            parse(&argv(&["sbom"])).unwrap(),
            Command::Sbom {
                out: None,
                manifest: None
            }
        );
        assert_eq!(
            parse(&argv(&[
                "compile", "--spec", "s", "--key", "k", "--out", "o", "--raw", "r", "--asm", "t"
            ]))
            .unwrap(),
            Command::Compile {
                spec: PathBuf::from("s"),
                key: PathBuf::from("k"),
                out: PathBuf::from("o"),
                raw: Some(PathBuf::from("r")),
                asm: Some(PathBuf::from("t")),
                sbom_hash: None,
                dbc_hash: None,
                toolchain_hash: None,
            }
        );
        assert_eq!(
            parse(&argv(&["verify", "--sealed", "f", "--pub", "p", "--json"])).unwrap(),
            Command::Verify {
                sealed: PathBuf::from("f"),
                public: PathBuf::from("p"),
                json: true,
            }
        );
        assert_eq!(
            parse(&argv(&["attack", "--out", "o", "--count", "50", "--seed", "7"])).unwrap(),
            Command::Attack {
                out: PathBuf::from("o"),
                count: 50,
                seed: 7,
                profile: attack::Profile::Mix,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "view", "--telemetry", "t", "--once", "--json", "j"
            ]))
            .unwrap(),
            Command::View {
                telemetry: PathBuf::from("t"),
                once: true,
                json: Some(PathBuf::from("j")),
                html: None,
                spec: None,
                refresh_s: None,
                evidence: None,
                source: None,
            }
        );
        assert!(matches!(
            parse(&argv(&["view", "--telemetry", "t", "--html", "index.html", "--source", "host replay"])),
            Ok(Command::View { source: Some(label), .. }) if label == "host replay"
        ));
        assert!(parse(&argv(&["view", "--telemetry", "t", "--source", "host replay"])).is_err());
        assert_eq!(parse(&argv(&["selftest"])).unwrap(), Command::Selftest);
    }

    #[test]
    fn hash_flags_are_parsed_as_32_bytes() {
        let h = "ab".repeat(32);
        let cmd = parse(&argv(&[
            "compile", "--spec", "s", "--key", "k", "--out", "o", "--sbom-hash", &h,
        ]))
        .unwrap();
        match cmd {
            Command::Compile { sbom_hash, .. } => {
                assert_eq!(sbom_hash, Some([0xabu8; 32]));
            }
            other => panic!("wrong command {:?}", other),
        }
    }

    #[test]
    fn usage_errors_are_exit_code_2() {
        let cases = [
            argv(&[]),
            argv(&["bogus"]),
            argv(&["verify", "--sealed", "f"]),
            argv(&["verify", "--sealed", "f", "--pub"]),
            argv(&["keygen", "--private", "a"]),
            argv(&["attack", "--out", "o", "--count", "x", "--seed", "1"]),
            argv(&["attack", "--out", "o", "--count", "5"]),
            argv(&["attack", "--out", "o", "--count", "5", "--seed", "1", "--profile", "bad"]),
            argv(&["verify", "--sealed", "f", "--pub", "p", "--nope"]),
            argv(&["sbom", "extra"]),
            argv(&["selftest", "--once"]),
            argv(&["compile", "--spec", "s", "--key", "k", "--out", "o", "--sbom-hash", "zz"]),
        ];
        for case in cases {
            let err = parse(&case).unwrap_err();
            assert_eq!(err.code, crate::exit::USAGE, "case {:?}", case);
        }
    }

    #[test]
    fn duplicate_options_are_rejected() {
        assert_eq!(
            parse(&argv(&["keygen", "--private", "a", "--private", "b", "--public", "c"]))
                .unwrap_err()
                .code,
            crate::exit::USAGE
        );
    }

    #[test]
    fn verify_json_is_a_switch_but_view_json_takes_a_path() {
        assert!(matches!(
            parse(&argv(&["verify", "--sealed", "f", "--pub", "p", "--json"])).unwrap(),
            Command::Verify { json: true, .. }
        ));
        assert!(parse(&argv(&["view", "--telemetry", "t", "--json"])).is_err());
    }

    #[test]
    fn help_is_a_usage_error_carrying_the_usage_text() {
        let err = parse(&argv(&["--help"])).unwrap_err();
        assert_eq!(err.code, crate::exit::USAGE);
        assert!(err.message.contains("sealed-gate-cli keygen"));
    }
}
