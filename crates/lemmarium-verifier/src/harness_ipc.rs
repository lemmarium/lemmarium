//! Real Lean 4.36.0 / Multi-Kernel Subprocess JSON IPC `ProofVerifier` (`harness-protocol-v1`).
//!
//! Bridges Rust `lemmarium-node` to `lemmarium-harness`'s `python3 -m verifier.cli`
//! (`--backend=sandbox | shadow-nanoda | shadow | mock`), executing real Lean 4.36.0
//! verification, optional Linux `bwrap --unshare-all` / `systemd-run` cgroup v2 isolation,
//! upstream `Stub.lean` lazy `.olean` compilation, `Lemmarium.KernelGate` `isDefEq` checks,
//! and `Lemmarium.GoalCheck` `goal_close` verification!

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::types::{
    CommitteeOutcome, ExportedDecl, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_PATCH,
    TAG_TX_PROOF_SUBMIT, TxPayloadHead,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    HARNESS_SCHEMA_VERSION, ProofVerifier, VerifierInfraError, VerifyRequest, VerifyResult,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessBackend {
    /// Production Lean 4.36.0 C++ kernel + `Lemmarium.Harness` + optional `bwrap`/cgroup sandbox.
    Sandbox,
    /// Lean 4.36.0 C++ primary + Rust `nanoda_bin` shadow kernel (`SPEC-02 §0`).
    ShadowNanoda,
    /// Lean 4.36.0 C++ primary + Mock shadow diffing.
    Shadow,
    /// Python `MockProofVerifier` via JSON IPC (cross-platform IPC bridge test mode).
    Mock,
}

impl HarnessBackend {
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::ShadowNanoda => "shadow-nanoda",
            Self::Shadow => "shadow",
            Self::Mock => "mock",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HarnessIpcConfig {
    pub backend: HarnessBackend,
    pub harness_dir: PathBuf,
    pub python_bin: String,
    pub use_bwrap: bool,
    pub use_cgroup: bool,
    pub enforce_prescreen: bool,
}

impl HarnessIpcConfig {
    pub fn new(backend: HarnessBackend, harness_dir: PathBuf) -> Self {
        Self {
            backend,
            harness_dir,
            python_bin: "python3".to_string(),
            use_bwrap: false,
            use_cgroup: false,
            enforce_prescreen: true,
        }
    }
}

/// Production subprocess `ProofVerifier` invoking `lemmarium-harness` (`verifier.cli`).
pub struct HarnessIpcVerifier {
    cfg: HarnessIpcConfig,
}

impl HarnessIpcVerifier {
    pub fn new(cfg: HarnessIpcConfig) -> Result<Self, String> {
        let cli_py = cfg.harness_dir.join("verifier").join("cli.py");
        if !cli_py.is_file() {
            return Err(format!(
                "lemmarium-harness verifier/cli.py not found under '{}' (pass --harness-dir <PATH>)",
                cfg.harness_dir.display()
            ));
        }
        Ok(Self { cfg })
    }

    pub fn config(&self) -> &HarnessIpcConfig {
        &self.cfg
    }
}

#[derive(Debug, Deserialize)]
struct WireExportedDecl {
    name: String,
    kind: u8,
    pe_type_hash: String,
}

#[derive(Debug, Deserialize)]
struct WireVerifyOutcome {
    schema_version: String,
    export_profile: u8,
    verdict_kind: u8,
    reject_kind: u8,
    error: String,
    heartbeats_raw: u64,
    exported_decls: Vec<WireExportedDecl>,
    transitive_axioms: Vec<String>,
    used_dep_cids: Vec<String>,
    stub_sha256: String,
}

#[derive(Debug, Deserialize)]
struct WireVerifyTxResponse {
    schema_version: String,
    #[serde(default)]
    infra_error: Option<String>,
    #[serde(default)]
    verify: Option<WireVerifyOutcome>,
    #[serde(default)]
    goal_match: u8,
    #[serde(default)]
    matched_decl: Option<String>,
    #[serde(default)]
    stub_text: Option<String>,
}

fn parse_hex32(s: &str, label: &str) -> Result<Hash32, VerifierInfraError> {
    let bytes = hex::decode(s).map_err(|e| {
        VerifierInfraError::InternalExporterError(format!("invalid hex for {label} '{s}': {e}"))
    })?;
    if bytes.len() != 32 {
        return Err(VerifierInfraError::InternalExporterError(format!(
            "{label} must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl ProofVerifier for HarnessIpcVerifier {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult, VerifierInfraError> {
        let tx_cid = req.tx_header.tx_cid();
        let tx_cid_hex = hex::encode(tx_cid);

        let (action_tag, mod_name, foundation, cu_declared, goal_close_json) =
            match &req.tx_header.payload_head {
                TxPayloadHead::ProofSubmit {
                    module_name,
                    foundation,
                    compute_units,
                    goal_close,
                    ..
                } => {
                    let gc = match goal_close {
                        Some(gc) => {
                            let stmt = req.goal_close_statement_utf8.as_deref().ok_or_else(|| {
                                VerifierInfraError::DepsUnavailable(format!(
                                    "missing open goal statement for '{}'",
                                    gc.goal_id
                                ))
                            })?;
                            Some(json!({
                                "goal_id": gc.goal_id,
                                "target_decl": gc.target_decl,
                                "statement_utf8": stmt,
                            }))
                        }
                        None => None,
                    };
                    (
                        TAG_TX_PROOF_SUBMIT,
                        module_name.as_str(),
                        foundation.as_str(),
                        *compute_units,
                        gc,
                    )
                }
                TxPayloadHead::ProofPatch {
                    foundation,
                    compute_units,
                    ..
                } => (
                    TAG_TX_PROOF_PATCH,
                    "LmrPatchMod",
                    foundation.as_str(),
                    *compute_units,
                    None,
                ),
                TxPayloadHead::GoalCreate {
                    foundation,
                    compute_units,
                    ..
                } => (
                    TAG_TX_GOAL_CREATE,
                    "LmrGoalCreate",
                    foundation.as_str(),
                    *compute_units,
                    None,
                ),
                TxPayloadHead::GoalDecompose {
                    foundation,
                    compute_units,
                    ..
                } => (
                    TAG_TX_GOAL_DECOMPOSE,
                    "LmrGoalDecompose",
                    foundation.as_str(),
                    *compute_units,
                    None,
                ),
                _ => {
                    return Err(VerifierInfraError::InternalExporterError(
                        "non-compile tx passed to HarnessIpcVerifier".into(),
                    ));
                }
            };

        let budget_raw = (cu_declared as u64).saturating_mul(req.heartbeats_raw_per_cu);
        let deps_json: Vec<serde_json::Value> = req
            .dep_stubs
            .iter()
            .map(|d| {
                json!({
                    "mod_name": d.module_name,
                    "tx_cid": hex::encode(d.tx_cid),
                    "stub_lean": d.stub_lean_utf8,
                    "transitive_axioms": d.transitive_axioms,
                })
            })
            .collect();

        let payload = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": action_tag,
            "mod_name": mod_name,
            "source": req.source_utf8,
            "base_env_id": foundation,
            "export_profile": req.export_profile,
            "tx_cid": tx_cid_hex,
            "budget_raw": budget_raw,
            "cu_declared": cu_declared,
            "node_id": hex::encode(req.node_id),
            "use_bwrap": self.cfg.use_bwrap,
            "use_cgroup": self.cfg.use_cgroup,
            "wall_timeout_sec": req.wall_timeout_sec,
            "deps": deps_json,
            "goal_close": goal_close_json,
        });

        let mut cmd = Command::new(&self.cfg.python_bin);
        cmd.current_dir(&self.cfg.harness_dir)
            .args(["-m", "verifier.cli", "--backend", self.cfg.backend.as_cli_str()]);
        if !self.cfg.enforce_prescreen {
            cmd.arg("--no-prescreen");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            VerifierInfraError::SandboxStartupFailed(format!(
                "failed to spawn '{} -m verifier.cli': {e}",
                self.cfg.python_bin
            ))
        })?;

        let req_bytes = serde_json::to_vec(&payload).map_err(|e| {
            VerifierInfraError::InternalExporterError(format!("serialize verify_tx JSON: {e}"))
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&req_bytes).map_err(|e| {
                VerifierInfraError::SandboxStartupFailed(format!("write harness stdin: {e}"))
            })?;
        }

        let output = child.wait_with_output().map_err(|e| {
            VerifierInfraError::SandboxStartupFailed(format!("wait harness child: {e}"))
        })?;

        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let stderr_str = String::from_utf8_lossy(&output.stderr);

        // Exit code 2 denotes structured Priority-0 VerifierInfraError from harness CLI
        if output.status.code() == Some(2) {
            if let Ok(resp) = serde_json::from_str::<WireVerifyTxResponse>(&stdout_str)
                && let Some(msg) = resp.infra_error
            {
                return Err(VerifierInfraError::SandboxStartupFailed(msg));
            }
            return Err(VerifierInfraError::SandboxStartupFailed(format!(
                "harness infra error (exit 2): {}",
                stderr_str.trim()
            )));
        }

        if !output.status.success() {
            return Err(VerifierInfraError::SandboxStartupFailed(format!(
                "harness exited {}: stdout='{}' stderr='{}'",
                output.status,
                stdout_str.chars().take(400).collect::<String>(),
                stderr_str.chars().take(400).collect::<String>()
            )));
        }

        let resp: WireVerifyTxResponse = serde_json::from_str(&stdout_str).map_err(|e| {
            VerifierInfraError::InternalExporterError(format!(
                "invalid harness JSON stdout: {e} (raw='{}')",
                stdout_str.chars().take(300).collect::<String>()
            ))
        })?;

        if resp.schema_version != HARNESS_SCHEMA_VERSION {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "unexpected harness schema_version '{}'",
                resp.schema_version
            )));
        }
        if let Some(msg) = resp.infra_error {
            return Err(VerifierInfraError::SandboxStartupFailed(msg));
        }
        let wire = resp.verify.ok_or_else(|| {
            VerifierInfraError::InternalExporterError("missing 'verify' object in harness response".into())
        })?;
        if wire.schema_version != HARNESS_SCHEMA_VERSION {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "unexpected VerifyOutcome schema_version '{}'",
                wire.schema_version
            )));
        }

        let is_pass = wire.verdict_kind == CommitteeOutcome::VERDICT_PASS;
        let mut exported_decls = Vec::with_capacity(wire.exported_decls.len());
        if is_pass {
            for d in wire.exported_decls {
                exported_decls.push(ExportedDecl {
                    name: d.name,
                    kind: d.kind,
                    type_hash: parse_hex32(&d.pe_type_hash, "pe_type_hash")?,
                });
            }
            exported_decls.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
            exported_decls.dedup_by(|a, b| a.name == b.name);
            exported_decls.truncate(128);
        }

        let mut used_dep_cids = Vec::with_capacity(wire.used_dep_cids.len());
        if is_pass {
            for c in wire.used_dep_cids {
                used_dep_cids.push(parse_hex32(&c, "used_dep_cid")?);
            }
            used_dep_cids.sort();
            used_dep_cids.dedup();
        }

        let mut transitive_axioms = wire.transitive_axioms;
        transitive_axioms.sort();
        transitive_axioms.dedup();
        transitive_axioms.truncate(16);

        let (stub_lean_raw, stub_cid) = if is_pass {
            if let Some(stub_txt) = resp.stub_text {
                let raw = stub_txt.into_bytes();
                let computed_cid = sha256(&raw);
                if !wire.stub_sha256.is_empty() {
                    let expected_cid = parse_hex32(&wire.stub_sha256, "stub_sha256")?;
                    if computed_cid != expected_cid {
                        return Err(VerifierInfraError::InternalExporterError(format!(
                            "harness stub_text SHA-256 mismatch: computed {} != reported {}",
                            hex::encode(computed_cid),
                            wire.stub_sha256
                        )));
                    }
                }
                (Some(raw), Some(computed_cid))
            } else if !wire.stub_sha256.is_empty() {
                return Err(VerifierInfraError::InternalExporterError(
                    "harness reported non-empty stub_sha256 without stub_text payload".into(),
                ));
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let mut outcome = CommitteeOutcome {
            tx_cid,
            block_ref: req.tx_header.block_ref,
            verdict_kind: wire.verdict_kind,
            reject_kind: wire.reject_kind,
            verdict_hash: [0u8; 32],
            stub_cid,
            goal_match: if is_pass {
                resp.goal_match
            } else {
                CommitteeOutcome::GOAL_MATCH_NONE
            },
            matched_decl: if is_pass { resp.matched_decl } else { None },
            used_dep_cids,
            transitive_axioms,
            exported_decls,
        };
        outcome.verdict_hash = outcome.calc_verdict_hash(req.network, &req.genesis_hash, foundation);

        Ok(VerifyResult {
            schema_version: HARNESS_SCHEMA_VERSION,
            export_profile: wire.export_profile,
            outcome,
            heartbeats_raw: wire.heartbeats_raw,
            stub_lean_raw,
            simulated_delay_ms: 0,
            error: wire.error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use lemmarium_crypto::{AuthKeypair, SIG_ALG_ED25519};
    use lemmarium_protocol::params::ProtocolParams;
    use lemmarium_protocol::types::{ContentBlobRef, Network, TxHeader};

    #[test]
    fn harness_ipc_mock_backend_roundtrip_if_available() {
        let harness_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("lemmarium-harness");
        if !harness_dir.join("verifier").join("cli.py").is_file() {
            return;
        }
        // Probe available Python executable (`python3` or `python`)
        let py = if Command::new("python3").arg("--version").output().is_ok() {
            "python3"
        } else if Command::new("python").arg("--version").output().is_ok() {
            "python"
        } else {
            return;
        };

        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, harness_dir);
        cfg.python_bin = py.to_string();
        let verifier = HarnessIpcVerifier::new(cfg).expect("init HarnessIpcVerifier");

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
        let src = "module\npublic theorem ipc_ok : True := trivial\n";
        let blob = ContentBlobRef {
            role: 1,
            cid: sha256(src.as_bytes()),
            raw_bytes: src.len() as u32,
            chunk_root: sha256(src.as_bytes()),
        };
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x44; 32],
            sender: kp.wallet_id(),
            sender_pubkey_opt: Some(kp.public_key()),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "U_0123456789abcdef.IpcTest".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![blob],
            },
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();

        let params = ProtocolParams::devnet_v1();
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            hdr,
            src.to_string(),
            [0x09; 32],
            &params,
        );
        let res = verifier.verify(&req).expect("IPC mock verify");
        assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert!(res.stub_lean_raw.is_some());
        assert_eq!(res.outcome.stub_cid, res.stub_lean_raw.as_deref().map(sha256));
    }
}
