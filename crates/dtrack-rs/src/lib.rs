//! `dtrack-rs` — OWASP Dependency-Track SBOM Client & EU CRA / BSI TR-03183 CSAF 2.0 VEX Engine (`v3.1.0-MASTER`).
//!
//! Co-architected with Sabin Ranjit (evolving `DTrackAuditor` into memory-safe Rust for NLnet
//! `CodeSupply` / `Restack [Note 1]` and Germany Sovereign Tech Fund WP1/WP2):
//! 1. Ingests **CycloneDX 1.6** (`bomFormat: "CycloneDX"`) and **SPDX 3.0** (`spdxVersion: "SPDX-3.0"`) SBOMs.
//! 2. Builds deterministic **OWASP Dependency-Track `/api/v1/bom`** upload envelopes.
//! 3. Evaluates **VEX (Vulnerability Exploitability eXchange)** status (`NotAffected`, `Affected`, `Fixed`, `UnderInvestigation`).
//! 4. Emits **EU Cyber Resilience Act (CRA) & German BSI TR-03183 CSAF 2.0 / VEX JSON attestations**
//!    signed with `BLAKE3` + `Ed25519`.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Crate version, so a loaded addon can report which engine build it carries.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The value recorded for a fact the source document does not state.
///
/// An absent version or licence is preserved as this marker, never replaced by
/// a plausible-looking default such as `0.0.0`, `MIT OR Apache-2.0` or
/// `NOASSERTION`.
pub const UNKNOWN: &str = "unknown";

/// Supported SBOM wire standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SbomDocumentFormat {
    CycloneDx1_6,
    Spdx3_0,
}

/// Normalized software component extracted from CycloneDX 1.6 or SPDX 3.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub purl: String,
    pub spdx_license: String,
}

/// What an SBOM or lockfile stated about its components, and what it did not.
///
/// `complete` is true only when every component carries a stated version and a
/// stated licence. The unknown lists name the components a reader has to chase,
/// sorted so two runs over the same input produce the same record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomCoverage {
    pub components_total: usize,
    pub components_with_known_version: usize,
    pub components_with_unknown_version: usize,
    pub components_with_known_licence: usize,
    pub components_with_unknown_licence: usize,
    pub unknown_version_components: Vec<String>,
    pub unknown_licence_components: Vec<String>,
    pub complete: bool,
}

fn non_empty(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// A stated fact, or `None` when the source says nothing or says `unknown`,
/// `NOASSERTION` or `NONE`.
fn stated(value: Option<&str>) -> Option<String> {
    let trimmed = non_empty(value)?;
    if trimmed.eq_ignore_ascii_case(UNKNOWN)
        || trimmed.eq_ignore_ascii_case("NOASSERTION")
        || trimmed.eq_ignore_ascii_case("NONE")
    {
        return None;
    }
    Some(trimmed)
}

fn is_unknown(value: &str) -> bool {
    stated(Some(value)).is_none()
}

fn purl_or_generic(purl: Option<&str>, name: &str, version: &str) -> String {
    if let Some(purl) = stated(purl) {
        return purl;
    }
    if is_unknown(version) {
        format!("pkg:generic/{name}")
    } else {
        format!("pkg:generic/{name}@{version}")
    }
}

/// Build a component from optional facts, recording [`UNKNOWN`] for anything
/// the caller did not state. A missing purl is built from the name (and the
/// version when one is known) under the `generic` type rather than a guessed
/// ecosystem.
pub fn sbom_component(
    name: &str,
    version: Option<&str>,
    purl: Option<&str>,
    spdx_license: Option<&str>,
) -> SbomComponent {
    let name = non_empty(Some(name)).unwrap_or_else(|| UNKNOWN.to_string());
    let version = stated(version).unwrap_or_else(|| UNKNOWN.to_string());
    let purl = purl_or_generic(purl, &name, &version);
    let spdx_license = stated(spdx_license).unwrap_or_else(|| UNKNOWN.to_string());
    SbomComponent {
        name,
        version,
        purl,
        spdx_license,
    }
}

/// Coverage of a component list: how many carry a stated version and licence,
/// and which ones do not.
pub fn sbom_coverage(components: &[SbomComponent]) -> SbomCoverage {
    let mut unknown_version_components: Vec<String> = components
        .iter()
        .filter(|component| is_unknown(&component.version))
        .map(|component| component.name.clone())
        .collect();
    let mut unknown_licence_components: Vec<String> = components
        .iter()
        .filter(|component| is_unknown(&component.spdx_license))
        .map(|component| component.name.clone())
        .collect();
    unknown_version_components.sort();
    unknown_licence_components.sort();
    let unknown_versions = unknown_version_components.len();
    let unknown_licences = unknown_licence_components.len();
    SbomCoverage {
        components_total: components.len(),
        components_with_known_version: components.len() - unknown_versions,
        components_with_unknown_version: unknown_versions,
        components_with_known_licence: components.len() - unknown_licences,
        components_with_unknown_licence: unknown_licences,
        unknown_version_components,
        unknown_licence_components,
        complete: unknown_versions == 0 && unknown_licences == 0,
    }
}

/// VEX exploitability status per CycloneDX VEX / OASIS CSAF 2.0 / BSI TR-03183-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

/// Machine-readable VEX justification when status is `NotAffected` or `Fixed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexJustification {
    CodeNotReachable,
    ProtectedByCompiler,
    MitigatedByLokahiGate,
    SymbolicAstPatchApplied,
}

/// A single VEX statement linking a CVE/CWE to a component PURL and its exploitability justification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStatement {
    pub vulnerability_id: String,
    pub cwe_id: String,
    pub product_purl: String,
    pub status: VexStatus,
    pub justification: Option<VexJustification>,
    pub remediation_detail: String,
}

/// Signed EU Cyber Resilience Act (CRA) & BSI TR-03183 CSAF 2.0 / VEX Attestation Bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsafVexAttestation {
    pub csaf_version: String,
    pub profile: String,
    pub project_name: String,
    pub project_version: String,
    pub sbom_format: SbomDocumentFormat,
    pub components: Vec<SbomComponent>,
    pub vex_statements: Vec<VexStatement>,
    /// What the component list states and what it does not. Derived from
    /// `components`, so a verifier recomputes it; absent on documents signed
    /// before coverage was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<SbomCoverage>,
    pub attestation_blake3: String,
    pub ed25519_pubkey_hex: String,
    pub ed25519_sig_hex: String,
}

fn cyclone_dx_license(component: &Value) -> Option<String> {
    let first = component["licenses"].as_array()?.first()?;
    stated(first["license"]["id"].as_str())
        .or_else(|| stated(first["license"]["name"].as_str()))
        .or_else(|| stated(first["expression"].as_str()))
}

/// Parse either a **CycloneDX 1.6** JSON document or an **SPDX 3.0** JSON document into normalized `SbomComponent`s.
pub fn parse_sbom_document(json_str: &str) -> Result<(SbomDocumentFormat, Vec<SbomComponent>), String> {
    let root: Value = serde_json::from_str(json_str).map_err(|e| format!("Invalid SBOM JSON: {e}"))?;
    let mut components = Vec::new();

    if root.get("spdxVersion").is_some() || root.get("@context").is_some() {
        // SPDX 3.0 / 2.3 JSON
        if let Some(pkgs) = root["packages"].as_array().or_else(|| root["elements"].as_array()) {
            for p in pkgs {
                let version = p["versionInfo"]
                    .as_str()
                    .or_else(|| p["packageVersion"].as_str());
                let licence = p["licenseConcluded"]
                    .as_str()
                    .or_else(|| p["licenseDeclared"].as_str());
                components.push(sbom_component(
                    p["name"].as_str().unwrap_or(UNKNOWN),
                    version,
                    p["purl"].as_str(),
                    licence,
                ));
            }
        }
        Ok((SbomDocumentFormat::Spdx3_0, components))
    } else {
        // CycloneDX 1.6 JSON
        if let Some(comps) = root["components"].as_array() {
            for c in comps {
                let licence = cyclone_dx_license(c);
                components.push(sbom_component(
                    c["name"].as_str().unwrap_or(UNKNOWN),
                    c["version"].as_str(),
                    c["purl"].as_str(),
                    licence.as_deref(),
                ));
            }
        }
        Ok((SbomDocumentFormat::CycloneDx1_6, components))
    }
}

/// Parse a Rust `Cargo.lock` or Node.js `package-lock.json` text into normalized `SbomComponent`s
/// so enterprise users can generate CycloneDX 1.6 & CSAF 2.0 VEX attestations directly from repository lockfiles.
///
/// A lockfile entry with no version is kept with [`UNKNOWN`] rather than dropped
/// or given a made-up version, and a licence the lockfile does not state is
/// [`UNKNOWN`] rather than a default.
pub fn parse_lockfile_to_components(lockfile_text: &str) -> Vec<SbomComponent> {
    let trimmed = lockfile_text.trim();
    if trimmed.starts_with('{') {
        // Node.js `package-lock.json`
        let mut out = Vec::new();
        if let Ok(root) = serde_json::from_str::<Value>(trimmed) {
            if let Some(pkgs) = root["packages"].as_object() {
                for (path_key, meta) in pkgs {
                    let name = non_empty(meta["name"].as_str())
                        .unwrap_or_else(|| path_key.trim_start_matches("node_modules/").to_string());
                    if name.is_empty() {
                        continue;
                    }
                    let mut component =
                        sbom_component(&name, meta["version"].as_str(), None, meta["license"].as_str());
                    component.purl = if is_unknown(&component.version) {
                        format!("pkg:npm/{name}")
                    } else {
                        format!("pkg:npm/{name}@{}", component.version)
                    };
                    out.push(component);
                }
            }
        }
        return out;
    }

    // Rust `Cargo.lock` (`[[package]]` blocks)
    let mut components = Vec::new();
    for block in trimmed.split("[[package]]").skip(1) {
        let mut name = String::new();
        let mut version = String::new();
        for line in block.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("name = ") {
                name = rest.trim_matches('"').to_string();
            } else if let Some(rest) = l.strip_prefix("version = ") {
                version = rest.trim_matches('"').to_string();
            }
        }
        if !name.is_empty() {
            let mut component = sbom_component(&name, Some(&version), None, None);
            component.purl = if is_unknown(&component.version) {
                format!("pkg:cargo/{name}")
            } else {
                format!("pkg:cargo/{name}@{}", component.version)
            };
            components.push(component);
        }
    }
    components
}

/// Construct an OWASP Dependency-Track `/api/v1/bom` PUT payload (`DTrackAuditor` protocol compatible).
pub fn build_dependency_track_bom_payload(
    project_name: &str,
    project_version: &str,
    auto_create: bool,
    cyclonedx_json: &str,
) -> Value {
    json!({
        "projectName": project_name,
        "projectVersion": project_version,
        "autoCreate": auto_create,
        "bom": cyclonedx_json
    })
}

/// Generate and cryptographically sign an **EU CRA & German BSI TR-03183 CSAF 2.0 / VEX Attestation**
/// combining SBOM components and `arniko-audit` symbolic remediation proofs.
pub fn generate_csaf_2_0_vex_attestation(
    project_name: &str,
    project_version: &str,
    sbom_format: SbomDocumentFormat,
    components: Vec<SbomComponent>,
    vex_statements: Vec<VexStatement>,
    signing_seed: &str,
) -> CsafVexAttestation {
    let comps_json = serde_json::to_string(&components).unwrap_or_default();
    let vex_json = serde_json::to_string(&vex_statements).unwrap_or_default();
    let material = format!(
        "CSAF-2.0:{project_name}:{project_version}:{sbom_format:?}:{comps_json}:{vex_json}"
    );
    let attestation_blake3 = blake3::hash(material.as_bytes()).to_hex().to_string();

    let key_digest = blake3::hash(format!("dtrack-rs-cra-signer-v3.1:{signing_seed}").as_bytes());
    let signing_key = SigningKey::from_bytes(key_digest.as_bytes());
    let verifying_key = signing_key.verifying_key();
    let sig: Signature = signing_key.sign(attestation_blake3.as_bytes());
    let coverage = Some(sbom_coverage(&components));

    CsafVexAttestation {
        csaf_version: "2.0".into(),
        profile: "csaf_vex (EU-CRA + BSI-TR-03183-2)".into(),
        project_name: project_name.into(),
        project_version: project_version.into(),
        sbom_format,
        components,
        vex_statements,
        coverage,
        attestation_blake3,
        ed25519_pubkey_hex: hex::encode(verifying_key.to_bytes()),
        ed25519_sig_hex: hex::encode(sig.to_bytes()),
    }
}

impl CsafVexAttestation {
    /// Verify the `BLAKE3` digest and `Ed25519` signature of the CSAF 2.0 / VEX attestation bundle.
    pub fn verify_signature(&self) -> bool {
        let comps_json = serde_json::to_string(&self.components).unwrap_or_default();
        let vex_json = serde_json::to_string(&self.vex_statements).unwrap_or_default();
        let material = format!(
            "CSAF-2.0:{}:{}:{:?}:{}:{}",
            self.project_name, self.project_version, self.sbom_format, comps_json, vex_json
        );
        let expected_hash = blake3::hash(material.as_bytes()).to_hex().to_string();
        if expected_hash != self.attestation_blake3 {
            return false;
        }
        if let Some(coverage) = &self.coverage {
            if *coverage != sbom_coverage(&self.components) {
                return false;
            }
        }
        let Ok(pk_bytes) = hex::decode(&self.ed25519_pubkey_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.ed25519_sig_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(self.attestation_blake3.as_bytes(), &sig).is_ok()
    }
}

/// Evaluate Sabin Ranjit's `DTrackAuditor` CI severity threshold rules
/// (e.g. `"-r critical:1:true,high:2:true,medium:10:false"`).
/// Returns `Ok(())` if all thresholds pass or have `fail=false`, or `Err(reason)` if a blocking rule trips.
pub fn evaluate_dtrack_severity_rules(
    counts_by_severity: &std::collections::BTreeMap<String, usize>,
    rules_spec: &str,
) -> Result<(), String> {
    for raw_rule in rules_spec.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = raw_rule.split(':').collect();
        if parts.len() != 3 {
            continue;
        }
        let sev = parts[0].trim().to_ascii_uppercase();
        let threshold: usize = parts[1].trim().parse().unwrap_or(1);
        let should_fail = matches!(parts[2].trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes");

        let actual = counts_by_severity
            .get(&sev)
            .or_else(|| counts_by_severity.get(&sev.to_ascii_lowercase()))
            .copied()
            .unwrap_or(0);
        if actual >= threshold && should_fail {
            return Err(format!(
                "DTrackAuditor rule tripped: {sev} count ({actual}) >= threshold ({threshold})"
            ));
        }
    }
    Ok(())
}

/// Cross-Framework Compliance Control Mapping (`CriteriaMeter` by Sabin Ranjit):
/// Maps a CWE ID to its corresponding controls across **SLSA v1.2**, **OWASP ASVS 5.0**,
/// **SOC 2**, **GDPR**, **ISO 27001:2022**, and **EU Cyber Resilience Act (CRA)**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriteriaMeterControlMapping {
    pub cwe_id: String,
    pub domain: String,
    pub slsa_v1_2: &'static str,
    pub owasp_asvs_5_0: &'static str,
    pub soc2_tsc: &'static str,
    pub gdpr_art: &'static str,
    pub iso27001_2022: &'static str,
    pub eu_cra_annex_i: &'static str,
}

pub fn map_cwe_to_criteriameter_controls(cwe_id: &str) -> CriteriaMeterControlMapping {
    let norm = cwe_id.trim().to_ascii_uppercase();
    let (domain, slsa, asvs, soc2, gdpr, iso, cra) = match norm.as_str() {
        "CWE-798" => (
            "secret_management",
            "SLSA-BUILD-L2-CREDENTIALS",
            "ASVS-V2.10.4 (No Hardcoded Secrets)",
            "CC6.1 (Logical Access & Secrets)",
            "Art. 32(1)(a) (Pseudonymisation & Encryption)",
            "A.8.24 (Use of Cryptography & Key Mgmt)",
            "CRA-Annex-I-1(2)(f) (Confidentiality of Secrets)",
        ),
        "CWE-295" | "CWE-327" => (
            "cryptography_and_signing",
            "SLSA-PROVENANCE-AUTH",
            "ASVS-V9.1.2 (Strict TLS & Modern Cipher Suites)",
            "CC6.7 (Transmission Integrity)",
            "Art. 32(1)(a) (State-of-the-Art Cryptography)",
            "A.8.24 (Cryptographic Controls)",
            "CRA-Annex-I-1(2)(e) (State-of-the-Art Encryption)",
        ),
        "CWE-78" | "CWE-89" | "CWE-94" => (
            "build_process_integrity",
            "SLSA-BUILD-ISOLATION-L3",
            "ASVS-V5.3.8 (OS Command & Interpreter Injection Defense)",
            "CC7.1 (System Operations & Input Integrity)",
            "Art. 25 (Data Protection by Design)",
            "A.8.28 (Secure Coding Principles)",
            "CRA-Annex-I-1(2)(d) (Protection from Unauthorized Manipulation)",
        ),
        _ => (
            "dependency_management",
            "SLSA-SOURCE-TRACK",
            "ASVS-V14.2.1 (Dependency & SBOM Hygiene)",
            "CC8.1 (Change & Vulnerability Management)",
            "Art. 32(1)(d) (Regular Security Testing)",
            "A.8.8 (Management of Technical Vulnerabilities)",
            "CRA-Annex-I-2(1) (SBOM & Coordinated Vulnerability Handling)",
        ),
    };
    CriteriaMeterControlMapping {
        cwe_id: norm,
        domain: domain.into(),
        slsa_v1_2: slsa,
        owasp_asvs_5_0: asvs,
        soc2_tsc: soc2,
        gdpr_art: gdpr,
        iso27001_2022: iso,
        eu_cra_annex_i: cra,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cyclonedx_spdx_parsing_and_csaf_2_0_vex_ed25519_signature() {
        let cdx = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"name": "lokahi-gate", "version": "0.2.0", "purl": "pkg:cargo/lokahi-gate@0.2.0"},
                {"name": "arniko-audit", "version": "0.2.0", "purl": "pkg:cargo/arniko-audit@0.2.0"}
            ]
        }"#;
        let (fmt, comps) = parse_sbom_document(cdx).unwrap();
        assert_eq!(fmt, SbomDocumentFormat::CycloneDx1_6);
        assert_eq!(comps.len(), 2);

        let spdx = r#"{
            "spdxVersion": "SPDX-3.0",
            "packages": [
                {"name": "dirgha-core", "versionInfo": "0.2.0", "licenseConcluded": "MIT OR Apache-2.0"}
            ]
        }"#;
        let (spdx_fmt, spdx_comps) = parse_sbom_document(spdx).unwrap();
        assert_eq!(spdx_fmt, SbomDocumentFormat::Spdx3_0);
        assert_eq!(spdx_comps.len(), 1);

        let dtrack_payload = build_dependency_track_bom_payload("dirgha-kernel", "0.2.0", true, cdx);
        assert_eq!(dtrack_payload["projectName"], "dirgha-kernel");

        let vex = vec![VexStatement {
            vulnerability_id: "CVE-2026-4091".into(),
            cwe_id: "CWE-295".into(),
            product_purl: "pkg:cargo/lokahi-gate@0.2.0".into(),
            status: VexStatus::Fixed,
            justification: Some(VexJustification::SymbolicAstPatchApplied),
            remediation_detail: "Patched via ARNIKO-AST-CWE295-TLS-STRICT".into(),
        }];

        let attestation = generate_csaf_2_0_vex_attestation(
            "dirgha-kernel",
            "0.2.0",
            fmt,
            comps,
            vex,
            "sabin-ranjit-dtrack-seed",
        );
        assert!(attestation.verify_signature());

        let cargo_lock = r#"
[[package]]
name = "lokahi-gate"
version = "0.2.0"

[[package]]
name = "dirgha-core"
version = "0.2.0"
"#;
        let parsed_cargo = parse_lockfile_to_components(cargo_lock);
        assert_eq!(parsed_cargo.len(), 2);
        assert_eq!(parsed_cargo[0].purl, "pkg:cargo/lokahi-gate@0.2.0");

        let pkg_lock = r#"{
            "name": "dirgha",
            "packages": {
                "node_modules/commander": { "version": "12.1.0", "license": "MIT" }
            }
        }"#;
        let parsed_npm = parse_lockfile_to_components(pkg_lock);
        assert_eq!(parsed_npm.len(), 1);
        assert_eq!(parsed_npm[0].purl, "pkg:npm/commander@12.1.0");

        // Verify Sabin's DTrackAuditor `-r` severity rule evaluator & CriteriaMeter 6-framework mapper
        let mut counts = std::collections::BTreeMap::new();
        counts.insert("CRITICAL".to_string(), 1);
        counts.insert("HIGH".to_string(), 1);
        assert!(evaluate_dtrack_severity_rules(&counts, "critical:2:true,high:2:true").is_ok());
        assert!(evaluate_dtrack_severity_rules(&counts, "critical:1:true,high:2:true").is_err());

        let cm = map_cwe_to_criteriameter_controls("CWE-798");
        assert_eq!(cm.domain, "secret_management");
        assert!(cm.owasp_asvs_5_0.contains("ASVS-V2.10.4"));
    }

    #[test]
    fn test_unknown_versions_and_licences_are_preserved_and_reported() {
        // package-lock.json: an entry with no version and an entry with no licence.
        let pkg_lock = r#"{
            "name": "fixture",
            "packages": {
                "node_modules/known": { "version": "1.2.3", "license": "MIT" },
                "node_modules/no-version": { "license": "Apache-2.0" },
                "node_modules/no-licence": { "version": "2.0.0" }
            }
        }"#;
        let parsed = parse_lockfile_to_components(pkg_lock);
        let no_version = parsed
            .iter()
            .find(|c| c.name == "no-version")
            .expect("no-version component");
        assert_eq!(no_version.version, UNKNOWN);
        assert_eq!(no_version.purl, "pkg:npm/no-version");
        assert_eq!(no_version.spdx_license, "Apache-2.0");
        let no_licence = parsed
            .iter()
            .find(|c| c.name == "no-licence")
            .expect("no-licence component");
        assert_eq!(no_licence.version, "2.0.0");
        assert_eq!(no_licence.spdx_license, UNKNOWN);
        assert!(!parsed.iter().any(|c| c.version == "0.0.0"));
        assert!(!parsed.iter().any(|c| c.spdx_license == "MIT" && c.name != "known"));

        // Cargo.lock states no licence at all, and a package with no version is
        // kept as unknown rather than dropped.
        let cargo_lock = r#"
[[package]]
name = "serde"
version = "1.0.203"

[[package]]
name = "unversioned"
"#;
        let cargo = parse_lockfile_to_components(cargo_lock);
        assert_eq!(cargo.len(), 2);
        let serde = cargo.iter().find(|c| c.name == "serde").unwrap();
        assert_eq!(serde.spdx_license, UNKNOWN);
        assert_eq!(serde.purl, "pkg:cargo/serde@1.0.203");
        let unversioned = cargo.iter().find(|c| c.name == "unversioned").unwrap();
        assert_eq!(unversioned.version, UNKNOWN);
        assert_eq!(unversioned.purl, "pkg:cargo/unversioned");
        assert_eq!(unversioned.spdx_license, UNKNOWN);

        // CycloneDX and SPDX documents with no version and no licence.
        let cdx = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"name": "no-facts"},
                {"name": "stated", "version": "3.1.4", "purl": "pkg:npm/stated@3.1.4", "licenses": [{"license": {"id": "ISC"}}]}
            ]
        }"#;
        let (_, cdx_components) = parse_sbom_document(cdx).unwrap();
        let no_facts = cdx_components.iter().find(|c| c.name == "no-facts").unwrap();
        assert_eq!(no_facts.version, UNKNOWN);
        assert_eq!(no_facts.spdx_license, UNKNOWN);
        assert_eq!(no_facts.purl, "pkg:generic/no-facts");
        let stated_component = cdx_components.iter().find(|c| c.name == "stated").unwrap();
        assert_eq!(stated_component.spdx_license, "ISC");

        let spdx = r#"{
            "spdxVersion": "SPDX-3.0",
            "packages": [
                {"name": "bare"},
                {"name": "declared", "versionInfo": "0.9.0", "licenseDeclared": "NOASSERTION"}
            ]
        }"#;
        let (_, spdx_components) = parse_sbom_document(spdx).unwrap();
        let bare = spdx_components.iter().find(|c| c.name == "bare").unwrap();
        assert_eq!(bare.version, UNKNOWN);
        assert_eq!(bare.spdx_license, UNKNOWN);
        let declared = spdx_components.iter().find(|c| c.name == "declared").unwrap();
        assert_eq!(declared.version, "0.9.0");
        assert_eq!(declared.spdx_license, UNKNOWN);

        // Coverage names what is unknown, and the attestation carries it.
        let coverage = sbom_coverage(&cdx_components);
        assert_eq!(coverage.components_total, 2);
        assert_eq!(coverage.components_with_unknown_version, 1);
        assert_eq!(coverage.components_with_unknown_licence, 1);
        assert_eq!(coverage.unknown_version_components, vec!["no-facts".to_string()]);
        assert_eq!(coverage.unknown_licence_components, vec!["no-facts".to_string()]);
        assert!(!coverage.complete);

        let vex = vec![VexStatement {
            vulnerability_id: "CVE-2026-1".into(),
            cwe_id: "CWE-78".into(),
            product_purl: "pkg:generic/no-facts".into(),
            status: VexStatus::UnderInvestigation,
            justification: None,
            remediation_detail: String::new(),
        }];
        let attestation = generate_csaf_2_0_vex_attestation(
            "fixture",
            "0.1.0",
            SbomDocumentFormat::CycloneDx1_6,
            cdx_components,
            vex,
            "test-seed",
        );
        assert!(attestation.verify_signature());
        assert_eq!(attestation.coverage.as_ref(), Some(&coverage));

        // Tampering with the coverage fails verification.
        let mut tampered = attestation.clone();
        if let Some(cov) = tampered.coverage.as_mut() {
            cov.complete = true;
        }
        assert!(!tampered.verify_signature());

        // A document signed before coverage existed still verifies.
        let mut legacy = serde_json::to_value(&attestation).unwrap();
        legacy.as_object_mut().unwrap().remove("coverage");
        let legacy: CsafVexAttestation = serde_json::from_value(legacy).unwrap();
        assert!(legacy.coverage.is_none());
        assert!(legacy.verify_signature());
    }
}
