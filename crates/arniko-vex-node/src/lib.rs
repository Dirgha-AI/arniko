//! `arniko-vex-node` — the napi-rs addon that puts `dtrack-rs` behind a TypeScript API.
//!
//! Three exports, all speaking the crate's own serde representation as JSON text:
//!
//! - `generateVex(input_json) -> attestation_json`
//! - `verifyVex(document_json) -> verification_json`
//! - `engineInfo() -> info_json`
//!
//! The boundary is JSON because the artifact this engine produces *is* a signed document:
//! a CSAF 2.0 VEX attestation is stored, transmitted and verified as text, and the signature
//! covers the fields of that document. Handing the engine the exact text that was signed is
//! the only way `verifyVex` can be trusted to notice a single edited byte.
//!
//! Nothing here invents a shape. Input findings are mapped onto `dtrack_rs::VexStatement`
//! and the output is `dtrack_rs::CsafVexAttestation` serialized, so the Rust crate stays the
//! single definition of both.

use dtrack_rs::{
    generate_csaf_2_0_vex_attestation, sbom_component, CsafVexAttestation, SbomComponent,
    SbomDocumentFormat, VexJustification, VexStatement, VexStatus,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Engine identity, so a caller can report which build is loaded instead of assuming.
#[napi]
pub fn engine_info() -> String {
    json!({
        "engine": "dtrack-rs",
        "engine_version": dtrack_rs::VERSION,
        "addon_version": env!("CARGO_PKG_VERSION"),
        "csaf_version": "2.0",
        "signature": "ed25519",
        "digest": "blake3",
    })
    .to_string()
}

/// Sign a CSAF 2.0 VEX attestation from a set of findings.
#[napi]
pub fn generate_vex(input_json: String) -> Result<String> {
    let input: VexGenerationInput = serde_json::from_str(&input_json)
        .map_err(|e| Error::new(Status::InvalidArg, format!("invalid VEX input: {e}")))?;

    let project_name = require_non_empty(&input.project_name, "projectName")?;
    let project_version = require_non_empty(&input.project_version, "projectVersion")?;
    let signing_seed = require_non_empty(&input.signing_seed, "signingSeed")?;

    // A document with no statements asserts nothing while still carrying a valid signature,
    // which is the most misleading output this engine could produce. Refuse it.
    if input.findings.is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            "findings must contain at least one finding; a VEX document with no statements asserts nothing",
        ));
    }

    let sbom_format = match input.sbom_format.as_deref() {
        None => SbomDocumentFormat::CycloneDx1_6,
        Some(raw) => serde_json::from_value::<SbomDocumentFormat>(json!(raw)).map_err(|_| {
            Error::new(
                Status::InvalidArg,
                format!(
                    "unknown sbomFormat {raw:?}; expected \"CycloneDx1_6\" or \"Spdx3_0\""
                ),
            )
        })?,
    };

    let components: Vec<SbomComponent> = input
        .components
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            sbom_component(
                &c.name,
                c.version.as_deref(),
                c.purl.as_deref(),
                c.spdx_license.as_deref(),
            )
        })
        .collect();

    let mut statements = Vec::with_capacity(input.findings.len());
    for (index, finding) in input.findings.iter().enumerate() {
        let status = match finding.status.as_deref() {
            None => VexStatus::UnderInvestigation,
            Some(raw) => serde_json::from_value::<VexStatus>(json!(raw)).map_err(|_| {
                Error::new(
                    Status::InvalidArg,
                    format!(
                        "findings[{index}].status {raw:?} is not one of \
                         not_affected, affected, fixed, under_investigation"
                    ),
                )
            })?,
        };

        let justification = match finding.justification.as_deref() {
            None => None,
            Some(raw) => Some(
                serde_json::from_value::<VexJustification>(json!(raw)).map_err(|_| {
                    Error::new(
                        Status::InvalidArg,
                        format!(
                            "findings[{index}].justification {raw:?} is not one of \
                             code_not_reachable, protected_by_compiler, mitigated_by_lokahi_gate, \
                             symbolic_ast_patch_applied"
                        ),
                    )
                })?,
            ),
        };

        // A statement's product is the component the vulnerability lives in. A code finding
        // without a package is a statement about the project itself, so it falls back to the
        // project PURL and never to a made-up value.
        let product_purl = finding
            .product_purl
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(input
                .project_purl
                .as_deref()
                .filter(|s| !s.trim().is_empty()))
            .ok_or_else(|| {
                Error::new(
                    Status::InvalidArg,
                    format!(
                        "findings[{index}] has no productPurl and the input has no projectPurl, \
                         so the statement has no product to name"
                    ),
                )
            })?
            .to_string();

        statements.push(VexStatement {
            vulnerability_id: require_non_empty(
                &finding.vulnerability_id,
                &format!("findings[{index}].vulnerabilityId"),
            )?,
            cwe_id: require_non_empty(&finding.cwe_id, &format!("findings[{index}].cweId"))?,
            product_purl,
            status,
            justification,
            remediation_detail: finding.remediation_detail.clone().unwrap_or_default(),
        });
    }

    let attestation = generate_csaf_2_0_vex_attestation(
        project_name.trim(),
        project_version.trim(),
        sbom_format,
        components,
        statements,
        &signing_seed,
    );

    to_json_string(&attestation)
}

/// Verify the BLAKE3 digest and Ed25519 signature of a signed VEX attestation.
///
/// Returns `{"valid": false, "reason": ...}` for a document that does not verify; only a
/// document the engine cannot parse at all is an error.
#[napi]
pub fn verify_vex(document_json: String) -> Result<String> {
    let attestation: CsafVexAttestation = serde_json::from_str(&document_json)
        .map_err(|e| Error::new(Status::InvalidArg, format!("invalid VEX document: {e}")))?;

    let verdict = if attestation.csaf_version != "2.0" {
        json!({
            "valid": false,
            "reason": format!(
                "csaf_version is {:?}, this engine only verifies CSAF 2.0 attestations",
                attestation.csaf_version
            ),
        })
    } else if attestation.verify_signature() {
        json!({
            "valid": true,
            "project_name": attestation.project_name,
            "project_version": attestation.project_version,
            "statement_count": attestation.vex_statements.len(),
            "ed25519_pubkey_hex": attestation.ed25519_pubkey_hex,
        })
    } else {
        json!({
            "valid": false,
            "reason": "BLAKE3 digest or Ed25519 signature does not match the document contents",
        })
    };

    Ok(verdict.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VexGenerationInput {
    project_name: String,
    project_version: String,
    signing_seed: String,
    #[serde(default)]
    project_purl: Option<String>,
    #[serde(default)]
    sbom_format: Option<String>,
    #[serde(default)]
    components: Option<Vec<ComponentInput>>,
    findings: Vec<FindingInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComponentInput {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    spdx_license: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FindingInput {
    vulnerability_id: String,
    cwe_id: String,
    #[serde(default)]
    product_purl: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    justification: Option<String>,
    #[serde(default)]
    remediation_detail: Option<String>,
}

fn require_non_empty(value: &str, field: &str) -> Result<String> {
    if value.trim().is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{field} must not be empty"),
        ));
    }
    Ok(value.to_string())
}

fn to_json_string<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|e| Error::new(Status::GenericFailure, format!("cannot serialize: {e}")))
}

