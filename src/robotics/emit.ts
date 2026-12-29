/**
 * Emissions for the robotics gate: a validated CycloneDX 1.6 SBOM, an OpenVEX
 * 0.2.0 document, a detached Ed25519 signature over the exact OpenVEX bytes, a
 * CSAF 2.0 attestation when the native VEX engine is built, and the gate result.
 */
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import type { CycloneDxDocument, SbomComponent } from '../compliance/sbom/emit-cyclonedx.js';
import { buildInventory, renderCycloneDx, validateCycloneDxDocument } from '../compliance/sbom/index.js';
import { OPENVEX_CONTEXT, type OpenVexDocument, type OpenVexStatement } from '../vex/emit.js';
import { generateVexAttestation, probeVexEngine } from '../vex/index.js';
import { RoboticsGateError, finding, type RoboticsFinding, type RosPackageInfo } from './checks.js';
import type { WasmInfo } from './deps.js';

export interface RoboticsEmissionInput {
  root: string;
  outDir: string;
  now: Date;
  toolVersion: string;
  silentPasses: number;
  findings: RoboticsFinding[];
  urdfFiles: string[];
  urdfHashes: Map<string, string>;
  ros2Packages: RosPackageInfo[];
  wasmInfos: WasmInfo[];
  signingKeyPem?: string | undefined;
}
export interface RoboticsEmissions {
  out_dir: string | null;
  sbom: string | null;
  openvex: string | null;
  openvex_signature: string | null;
  csaf: { status: 'written' | 'not_run'; file?: string; reason?: string };
}
export interface RoboticsEmissionResult {
  findings: RoboticsFinding[];
  verdict: 'pass' | 'fail';
  emissions: RoboticsEmissions;
}
const SIGNED_FILE = 'robotics-vex.openvex.json';

function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}
function verdictFor(findings: readonly RoboticsFinding[], silentPasses: number): 'pass' | 'fail' {
  return silentPasses === 0 && !findings.some((item) => item.severity === 'error') ? 'pass' : 'fail';
}
function setMetaProperty(doc: CycloneDxDocument, name: string, value: string): void {
  const properties = doc.metadata.properties ?? [];
  const existing = properties.find((entry) => entry.name === name);
  if (existing) existing.value = value;
  else properties.push({ name, value });
  doc.metadata.properties = properties;
}
function linkRoot(doc: CycloneDxDocument, rootRef: string, refs: string[]): void {
  if (refs.length === 0) return;
  const edge = doc.dependencies.find((entry) => entry.ref === rootRef);
  if (edge) edge.dependsOn = [...new Set([...edge.dependsOn, ...refs])].sort();
  else doc.dependencies.push({ ref: rootRef, dependsOn: [...refs].sort() });
}
function addComponent(doc: CycloneDxDocument, component: SbomComponent): void {
  if (!doc.components.some((entry) => entry['bom-ref'] === component['bom-ref'])) doc.components.push(component);
}
function artifactComponent(kind: string, file: string, hash: string): SbomComponent {
  const version = hash.slice(0, 16);
  const purl = `pkg:generic/${encodeURIComponent(basename(file))}@${version}`;
  const properties = [
    { name: 'arniko:robotics:kind', value: kind },
    { name: 'arniko:robotics:path', value: file },
    { name: 'arniko:robotics:sha256', value: hash },
  ];
  return { type: 'library', 'bom-ref': purl, name: basename(file), version, purl, hashes: [{ alg: 'SHA-256', content: hash }], properties };
}

export async function emitRoboticsArtifacts(input: RoboticsEmissionInput): Promise<RoboticsEmissionResult> {
  const { root, now, toolVersion } = input;
  const timestamp = now.toISOString();
  const outDir = resolve(input.outDir);
  mkdirSync(outDir, { recursive: true });
  const findings = [...input.findings];
  const inventory = await buildInventory({ root, timestamp: now, toolVersion });
  const doc = renderCycloneDx(inventory, { timestamp: now, toolVersion });
  const rootRef = doc.metadata.component['bom-ref'];
  const rootPurl = doc.metadata.component.purl ?? rootRef;
  const addedRefs: string[] = [];
  for (const pkg of input.ros2Packages) {
    const purl = `pkg:generic/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`;
    addComponent(doc, {
      type: 'library',
      'bom-ref': purl,
      name: pkg.name,
      version: pkg.version,
      purl,
      properties: [
        { name: 'arniko:robotics:kind', value: 'ros2-package' },
        { name: 'arniko:robotics:manifest', value: pkg.file },
      ],
    });
    addedRefs.push(purl);
  }
  for (const info of input.wasmInfos) {
    const component = artifactComponent('wasm-module', info.file, info.sha256);
    addComponent(doc, component);
    addedRefs.push(component['bom-ref']);
  }
  for (const file of input.urdfFiles) {
    const hash = input.urdfHashes.get(file);
    if (!hash) continue;
    const component = artifactComponent('urdf-model', file, hash);
    addComponent(doc, component);
    addedRefs.push(component['bom-ref']);
  }
  linkRoot(doc, rootRef, addedRefs);
  setMetaProperty(doc, 'arniko:robotics:gate', 'arniko.robotics_gate/v1');
  setMetaProperty(doc, 'arniko:robotics:silent-passes', String(input.silentPasses));
  let verdict = verdictFor(findings, input.silentPasses);
  setMetaProperty(doc, 'arniko:robotics:verdict', verdict);
  const issues = validateCycloneDxDocument(doc);
  if (issues.length > 0) {
    const detail = issues.slice(0, 3).map((issue) => `${issue.path}: ${issue.message}`).join('; ');
    findings.push(finding('gate', 'sbom.invalid_document', 'The emitted CycloneDX document failed validation.', 'robotics-sbom.cdx.json', detail));
    verdict = verdictFor(findings, input.silentPasses);
    setMetaProperty(doc, 'arniko:robotics:verdict', verdict);
  }
  writeFileSync(join(outDir, 'robotics-sbom.cdx.json'), `${JSON.stringify(doc, null, 2)}\n`);

  const documentId = `urn:arniko:robotics-vex:${sha256Hex(`${root}:${timestamp}:${findings.map((item) => item.code).join(',')}`).slice(0, 24)}`;
  const statements: OpenVexStatement[] = findings.map((item, index) => {
    const statement: OpenVexStatement = {
      '@id': `${documentId}/statement-${index + 1}`,
      vulnerability: { name: `arniko:robotics:${item.code}` },
      products: [{ identifiers: { purl: rootPurl } }],
      status: item.severity === 'error' ? 'affected' : 'under_investigation',
      timestamp,
      status_notes: `${item.family}: ${item.file}${item.detail ? ` (${item.detail})` : ''}`,
    };
    if (item.severity === 'error') statement.action_statement = item.message;
    return statement;
  });
  const vex: OpenVexDocument = {
    '@context': OPENVEX_CONTEXT,
    '@id': documentId,
    author: 'arniko',
    role: 'robotics supply-chain gate',
    timestamp,
    version: 1,
    tooling: `arniko ${toolVersion} (arniko.robotics_gate/v1)`,
    statements,
  };
  const vexText = `${JSON.stringify(vex, null, 2)}\n`;
  writeFileSync(join(outDir, SIGNED_FILE), vexText);

  let signatureFile: string | null = null;
  if (input.signingKeyPem) {
    let privateKey;
    try {
      privateKey = createPrivateKey(input.signingKeyPem);
    } catch (error) {
      throw new RoboticsGateError(`signing key could not be read: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (privateKey.asymmetricKeyType !== 'ed25519') {
      throw new RoboticsGateError('signing key must be an Ed25519 private key in PEM form');
    }
    const publicKey = createPublicKey(privateKey);
    const publicDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const envelope = {
      algorithm: 'ed25519',
      keyId: sha256Hex(publicDer).slice(0, 16),
      file: SIGNED_FILE,
      sha256: sha256Hex(vexText),
      signature: cryptoSign(null, Buffer.from(vexText, 'utf8'), privateKey).toString('base64'),
    };
    signatureFile = `${SIGNED_FILE}.sig`;
    writeFileSync(join(outDir, signatureFile), `${JSON.stringify(envelope, null, 2)}\n`);
  }

  let csaf: RoboticsEmissions['csaf'];
  const engine = probeVexEngine();
  if (!engine.available) csaf = { status: 'not_run', reason: engine.reason };
  else if (findings.length === 0) csaf = { status: 'not_run', reason: 'no findings to attest' };
  else {
    try {
      const attestation = generateVexAttestation({
        projectName: doc.metadata.component.name,
        projectVersion: doc.metadata.component.version,
        signingSeed: 'arniko-robotics-gate',
        projectPurl: rootPurl,
        findings: findings.map((item) => ({
          vulnerabilityId: `arniko:robotics:${item.code}`,
          cweId: 'CWE-1357',
          productPurl: rootPurl,
          status: item.severity === 'error' ? ('affected' as const) : ('under_investigation' as const),
          remediationDetail: item.message,
        })),
      });
      writeFileSync(join(outDir, 'robotics-vex.csaf.json'), `${JSON.stringify(attestation, null, 2)}\n`);
      csaf = { status: 'written', file: 'robotics-vex.csaf.json' };
    } catch (error) {
      csaf = { status: 'not_run', reason: error instanceof Error ? error.message : String(error) };
    }
  }
  return {
    findings,
    verdict,
    emissions: { out_dir: outDir, sbom: 'robotics-sbom.cdx.json', openvex: SIGNED_FILE, openvex_signature: signatureFile, csaf },
  };
}
