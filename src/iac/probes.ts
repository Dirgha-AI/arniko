/**
 * The live probes: the cloud questions an exported configuration cannot answer.
 *
 * Trivy's AWS, GCP and Azure scanners and Checkov's account-level checks mix two
 * kinds of rule in one run. Most judge a resource's attributes, and those work on
 * a state file or a template with no credential at all. The rest ask the
 * provider's control plane a question the account holds and no file records:
 * whether the root user has an MFA device, whether GuardDuty is on in a region,
 * what the account-level S3 block public access setting is.
 *
 * This module keeps that second kind honest. A probe is data
 * (`rules/probes/cloud.yml`); it is emitted only when the scanned tree holds a
 * resource of the provider and service the probe is about, and it is emitted as
 * `needs_credentials` with the exact call that would answer it. It is never
 * counted as a pass, never as a failure, and never dropped from the result.
 *
 * The alternative — omitting the probe because there is no credential — is the
 * defect this crew keeps finding: a scan that read three questions and reported
 * "clean" over the thirty it never asked.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { CloudProvider, IacResource, ProbeOutcome } from './types.js';

const ProbeSchema = z.object({
  id: z.string().regex(/^ARNIKO_PROBE_[A-Z0-9_]+$/),
  name: z.string().min(10),
  provider: z.enum(['aws', 'gcp', 'azure']),
  /** A service this module can recognise in a resource type, or `*` for the whole account. */
  service: z.string().min(1),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  category: z.string().min(2),
  /** The control-plane call that answers it, verbatim and complete enough to run. */
  api: z.string().min(5),
  why: z.string().min(20),
});

const ProbePackSchema = z.object({ probes: z.array(ProbeSchema).min(1) });

export interface Probe extends z.infer<typeof ProbeSchema> {}

export interface ProbePack {
  probes: Probe[];
  files: string[];
}

export function loadProbes(directory: string): ProbePack {
  const file = join(directory, 'cloud.yml');
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (error) {
    throw new Error(`the cloud probe pack is missing at ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const parsed = ProbePackSchema.safeParse(parseYaml(text));
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`cloud.yml does not validate: ${issue?.path.join('.')} ${issue?.message}`);
  }
  const ids = new Set<string>();
  for (const probe of parsed.data.probes) {
    if (ids.has(probe.id)) throw new Error(`duplicate cloud probe id ${probe.id} in cloud.yml`);
    ids.add(probe.id);
    if (knownService(probe.provider, probe.service)) continue;
    // A probe over a service nothing maps to would never fire, and a check that
    // can never fire is a coverage claim with nothing behind it.
    throw new Error(`${probe.id} names service ${probe.provider}/${probe.service}, which no resource type maps to and which is not "*"`);
  }
  return { probes: parsed.data.probes, files: ['cloud.yml'] };
}

/**
 * Terraform's resource prefixes, as the provider service they belong to.
 *
 * Terraform names a type after its API resource, not after its service, so
 * `aws_instance` is EC2 and `aws_lb` is ELBv2. The table is the mapping this
 * module needs and no more: a type it does not list maps to no service, and a
 * probe about that service then stays quiet, which is the honest answer when the
 * reader cannot tell what it is looking at.
 */
const TERRAFORM_PREFIXES: Array<[prefix: string, provider: CloudProvider, service: string]> = [
  ['aws_s3', 'aws', 's3'],
  ['aws_iam', 'aws', 'iam'],
  ['aws_kms', 'aws', 'kms'],
  ['aws_cloudtrail', 'aws', 'cloudtrail'],
  ['aws_ecr', 'aws', 'ecr'],
  ['aws_rds', 'aws', 'rds'],
  ['aws_db', 'aws', 'rds'],
  ['aws_cloudwatch', 'aws', 'cloudwatch'],
  ['aws_guardduty', 'aws', 'guardduty'],
  ['aws_config', 'aws', 'config'],
  ['aws_instance', 'aws', 'ec2'],
  ['aws_ec2', 'aws', 'ec2'],
  ['aws_vpc', 'aws', 'ec2'],
  ['aws_subnet', 'aws', 'ec2'],
  ['aws_security_group', 'aws', 'ec2'],
  ['aws_eip', 'aws', 'ec2'],
  ['aws_flow_log', 'aws', 'ec2'],
  ['aws_sns', 'aws', 'sns'],
  ['aws_sqs', 'aws', 'sqs'],
  ['aws_dynamodb', 'aws', 'dynamodb'],
  ['aws_elasticache', 'aws', 'elasticache'],
  ['aws_redshift', 'aws', 'redshift'],
  ['aws_secretsmanager', 'aws', 'secretsmanager'],
  ['aws_ssm', 'aws', 'ssm'],
  ['aws_kinesis', 'aws', 'kinesis'],
  ['aws_lb', 'aws', 'elbv2'],
  ['aws_alb', 'aws', 'elbv2'],
  ['google_storage', 'gcp', 'storage'],
  ['google_kms', 'gcp', 'kms'],
  ['google_project', 'gcp', 'project'],
  ['google_project_service', 'gcp', 'project'],
  ['google_compute', 'gcp', 'compute'],
  ['google_container_cluster', 'gcp', 'gke'],
  ['azurerm_storage', 'azure', 'storage'],
  ['azurerm_security_center', 'azure', 'defender'],
  ['azurerm_key_vault', 'azure', 'keyvault'],
  ['azurerm_monitor', 'azure', 'monitor'],
  ['azurerm_kubernetes_cluster', 'azure', 'aks'],
  ['azurerm_mssql', 'azure', 'sql'],
];

/**
 * The service a type belongs to, for the two frameworks that state it in the type.
 *
 * An ARM type is `<namespace>/<type>`, and the namespace's second label is the
 * service: `microsoft.storage/storageaccounts` is Storage. A Cloud Asset
 * Inventory type is `<service>.googleapis.com/<Resource>`, so the service is the
 * first label. Both are read from the string the file wrote, and a namespace this
 * table does not cover still yields its provider.
 */
/**
 * The asset service names that differ from the name a probe uses.
 *
 * A Cloud Asset Inventory type says `cloudkms.googleapis.com`, and the probe
 * catalogue says `kms`, after the Terraform prefix it was written against. One
 * alias keeps the two sides of the same question naming the same service.
 */
const GCP_SERVICE_ALIAS: Record<string, string> = { cloudkms: 'kms' };

/** The services a Cloud Asset Inventory type can name, taken from the asset types the pack reads. */
const GCP_ASSET_SERVICES = new Set(['storage', 'compute', 'sqladmin', 'container', 'cloudkms', 'iam', 'logging', 'pubsub', 'bigquery', 'dns', 'run', 'cloudfunctions']);

const ARM_NAMESPACE: Record<string, string> = {
  storage: 'storage',
  keyvault: 'keyvault',
  sql: 'sql',
  web: 'web',
  network: 'network',
  containerregistry: 'containerregistry',
  insights: 'insights',
  security: 'security',
  compute: 'compute',
  documentdb: 'documentdb',
};

/** Every service a probe may name, per provider. */
export function knownService(provider: CloudProvider, service: string): boolean {
  if (service === '*') return true;
  if (TERRAFORM_PREFIXES.some(([, candidateProvider, candidateService]) => candidateProvider === provider && candidateService === service)) return true;
  if (provider === 'azure') return Object.values(ARM_NAMESPACE).includes(service);
  if (provider === 'gcp') return GCP_ASSET_SERVICES.has(service);
  return false;
}

const CFN_PROVIDERS: Record<string, CloudProvider> = { AWS: 'aws', Google: 'gcp', Azure: 'azure' };

/**
 * The provider and service a resource belongs to, or null when the reader cannot
 * tell.
 *
 * CloudFormation states the service in the type. Terraform does not, so the
 * prefix table decides. A Kubernetes object belongs to no cloud service, and
 * returning `aws` for it because a manifest mentions S3 would make a probe fire
 * on a tree with no cloud resource in it.
 */
export function providerServiceOf(resource: IacResource): { provider: CloudProvider; service: string | null } | null {
  // A resource that names its own provider decides, before any table does. An
  // authorization document does: an AWS statement, a GCP binding and an Azure
  // role definition are one framework and three clouds, and a table keyed on the
  // type cannot tell them apart, because all three types are policy shapes.
  if (resource.provider) {
    const service = serviceOfType(resource.provider, resource.type);
    return { provider: resource.provider, service };
  }
  if (resource.framework === 'iam') return { provider: 'aws', service: 'iam' };
  if (resource.framework === 'cloudformation') {
    const match = /^(AWS|Google|Azure)::([A-Za-z0-9]+)::/.exec(resource.type);
    if (!match?.[1] || !match[2]) return null;
    return { provider: CFN_PROVIDERS[match[1]] ?? 'aws', service: match[2].toLowerCase() };
  }
  if (resource.framework === 'arm' || resource.framework === 'gcp-asset') {
    return { provider: resource.framework === 'arm' ? 'azure' : 'gcp', service: serviceOfType(resource.framework === 'arm' ? 'azure' : 'gcp', resource.type) };
  }
  if (resource.framework !== 'terraform') return null;

  const type = resource.type.replace(/^data\./, '');
  const prefix = TERRAFORM_PREFIXES.filter(([candidate]) => type.startsWith(candidate)).sort((a, b) => b[0].length - a[0].length)[0];
  if (!prefix) {
    // A provider prefix the table does not cover still names its provider, which
    // is enough for a whole-account probe and not enough for a service one.
    if (type.startsWith('aws_')) return { provider: 'aws', service: null };
    if (type.startsWith('google_')) return { provider: 'gcp', service: null };
    if (type.startsWith('azurerm_') || type.startsWith('azuread_')) return { provider: 'azure', service: null };
    return null;
  }
  return { provider: prefix[1], service: prefix[2] };
}

/**
 * The service a provider's own type names.
 *
 * The type is lowercased by the reader, so an ARM namespace is
 * `microsoft.storage` and an asset type is `storage.googleapis.com/bucket`. A
 * namespace or service this module does not know answers null, and a probe about
 * it stays quiet, which is the honest answer when the mapping is missing.
 */
function serviceOfType(provider: CloudProvider, type: string): string | null {
  if (provider === 'azure') {
    const match = /^microsoft\.([a-z0-9]+)\//.exec(type);
    if (!match?.[1]) return null;
    return ARM_NAMESPACE[match[1]] ?? null;
  }
  if (provider === 'gcp') {
    const match = /^([a-z0-9-]+)\.googleapis\.com\//.exec(type);
    if (!match?.[1]) return null;
    return GCP_ASSET_SERVICES.has(match[1]) ? (GCP_SERVICE_ALIAS[match[1]] ?? match[1]) : null;
  }
  return null;
}

/**
 * The probes this graph makes relevant, each marked unanswered.
 *
 * A probe fires when the tree holds a resource of the same provider, and either
 * the probe is about the whole account or the resource maps to the probe's
 * service. `triggeredBy` names the resource, so a reader can see why the question
 * came up rather than finding a probe about S3 in a scan of an IAM tree.
 */
export function resolveProbes(probes: Probe[], resources: IacResource[]): ProbeOutcome[] {
  const mapped = resources.map((resource) => ({ address: resource.address, ...(providerServiceOf(resource) ?? { provider: null, service: null }) }));
  const out: ProbeOutcome[] = [];
  for (const probe of probes) {
    const trigger = mapped.find(
      (entry) => entry.provider === probe.provider && (probe.service === '*' || entry.service === probe.service),
    );
    if (!trigger) continue;
    out.push({
      id: probe.id,
      name: probe.name,
      provider: probe.provider,
      api: probe.api,
      severity: probe.severity,
      category: probe.category,
      why: probe.why,
      triggeredBy: trigger.address,
      status: 'needs_credentials',
    });
  }
  return out;
}

/** The probe pack that ships with the product, relative to the package root. */
export const PROBE_PACK_DIR = 'rules/probes';
