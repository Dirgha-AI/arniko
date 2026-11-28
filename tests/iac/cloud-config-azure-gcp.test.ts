/**
 * Azure and GCP configuration: what a template declares, what an export records,
 * and what an export cannot answer.
 *
 * The three cases that matter here are the ones this product keeps getting wrong.
 * A template's `[parameters('x')]` is not a value, so the check reading it answers
 * `unknown`. An export taken without the content type carries a resource's name
 * and not its configuration, so every check over it answers `unknown` rather than
 * `passed`. An export that is truncated is named, so a partial snapshot never
 * reads as a complete one.
 *
 * Every case below fails against the code before this change: the readers did not
 * exist, so `frameworkOf` returned null for each of these files and the walk
 * dropped them without a word.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { isArmTemplate, isAzureResourceExport, parseArmTemplate, parseAzureResourceExport } from '../../src/iac/arm.js';
import { parseGcpAssetExport } from '../../src/iac/gcpAsset.js';
import { parseGcpPolicyDocument } from '../../src/iac/cloudPolicy.js';
import { iacPackDirectory, scanInfrastructure, shippedProbes } from '../../src/iac/index.js';
import { loadChecks } from '../../src/iac/checks.js';
import { frameworkOf } from '../../src/iac/parse.js';
import { attributeValues, runCheck, type CheckDefinition } from '../../src/iac/policy.js';
import { providerServiceOf } from '../../src/iac/probes.js';
import type { IacGraph, IacResource } from '../../src/iac/types.js';

const PACK = loadChecks(iacPackDirectory());

function scan(target: string) {
  return scanInfrastructure({ target, pack: PACK });
}

function failedFor(result: ReturnType<typeof scan>, checkId: string) {
  return result.results.filter((entry) => entry.checkId === checkId && entry.status === 'failed');
}

function statusesFor(result: ReturnType<typeof scan>, checkId: string) {
  return result.results.filter((entry) => entry.checkId === checkId).map((entry) => entry.status);
}

function temporary(name: string, contents: string): string {
  const directory = mkdtempSync(join(tmpdir(), `arniko-${name}-`));
  writeFileSync(join(directory, name), contents);
  return directory;
}

const TEMPLATE_HEAD = {
  $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
  contentVersion: '1.0.0.0',
};

describe('an ARM template is what the plan will build', () => {
  it('reads each declared resource, with the type lowercased and the file as its source', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        { type: 'Microsoft.Storage/storageAccounts', apiVersion: '2023-05-01', name: 'sa', properties: { supportsHttpsTrafficOnly: true } },
        { type: 'Microsoft.KeyVault/vaults', apiVersion: '2023-07-01', name: 'kv', properties: { enableSoftDelete: true } },
      ],
    });
    const parsed = parseArmTemplate('azuredeploy.json', template);
    expect(parsed.unreadable).toBeUndefined();
    expect(parsed.resources.map((entry) => entry.type)).toEqual(['microsoft.storage/storageaccounts', 'microsoft.keyvault/vaults']);
    expect(parsed.resources.every((entry) => entry.origin === 'declared' && entry.provider === 'azure')).toBe(true);
  });

  it('answers unknown on a property written as an expression, never passed', () => {
    // The deployment decides this value, and this reader does not. A check that
    // compared an expression to a literal would report on a value it never read.
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      parameters: { httpsOnly: { type: 'bool', defaultValue: true } },
      resources: [
        { type: 'Microsoft.Storage/storageAccounts', name: 'sa', properties: { supportsHttpsTrafficOnly: '[parameters(\'httpsOnly\')]' } },
      ],
    });
    const directory = temporary('azuredeploy.json', template);
    const result = scan(directory);
    expect(statusesFor(result, 'ARNIKO_ARM_STORAGE_HTTPS_ONLY')).toEqual(['unknown']);
    expect(failedFor(result, 'ARNIKO_ARM_STORAGE_HTTPS_ONLY')).toEqual([]);
    const reason = result.results.find((entry) => entry.checkId === 'ARNIKO_ARM_STORAGE_HTTPS_ONLY')?.reason ?? '';
    expect(reason).toContain("parameters('httpsOnly')");
  });

  it('keeps a literal that starts with an escaped bracket as a string', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [{ type: 'Microsoft.Web/sites', name: '[[literal-name]', properties: { httpsOnly: true } }],
    });
    const parsed = parseArmTemplate('azuredeploy.json', template);
    expect(parsed.resources[0]?.name).toBe('[literal-name]');
  });

  it('resolves a relative child type against its parent and keeps the parent edge', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Storage/storageAccounts',
          name: 'sa',
          properties: {},
          resources: [{ type: 'blobServices', name: 'default', properties: {} }],
        },
      ],
    });
    const parsed = parseArmTemplate('azuredeploy.json', template);
    const child = parsed.resources.find((entry) => entry.type === 'microsoft.storage/storageaccounts/blobservices');
    expect(child?.refs).toEqual(['microsoft.storage/storageaccounts.sa']);
  });

  it('flattens an inline security rule to the type Azure reports it as', () => {
    // A template writes the rule inside the group; Resource Graph reports it as a
    // `…/securityRules` resource. One check has to read both.
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups',
          name: 'nsg',
          properties: {
            securityRules: [
              { name: 'allow-ssh', properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', destinationPortRange: '22' } },
            ],
          },
        },
      ],
    });
    const directory = temporary('azuredeploy.json', template);
    const result = scan(directory);
    const rule = result.graph.resources.find((entry) => entry.type === 'microsoft.network/networksecuritygroups/securityrules');
    expect(rule?.address).toBe('microsoft.network/networksecuritygroups.nsg/allow-ssh');
    expect(failedFor(result, 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET').map((entry) => entry.resource?.address)).toEqual([rule?.address]);
  });

  it('skips a resource whose condition is the literal false, and judges the one beside it', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        { type: 'Microsoft.Storage/storageAccounts', name: 'off', condition: false, properties: { allowBlobPublicAccess: true } },
        { type: 'Microsoft.Storage/storageAccounts', name: 'on', condition: true, properties: { allowBlobPublicAccess: true } },
      ],
    });
    const directory = temporary('azuredeploy.json', template);
    const result = scan(directory);
    const judged = result.results.filter((entry) => entry.checkId === 'ARNIKO_ARM_STORAGE_PUBLIC_BLOB');
    expect(judged.map((entry) => [entry.resource?.address, entry.status])).toEqual([
      ['microsoft.storage/storageaccounts.off', 'skipped'],
      ['microsoft.storage/storageaccounts.on', 'failed'],
    ]);
  });

  it('points a finding at the line the resource entry starts on', () => {
    const template = JSON.stringify(
      {
        ...TEMPLATE_HEAD,
        resources: [
          { type: 'Microsoft.KeyVault/vaults', name: 'kv', properties: { enableSoftDelete: false } },
        ],
      },
      null,
      2,
    );
    const directory = temporary('azuredeploy.json', template);
    const result = scan(directory);
    const failure = failedFor(result, 'ARNIKO_ARM_KEYVAULT_SOFT_DELETE')[0];
    const line = template.split('\n')[failure?.resource?.line ? failure.resource.line - 1 : 0] ?? '';
    expect(line).toContain('Microsoft.KeyVault/vaults');
  });

  it('names a template that is not JSON instead of returning no resource', () => {
    const parsed = parseArmTemplate('azuredeploy.json', '{"$schema": "deploymentTemplate.json#",');
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('not valid JSON');
  });

  it('is not read as a Kubernetes manifest, though every ARM resource carries an apiVersion', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      kind: 'StorageV2',
      resources: [{ type: 'Microsoft.Storage/storageAccounts', apiVersion: '2023-05-01', kind: 'StorageV2', name: 'sa', properties: {} }],
    });
    expect(isArmTemplate(template)).toBe(true);
    expect(frameworkOf('azuredeploy.json', template)).toBe('arm');
    expect(frameworkOf('pod.json', JSON.stringify({ apiVersion: 'v1', kind: 'Pod', metadata: { name: 'p' } }))).toBe('kubernetes');
  });
});

describe('an exported Azure resource list is what exists', () => {
  const RECORD = (type: string, name: string, properties: unknown) => ({
    id: `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/${type}/${name}`,
    name,
    type,
    location: 'westeurope',
    properties,
  });

  it('parses the properties column Resource Graph serialises', () => {
    // `az graph query` writes the dynamic `properties` column as a JSON string.
    // Left as a string, every check descends into a scalar and answers unknown on
    // the export that carries the configuration.
    const exported = JSON.stringify([RECORD('Microsoft.Storage/storageAccounts', 'sa', JSON.stringify({ allowBlobPublicAccess: true }))]);
    expect(isAzureResourceExport(exported)).toBe(true);
    const directory = temporary('resources.json', exported);
    const result = scan(directory);
    expect(result.graph.resources[0]?.origin).toBe('deployed');
    expect(failedFor(result, 'ARNIKO_ARM_STORAGE_PUBLIC_BLOB')).toHaveLength(1);
  });

  it('reads the `data` wrapper Resource Graph writes and the `value` wrapper the ARM API writes', () => {
    for (const wrapper of ['data', 'value']) {
      const exported = JSON.stringify({ [wrapper]: [RECORD('Microsoft.Storage/storageAccounts', 'sa', { allowBlobPublicAccess: false })] });
      const parsed = parseAzureResourceExport('resources.json', exported);
      expect(parsed.resources.map((entry) => entry.address)).toEqual(['microsoft.storage/storageaccounts.sa']);
    }
  });

  it('answers unknown on a record that carries no properties, and never passed', () => {
    // `az resource list` with no query is an inventory: names, types, locations,
    // and no configuration at all. Every check over it must say so.
    const exported = JSON.stringify([RECORD('Microsoft.Storage/storageAccounts', 'sa', null)]);
    const directory = temporary('inventory.json', exported);
    const result = scan(directory);
    const statuses = result.results.filter((entry) => entry.resource?.address === 'microsoft.storage/storageaccounts.sa').map((entry) => entry.status);
    expect(statuses.length).toBeGreaterThan(3);
    expect(statuses.every((status) => status === 'unknown')).toBe(true);
    const reason = result.results.find((entry) => entry.resource?.address === 'microsoft.storage/storageaccounts.sa')?.reason ?? '';
    expect(reason).toContain('inventory rather than configuration');
  });

  it('names a properties column that is a string and not JSON', () => {
    const exported = JSON.stringify([RECORD('Microsoft.Storage/storageAccounts', 'sa', 'not json')]);
    const parsed = parseAzureResourceExport('resources.json', exported);
    expect(parsed.resources[0]?.incomplete).toContain('not JSON');
  });

  it('names an empty list, which is not evidence that the subscription holds nothing', () => {
    const parsed = parseAzureResourceExport('resources.json', '[]');
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('empty list');
  });

  it('judges the same property on a template and on an export of the same resource', () => {
    // The two readers canonicalise the type, so one check reads both. This is the
    // claim the lowercase vocabulary exists for.
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [{ type: 'Microsoft.Storage/storageAccounts', name: 'sa', properties: { minimumTlsVersion: 'TLS1_0' } }],
    });
    const exported = JSON.stringify([RECORD('microsoft.storage/storageAccounts', 'sa', JSON.stringify({ minimumTlsVersion: 'TLS1_0' }))]);
    const fromTemplate = scan(temporary('azuredeploy.json', template));
    const fromExport = scan(temporary('resources.json', exported));
    expect(failedFor(fromTemplate, 'ARNIKO_ARM_STORAGE_MIN_TLS')).toHaveLength(1);
    expect(failedFor(fromExport, 'ARNIKO_ARM_STORAGE_MIN_TLS')).toHaveLength(1);
  });
});

describe('a Cloud Asset Inventory export is read line by line', () => {
  const ASSET = (assetType: string, name: string, data: unknown) =>
    JSON.stringify({
      name: `//${assetType.split('/')[0]}/projects/p/${name}`,
      assetType,
      resource: { version: 'v1', discoveryName: name, parent: '//cloudresourcemanager.googleapis.com/projects/p', data },
    });

  it('reads every line of a newline-delimited export', () => {
    const text = `${ASSET('storage.googleapis.com/Bucket', 'b1', { name: 'b1', iamConfiguration: { uniformBucketLevelAccess: { enabled: false } } })}\n${ASSET('storage.googleapis.com/Bucket', 'b2', { name: 'b2', iamConfiguration: { uniformBucketLevelAccess: { enabled: true } } })}\n`;
    const directory = temporary('assets.jsonl', text);
    const result = scan(directory);
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual(['storage.googleapis.com/bucket.b1', 'storage.googleapis.com/bucket.b2']);
    expect(failedFor(result, 'ARNIKO_GCP_BUCKET_UNIFORM_ACCESS').map((entry) => entry.resource?.address)).toEqual(['storage.googleapis.com/bucket.b1']);
  });

  it('reads the `{"assets": …}` response and an array of assets', () => {
    const asset = ASSET('storage.googleapis.com/Bucket', 'b1', { name: 'b1' });
    expect(parseGcpAssetExport('a.json', `{"assets": [${asset}]}`).resources).toHaveLength(1);
    expect(parseGcpAssetExport('a.json', `[${asset}]`).resources).toHaveLength(1);
  });

  it('names a truncated export rather than reporting the lines it did read as the whole', () => {
    const text = `${ASSET('storage.googleapis.com/Bucket', 'b1', { name: 'b1' })}\n{"name": "//storage.googleapis.com/b2", "assetTy`;
    const parsed = parseGcpAssetExport('assets.jsonl', text);
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('line 2');
  });

  it('answers unknown on an asset exported without its resource content', () => {
    const text = JSON.stringify({ name: '//storage.googleapis.com/b1', assetType: 'storage.googleapis.com/Bucket' });
    const directory = temporary('assets.jsonl', text);
    const result = scan(directory);
    const judged = result.results.filter((entry) => entry.resource?.address === 'storage.googleapis.com/bucket.b1');
    expect(judged.length).toBeGreaterThan(3);
    expect(judged.every((entry) => entry.status === 'unknown')).toBe(true);
    expect(judged[0]?.reason ?? '').toContain('--content-type=resource');
  });

  it('reads a policy attached to the asset as bindings', () => {
    const text = JSON.stringify({
      name: '//storage.googleapis.com/b1',
      assetType: 'storage.googleapis.com/Bucket',
      iamPolicy: { bindings: [{ role: 'roles/storage.objectViewer', members: ['allUsers'] }] },
    });
    const parsed = parseGcpAssetExport('assets.jsonl', text);
    // The binding, and the asset itself: this export carries no `resource.data`,
    // so the bucket is reported as unreadable rather than left out.
    expect(parsed.resources.map((entry) => entry.type)).toEqual(['IamBinding', 'storage.googleapis.com/bucket']);
    const directory = temporary('assets.jsonl', text);
    expect(failedFor(scan(directory), 'ARNIKO_GCP_IAM_PUBLIC_MEMBER')).toHaveLength(1);
  });

  it('treats a firewall with no source range and no source tag as reachable from every address', () => {
    // Google documents a rule with no sourceRanges, sourceTags and
    // sourceServiceAccounts as applying to all sources. A check that read only
    // sourceRanges would pass on it.
    const text = ASSET('compute.googleapis.com/Firewall', 'f1', {
      name: 'f1',
      direction: 'INGRESS',
      allowed: [{ IPProtocol: 'tcp', ports: ['22'] }],
    });
    const directory = temporary('assets.jsonl', text);
    expect(failedFor(scan(directory), 'ARNIKO_GCP_FIREWALL_SSH_WORLD')).toHaveLength(1);
  });

  it('treats an allow entry with no ports as every port, and expands a written range', () => {
    const noPorts = ASSET('compute.googleapis.com/Firewall', 'f1', { name: 'f1', sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'tcp' }] });
    expect(failedFor(scan(temporary('assets.jsonl', noPorts)), 'ARNIKO_GCP_FIREWALL_ALL_PORTS_WORLD')).toHaveLength(1);
    const range = ASSET('compute.googleapis.com/Firewall', 'f2', { name: 'f2', sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'tcp', ports: ['1-1024'] }] });
    expect(failedFor(scan(temporary('assets.jsonl', range)), 'ARNIKO_GCP_FIREWALL_SSH_WORLD')).toHaveLength(1);
  });

  it('leaves a disabled firewall and an egress rule alone', () => {
    const disabled = ASSET('compute.googleapis.com/Firewall', 'f1', { name: 'f1', disabled: true, sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'tcp', ports: ['22'] }] });
    expect(failedFor(scan(temporary('assets.jsonl', disabled)), 'ARNIKO_GCP_FIREWALL_SSH_WORLD')).toEqual([]);
    const egress = ASSET('compute.googleapis.com/Firewall', 'f2', { name: 'f2', direction: 'EGRESS', sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'all' }] });
    expect(failedFor(scan(temporary('assets.jsonl', egress)), 'ARNIKO_GCP_FIREWALL_ALL_PORTS_WORLD')).toEqual([]);
  });
});

describe('a GCP policy document is judged binding by binding', () => {
  it('makes one binding per role, with the provider on the resource', () => {
    const text = JSON.stringify({
      bindings: [
        { role: 'roles/viewer', members: ['user:ana@example.com'] },
        { role: 'roles/editor', members: ['allAuthenticatedUsers'] },
      ],
      etag: 'BwX',
    });
    const parsed = parseGcpPolicyDocument('policy.json', text);
    expect(parsed.resources.map((entry) => entry.address)).toEqual(['IamBinding/policy.json#roles/viewer#1', 'IamBinding/policy.json#roles/editor#2']);
    expect(parsed.resources.every((entry) => entry.provider === 'gcp' && entry.type === 'IamBinding')).toBe(true);
  });

  it('fails the public-member and primitive-role checks on the binding that holds them', () => {
    const directory = temporary(
      'policy.json',
      JSON.stringify({ bindings: [{ role: 'roles/editor', members: ['allAuthenticatedUsers'] }] }),
    );
    const result = scan(directory);
    expect(failedFor(result, 'ARNIKO_GCP_IAM_PUBLIC_MEMBER')).toHaveLength(1);
    expect(failedFor(result, 'ARNIKO_GCP_IAM_PRIMITIVE_ROLE')).toHaveLength(1);
  });

  it('does not judge a binding by the AWS statement checks, and the reverse', () => {
    // One framework holds three providers' documents. A check that read a GCP
    // binding as an AWS statement would answer about a field the document never
    // had.
    const directory = temporary('policy.json', JSON.stringify({ bindings: [{ role: 'roles/owner', members: ['user:ana@example.com'] }] }));
    const result = scan(directory);
    expect(result.results.filter((entry) => entry.checkId === 'ARNIKO_IAM_ADMIN_ALLOW_ALL')).toEqual([]);
    const aws = temporary('document.json', JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }));
    expect(scan(aws).results.filter((entry) => entry.checkId === 'ARNIKO_GCP_IAM_PRIMITIVE_ROLE')).toEqual([]);
  });

  it('names a bindings array whose entries are not bindings', () => {
    const parsed = parseGcpPolicyDocument('policy.json', JSON.stringify({ bindings: ['roles/owner'] }));
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('are not objects');
  });
});

describe('an Azure RBAC export answers what a role grants and who holds it', () => {
  it('reads a role definition with a wildcard and no exclusion', () => {
    const directory = temporary(
      'roles.json',
      JSON.stringify([
        { roleName: 'Deploy Everything', roleType: 'CustomRole', assignableScopes: ['/subscriptions/1'], permissions: [{ actions: ['*'], notActions: [], dataActions: [], notDataActions: [] }] },
        { roleName: 'Deploy Web', roleType: 'CustomRole', assignableScopes: ['/subscriptions/1/resourceGroups/rg'], permissions: [{ actions: ['Microsoft.Web/sites/read'], notActions: [] }] },
      ]),
    );
    const result = scan(directory);
    expect(failedFor(result, 'ARNIKO_AZURE_RBAC_WILDCARD_WITHOUT_EXCLUSION').map((entry) => entry.resource?.address)).toEqual(['RoleDefinition/roles.json#Deploy Everything']);
    expect(failedFor(result, 'ARNIKO_AZURE_RBAC_TENANT_ROOT_SCOPE')).toEqual([]);
  });

  it('separates an assignment at subscription scope from one at a resource group', () => {
    const directory = temporary(
      'assignments.json',
      JSON.stringify([
        { roleDefinitionName: 'Owner', principalName: 'ana@example.com', scope: '/subscriptions/1', canDelegate: false },
        { roleDefinitionName: 'Owner', principalName: 'ana@example.com', scope: '/subscriptions/1/resourceGroups/rg', canDelegate: false },
      ]),
    );
    const failures = failedFor(scan(directory), 'ARNIKO_AZURE_RBAC_OWNER_AT_SUBSCRIPTION');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.resource?.address).toContain('/subscriptions/1');
  });

  it('reports the provider so an Azure document raises no AWS probe', () => {
    const directory = temporary('roles.json', JSON.stringify([{ roleName: 'Reader', roleType: 'BuiltInRole', assignableScopes: ['/'], permissions: [{ actions: ['*/read'], notActions: [] }] }]));
    const result = scan(directory);
    expect(result.probes.every((probe) => probe.provider === 'azure')).toBe(true);
    expect(result.probes.map((probe) => probe.id)).toContain('ARNIKO_PROBE_AZURE_DEFENDER_PLANS');
    expect(result.probesConsidered).toBe(shippedProbes().length);
  });
});

describe('probes fire for the provider the tree holds', () => {
  it('raises the Azure account questions for an ARM tree and the GCP ones for an asset export', () => {
    const arm = scan(
      temporary(
        'azuredeploy.json',
        JSON.stringify({ ...TEMPLATE_HEAD, resources: [{ type: 'Microsoft.Storage/storageAccounts', name: 'sa', properties: {} }] }),
      ),
    );
    expect(arm.probes.length).toBeGreaterThan(0);
    expect(arm.probes.every((probe) => probe.provider === 'azure')).toBe(true);
    expect(arm.probes.every((probe) => typeof probe.triggeredBy === 'string' && probe.triggeredBy !== '')).toBe(true);
    // A storage account raises the storage probe and the account-wide ones, and
    // not the key vault probe, which no resource here makes relevant.
    expect(arm.probes.map((probe) => probe.id)).toContain('ARNIKO_PROBE_AZURE_BLOB_PUBLIC_ACCESS');
    expect(arm.probes.map((probe) => probe.id)).not.toContain('ARNIKO_PROBE_AZURE_KEY_VAULT_PURGE_PROTECTION');

    const gcp = scan(
      temporary(
        'assets.jsonl',
        JSON.stringify({
          name: '//compute.googleapis.com/projects/p/global/firewalls/f1',
          assetType: 'compute.googleapis.com/Firewall',
          resource: { data: { name: 'f1', direction: 'INGRESS', denied: [{ IPProtocol: 'all' }] } },
        }),
      ),
    );
    expect(gcp.probes.every((probe) => probe.provider === 'gcp')).toBe(true);
    expect(gcp.probes.map((probe) => probe.id)).toContain('ARNIKO_PROBE_GCP_FLOW_LOGS');
  });

  it('maps a resource type to the service a probe names', () => {
    const asset = (type: string): IacResource => ({
      framework: 'gcp-asset',
      type,
      name: 'x',
      address: `${type}.x`,
      file: 'a.jsonl',
      line: 1,
      config: {},
      refs: [],
      provider: 'gcp',
    });
    expect(providerServiceOf(asset('cloudkms.googleapis.com/cryptokey'))).toEqual({ provider: 'gcp', service: 'kms' });
    expect(providerServiceOf(asset('storage.googleapis.com/bucket'))).toEqual({ provider: 'gcp', service: 'storage' });
    const arm: IacResource = { framework: 'arm', type: 'microsoft.keyvault/vaults', name: 'kv', address: 'microsoft.keyvault/vaults.kv', file: 'a.json', line: 1, config: {}, refs: [], provider: 'azure' };
    expect(providerServiceOf(arm)).toEqual({ provider: 'azure', service: 'keyvault' });
  });
});

describe('the walk accounts for the exports it reads', () => {
  it('counts a .jsonl file, which no other reader claims', () => {
    const directory = temporary(
      'assets.jsonl',
      JSON.stringify({ name: '//storage.googleapis.com/b1', assetType: 'storage.googleapis.com/Bucket', resource: { data: { name: 'b1' } } }),
    );
    const result = scan(directory);
    expect(result.counts.files).toBe(1);
    expect(result.graph.sources.map((entry) => entry.framework)).toEqual(['gcp-asset']);
  });

  it('names an export-shaped file it could not parse instead of dropping it', () => {
    const directory = temporary('assets.jsonl', '{"name": "//storage.googleapis.com/b1", "assetType": "storage.googleapis.com/Bucket"\n');
    const result = scan(directory);
    expect(result.graph.unreadable.map((entry) => entry.path)).toEqual(['assets.jsonl']);
  });

  it('reads an export past the configuration size limit, because one account passes it', () => {
    const assets = Array.from({ length: 60 }, (_unused, index) =>
      JSON.stringify({
        name: `//storage.googleapis.com/b${index}`,
        assetType: 'storage.googleapis.com/Bucket',
        resource: { data: { name: `b${index}`, labels: { pad: 'x'.repeat(20_000) } } },
      }),
    ).join('\n');
    const directory = temporary('assets.jsonl', assets);
    expect(assets.length).toBeGreaterThan(1_048_576);
    const result = scan(directory);
    expect(result.graph.unreadable).toEqual([]);
    expect(result.graph.resources).toHaveLength(60);
  });
});

describe('absence is stated where the parent is present', () => {
  it('answers when_missing for an attribute left out of an object the file does carry', () => {
    // The engine defined "missing" as "no segment of the path matched", so a
    // template with `properties: {}` reported the attribute as present-and-empty
    // and `when_missing` never ran. An ARM template omits properties this way.
    const resource: IacResource = {
      framework: 'arm',
      type: 'microsoft.storage/storageaccounts',
      name: 'sa',
      address: 'microsoft.storage/storageaccounts.sa',
      file: 'azuredeploy.json',
      line: 3,
      config: { properties: {} },
      refs: [],
      provider: 'azure',
    };
    const values = attributeValues(resource, 'properties.allowBlobPublicAccess');
    expect(values.missing).toBe(true);
    expect(values.values).toEqual([]);

    const check: CheckDefinition = {
      id: 'ARNIKO_TEST_ABSENCE',
      name: 'a test check about an absent attribute',
      framework: 'arm',
      severity: 'high',
      category: 'GENERAL_SECURITY',
      resource_types: ['microsoft.storage/storageaccounts'],
      definition: { cond_type: 'attribute', attribute: 'properties.allowBlobPublicAccess', operator: 'is_false', when_missing: 'fail' },
    };
    const graph: IacGraph = { resources: [resource], sources: [], unreadable: [], excluded: [], edges: [] };
    const [result] = runCheck(check, graph);
    expect(result?.status).toBe('failed');
    expect(result?.reason).toContain('default for it is the insecure value');
  });
});

describe('the review findings, each with the shape that showed it', () => {
  it('fails the SSH check on the rule Azure writes as "every port"', () => {
    // Azure writes an allow-all rule as `destinationPortRange: "*"`, and the
    // first version of this check compared against '22' alone, so the most open
    // rule a template can write reported passed.
    const open = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups/securityRules',
          name: 'allow-all',
          properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', destinationPortRange: '*' },
        },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', open)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toHaveLength(1);
    const anyPort = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups/securityRules',
          name: 'allow-any',
          properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'Internet', destinationPortRange: 'Any' },
        },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', anyPort)), 'ARNIKO_ARM_NSG_RDP_FROM_INTERNET')).toHaveLength(1);
  });

  it('reports a rule that omits the direction, rather than passing it', () => {
    const undirected = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups/securityRules',
          name: 'unstated',
          properties: { access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', destinationPortRange: '22' },
        },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', undirected)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toHaveLength(1);
  });

  it('expands a firewall port span to the ports it covers', () => {
    // The derivation stopped 1024 ports into a span, so a rule covering
    // 1024-65535 reported 3389 closed.
    const asset = JSON.stringify({
      name: '//compute.googleapis.com/projects/p/global/firewalls/f1',
      assetType: 'compute.googleapis.com/Firewall',
      resource: { data: { name: 'f1', direction: 'INGRESS', sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'tcp', ports: ['1024-65535'] }] } },
    });
    expect(failedFor(scan(temporary('assets.jsonl', asset)), 'ARNIKO_GCP_FIREWALL_RDP_WORLD')).toHaveLength(1);
    const whole = JSON.stringify({
      name: '//compute.googleapis.com/projects/p/global/firewalls/f2',
      assetType: 'compute.googleapis.com/Firewall',
      resource: { data: { name: 'f2', direction: 'INGRESS', sourceRanges: ['0.0.0.0/0'], allowed: [{ IPProtocol: 'tcp', ports: ['1-65535'] }] } },
    });
    expect(failedFor(scan(temporary('assets.jsonl', whole)), 'ARNIKO_GCP_FIREWALL_ALL_PORTS_WORLD')).toHaveLength(1);
  });

  it('routes the API response and the pretty-printed array to the asset reader', () => {
    // The three shapes the reader documents, each through the walk rather than
    // through the parser, because routing is what decides whether a file is read
    // at all.
    const asset = { name: '//storage.googleapis.com/b1', assetType: 'storage.googleapis.com/Bucket', resource: { data: { name: 'b1', versioning: { enabled: true } } } };
    for (const [name, contents] of [
      ['assets.json', JSON.stringify({ assets: [asset] }, null, 2)],
      ['assets.json', JSON.stringify([asset], null, 2)],
      ['assets.json', JSON.stringify({ assets: [asset] })],
    ] as const) {
      const directory = temporary(name, contents);
      const result = scan(directory);
      expect(result.graph.unreadable.map((entry) => entry.reason), contents.slice(0, 40)).toEqual([]);
      expect(result.graph.sources.map((entry) => entry.framework)).toEqual(['gcp-asset']);
      expect(result.graph.resources.map((entry) => entry.address)).toEqual(['storage.googleapis.com/bucket.b1']);
    }
  });

  it('refuses a truncated Resource Graph page instead of reporting it as the subscription', () => {
    const page = JSON.stringify({
      count: 1,
      resultTruncated: 'true',
      skip_token: 'eyJ0b3BpYyI6IjEifQ==',
      data: [
        {
          id: '/subscriptions/1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa',
          name: 'sa',
          type: 'microsoft.storage/storageaccounts',
          properties: '{"allowBlobPublicAccess":true}',
        },
      ],
    });
    const parsed = parseAzureResourceExport('page.json', page);
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('truncated');
  });
});

describe('an input the reader cannot read is never a verdict', () => {
  it('answers unknown when a rule field is a template expression', () => {
    // The derivation must not default an expression. Azure's own NSG quickstart
    // parameterises the source, and a check that read the default answered
    // critical on every one of them, or passed on a rule it never read.
    const parameterised = (properties: Record<string, unknown>) =>
      JSON.stringify({
        ...TEMPLATE_HEAD,
        parameters: { src: { type: 'string' } },
        resources: [{ type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'r', properties }],
      });
    const cases: Array<Record<string, unknown>> = [
      { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: "[parameters('src')]", destinationPortRange: '22' },
      { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: '*', destinationPortRange: "[parameters('port')]" },
      { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: "*", destinationPortRange: '*' },
    ];
    for (const properties of cases.slice(0, 2)) {
      const result = scan(temporary('azuredeploy.json', parameterised(properties)));
      const judged = result.results.filter((entry) => entry.checkId === 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET');
      expect(judged.map((entry) => entry.status), JSON.stringify(properties)).toEqual(['unknown']);
      expect(judged[0]?.reason ?? '').toContain('parameters(');
    }
    const whole = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [{ type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'r', properties: "[parameters('rule')]" }],
    });
    expect(statusesFor(scan(temporary('azuredeploy.json', whole)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toEqual(['unknown']);
  });

  it('leaves an ICMP rule and an application-security-group rule alone', () => {
    // Protocol ICMP carries no port, and an ASG is a narrower source than any
    // address prefix. Both were reported critical by a derivation that read only
    // the port range and the prefix.
    const icmp = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        { type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'ping', properties: { direction: 'Inbound', access: 'Allow', protocol: 'Icmp', sourceAddressPrefix: '*', destinationPortRange: '*' } },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', icmp)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toEqual([]);
    const asg = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups/securityRules',
          name: 'from-tier',
          properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceApplicationSecurityGroups: [{ id: '/subscriptions/1/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/web' }], destinationPortRange: '22' },
        },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', asg)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toEqual([]);
  });

  it('reports an inline rule whose properties cannot be read instead of dropping it', () => {
    const template = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups',
          name: 'nsg',
          properties: { securityRules: [{ name: 'allow-ssh', properties: "[parameters('rule')]" }] },
        },
      ],
    });
    const result = scan(temporary('azuredeploy.json', template));
    const rule = result.graph.resources.find((entry) => entry.type === 'microsoft.network/networksecuritygroups/securityrules');
    expect(rule?.incomplete ?? '').toContain("parameters('rule')");
    expect(statusesFor(result, 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toEqual(['unknown']);
  });

  it('refuses an ARM API list page that carries a nextLink', () => {
    const page = JSON.stringify({
      value: [
        {
          id: '/subscriptions/1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa',
          name: 'sa',
          type: 'Microsoft.Storage/storageAccounts',
          properties: { allowBlobPublicAccess: true },
        },
      ],
      nextLink: 'https://management.azure.com/subscriptions/1/resources?$skiptoken=abc',
    });
    const parsed = parseAzureResourceExport('page.json', page);
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('nextLink');
  });
});

describe('the selector and protocol readings the third review asked about', () => {
  it('fails a rule that writes every address beside an application security group', () => {
    const both = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        {
          type: 'Microsoft.Network/networkSecurityGroups/securityRules',
          name: 'both-selectors',
          properties: {
            direction: 'Inbound',
            access: 'Allow',
            protocol: 'Tcp',
            sourceAddressPrefix: '*',
            sourceApplicationSecurityGroups: [{ id: '/subscriptions/1/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/web' }],
            destinationPortRange: '22',
          },
        },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', both)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toHaveLength(1);
  });

  it('reads a protocol it does not know as one that could carry the port', () => {
    // The port-bearing test is a deny list of the protocols that carry no port, so
    // a spelling this reader has never seen is judged, and one that carries no
    // port — GRE here — is not.
    const unknown = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        { type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'odd', properties: { direction: 'Inbound', access: 'Allow', protocol: 'Foo', sourceAddressPrefix: '*', destinationPortRange: '22' } },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', unknown)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toHaveLength(1);
    const gre = JSON.stringify({
      ...TEMPLATE_HEAD,
      resources: [
        { type: 'Microsoft.Network/networkSecurityGroups/securityRules', name: 'gre', properties: { direction: 'Inbound', access: 'Allow', protocol: 'Gre', sourceAddressPrefix: '*', destinationPortRange: '22' } },
      ],
    });
    expect(failedFor(scan(temporary('azuredeploy.json', gre)), 'ARNIKO_ARM_NSG_SSH_FROM_INTERNET')).toEqual([]);
  });
});
