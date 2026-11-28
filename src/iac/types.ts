/**
 * Infrastructure-as-code: the data the checks run against.
 *
 * Seven frameworks parse into one shape, because a policy over a resource's
 * attributes does not care whether the resource came from HCL, YAML, a Dockerfile
 * or a cloud provider's export. What differs is only the vocabulary of `type`,
 * which each parser documents on its own.
 *
 * Every value here is either what the file says or `UnresolvedValue` from the
 * HCL reader. Nothing is a default supplied by this layer.
 */

import type { HclValue } from './hcl.js';

/**
 * The frameworks a reader produces resources for.
 *
 * `iam` is an authorization document rather than a deployment: an exported
 * identity, trust or resource policy holds statements or bindings, not
 * resources, and a check about one is a question about permissions a plan will
 * grant. It is judged by the same engine because the question has the same shape.
 * All three providers land here, and each resource says which one it came from.
 *
 * `arm` is an Azure deployment template or an exported resource list, and
 * `gcp-asset` is a Cloud Asset Inventory export. They are separate frameworks
 * because their `type` vocabularies are separate: `microsoft.storage/
 * storageaccounts` and `storage.googleapis.com/bucket`, each lowercased so a
 * template and an export of the same resource name the same type.
 *
 * Probes are not a framework. They produce no resource, so they carry
 * `ProbeOutcome` rather than a `CheckResult`, and nothing in the pack can declare
 * one.
 */
export const IAC_FRAMEWORKS = ['terraform', 'kubernetes', 'dockerfile', 'cloudformation', 'iam', 'arm', 'gcp-asset'] as const;
export type IacFramework = (typeof IAC_FRAMEWORKS)[number];

export interface IacResource {
  framework: IacFramework;
  /**
   * Where the resource's values came from.
   *
   * `declared` is what a configuration file says the plan will build. `deployed`
   * is what a Terraform state file says exists. Both are facts; they are
   * different facts, and a reader that blended them would let a finding about a
   * built bucket read as a finding about a written one.
   */
  origin?: 'declared' | 'deployed';
  /** The provider's own type: `aws_s3_bucket`, `Deployment`, `AWS::S3::Bucket`, `Dockerfile`. */
  type: string;
  name: string;
  /** Unique within the graph: `aws_s3_bucket.logs`, `Deployment/web`, `Dockerfile:app/Dockerfile`. */
  address: string;
  file: string;
  /** 1-based line of the resource's declaration. */
  line: number;
  /** Attribute tree; a repeated nested block is an array of its instances. */
  config: Record<string, HclValue>;
  /** Other resource addresses this one names. */
  refs: string[];
  /**
   * The cloud this resource belongs to, when the reader knows it.
   *
   * A Terraform type states its provider in its prefix and CloudFormation in its
   * namespace. An authorization document does not: an AWS statement, a GCP
   * binding and an Azure role definition all become resources of one framework,
   * and only the reader that read the file knows which cloud wrote it. A probe
   * asks this before it fires, so an Azure export does not raise an AWS question.
   */
  provider?: CloudProvider;
  /**
   * Why this resource cannot be judged, when the reader saw it but not its body.
   *
   * `az resource list` returns names, types and locations with no `properties`,
   * and a Cloud Asset Inventory export taken without `--content-type=resource`
   * records an asset and not its configuration. Both are real exports and both
   * are silent about every attribute a check reads. Every check over such a
   * resource answers `unknown` with this reason, because "the export did not
   * carry the body" is not "the resource does not set this".
   */
  incomplete?: string;
}

export interface IacEdge {
  from: string;
  to: string;
  /** The attribute the reference sat in, so a check can name the connection. */
  attribute: string;
}

/** A file the walk read, with the framework it was read as. */
export interface IacSource {
  path: string;
  framework: IacFramework;
  resources: number;
  origin?: 'declared' | 'deployed';
}

/** A file the walk saw and could not read, named rather than dropped. */
export interface IacUnreadable {
  path: string;
  framework: IacFramework | null;
  reason: string;
}

/**
 * A file the walk matched by name and set aside without reading.
 *
 * `unreadable` is for a file that should have parsed and did not. This is for a
 * file that is infrastructure but is not in a form this reader evaluates — an
 * unrendered Helm template is the case that matters. It is named here so the
 * denominator can be explained rather than quietly shrunk.
 */
export interface IacExcluded {
  path: string;
  framework: IacFramework | null;
  reason: string;
}

export interface IacGraph {
  resources: IacResource[];
  sources: IacSource[];
  unreadable: IacUnreadable[];
  excluded: IacExcluded[];
  edges: IacEdge[];
}

/**
 * What a check answered about a resource.
 *
 * There is no `needs_credentials` here. A check judges what a file says, and a
 * file is always there to be read. A question that needs a provider's control
 * plane is a probe, and it answers with its own status so no consumer can read
 * one as a verdict on a resource.
 */
export type CheckStatus = 'passed' | 'failed' | 'unknown' | 'skipped';

/**
 * What a probe answered.
 *
 * The only answer this module can give: the question is real, the answer is in a
 * provider's control plane, and this run held no credential for it. It is never a
 * pass and never a finding.
 */
export type ProbeStatus = 'needs_credentials';

export interface CheckResult {
  checkId: string;
  name: string;
  framework: IacFramework;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  status: CheckStatus;
  /** The resource the outcome is about, when it is about one. */
  resource?: { address: string; type: string; file: string; line: number };
  /** Attribute paths the check read, so a passing result carries its evidence. */
  evaluatedKeys: string[];
  /** Why an outcome is `unknown` or `skipped`, or what a failure means. */
  reason?: string;
  guideline?: string;
  /** The Checkov check this reimplements, when it does. */
  checkovId?: string;
}

/**
 * One live probe the tree made relevant.
 *
 * It is held apart from `results` because it judges nothing: it names the
 * question, the control-plane call that would answer it, and the resource whose
 * presence in this tree is why the question applies.
 */
export interface ProbeOutcome {
  id: string;
  name: string;
  provider: CloudProvider;
  /** The control-plane call that answers it, verbatim. */
  api: string;
  severity: CheckResult['severity'];
  category: string;
  /** Why the call is the only way to answer, in one sentence. */
  why: string;
  /** The resource that made the probe relevant, if one did. */
  triggeredBy: string;
  /** Always `needs_credentials`: this module has no way to make the call. */
  status: ProbeStatus;
}

export type CloudProvider = 'aws' | 'gcp' | 'azure';

export interface IacScanResult {
  results: CheckResult[];
  /** The probes this tree made relevant, each unanswered for want of a credential. */
  probes: ProbeOutcome[];
  /**
   * How many probes the catalogue held when this scan asked.
   *
   * The denominator. Without it, "three probes need a credential" reads the same
   * whether the catalogue holds three or thirty.
   */
  probesConsidered: number;
  graph: IacGraph;
  counts: {
    checks: number;
    passed: number;
    failed: number;
    unknown: number;
    skipped: number;
    needsCredentials: number;
    resources: number;
    files: number;
  };
}
