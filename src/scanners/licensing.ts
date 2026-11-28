/**
 * Licence metadata for the scanners Arniko drives, and the deployment flag that
 * reads it.
 *
 * Most of the CLIs Arniko invokes are permissive: Arniko runs them as a separate
 * process and the licence has nothing to say about Arniko itself. Two things
 * change that:
 *
 * - a licence that forbids providing the software to third parties as a hosted
 *   or managed service (Elastic License 2.0) reaches Arniko's own business model
 *   once Arniko runs that scanner on its own infrastructure for a customer;
 * - a licence that restricts production use without a commercial agreement
 *   (Business Source License) does the same.
 *
 * So the licence is a field on each registry entry, and one gate reads it. A
 * deployment declares itself with `ARNIKO_DEPLOYMENT`; a hosted deployment does
 * not run a scanner whose licence does not permit it, and says so with the
 * licence named rather than dropping the scanner quietly. A self-hosted
 * deployment, which is the default and the way Arniko is sold today, runs
 * everything: the customer runs the CLI on their own machine and no service is
 * offered.
 */

export type Deployment = 'hosted' | 'self-hosted';

/** Declares which deployment this process is serving. */
export const DEPLOYMENT_ENV = 'ARNIKO_DEPLOYMENT';

export interface ScannerLicence {
  /** SPDX identifier the upstream project publishes. */
  spdx: string;
  /**
   * Whether the licence permits running this scanner on Arniko's own
   * infrastructure to serve a customer's scan. False only for a licence that
   * forbids it outright.
   */
  hostable: boolean;
  /**
   * True when the tool may only run if the operator names it.
   *
   * `--all` means "everything this deployment can run", which is not the same
   * as "everything Arniko may run on this codebase": CodeQL's terms depend on
   * the codebase's licence and the operator's GitHub Advanced Security plan,
   * facts Arniko cannot see. So it is left out of `--all` and named explicitly,
   * where the operator is making the decision.
   */
  optIn?: boolean;
  /**
   * The stated position on hosted use.
   *
   * Required for every licence that is not permissive, including the ones that
   * allow hosting: a customer's legal review asks what AGPL-3.0 means for a
   * service that runs it, and "it is fine because we exec it" is a position that
   * has to be written down to be checkable. A permissive licence needs no note.
   */
  hostedNote?: string;
}

/** The licences that ask nothing of a hosted deployment, so need no position. */
const PERMISSIVE_SPDX = ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC'];

/**
 * True when this licence needs a stated position on hosted use.
 *
 * An SPDX expression is read term by term, so `Apache-2.0 OR MPL-2.0` is
 * permissive when both halves are, and one restrictive term anywhere in the
 * expression is enough to owe an answer.
 */
export function needsHostedPosition(licence: ScannerLicence): boolean {
  const terms = licence.spdx.split(/\s+(?:OR|AND|WITH)\s+/i);
  return !terms.every((term) => PERMISSIVE_SPDX.includes(term.trim()));
}

/**
 * Reads the deployment from the environment.
 *
 * An unrecognised value throws rather than falling back to self-hosted: this
 * flag decides whether a licence is honoured, and a typo that silently selected
 * the permissive branch would be the failure that matters.
 */
export function deploymentFrom(env: NodeJS.ProcessEnv = process.env): Deployment {
  const raw = String(env[DEPLOYMENT_ENV] ?? '').trim().toLowerCase();
  if (raw === '' || raw === 'self-hosted' || raw === 'selfhosted') return 'self-hosted';
  if (raw === 'hosted') return 'hosted';
  throw new Error(
    `${DEPLOYMENT_ENV} must be 'hosted' or 'self-hosted' (got '${raw}'); it decides which scanners a deployment may run`
  );
}

/**
 * Why a deployment may not run this scanner, or undefined when it may.
 *
 * The licence travels with the registry entry, so adding the next
 * service-restricted tool is a field on that entry rather than a name in a list
 * here.
 */
export function blockedReason(
  tool: string,
  licence: ScannerLicence | undefined,
  deployment: Deployment
): string | undefined {
  if (deployment === 'self-hosted') return undefined;

  // Fail closed on a missing record: an adapter whose licence nobody wrote down
  // is not evidence that hosting it is allowed, and a hosted deployment is the
  // one place that has to be sure.
  if (!licence) {
    return `${tool} has no licence recorded in the scanner registry, so ${DEPLOYMENT_ENV}=hosted does not run it; record the licence on its entry`;
  }
  if (licence.hostable) return undefined;

  // The entry's own stated position, so the reason a customer sees is the one
  // written for that licence rather than a generic sentence. An entry that marks
  // itself restricted without a note still gets a reason that says why.
  const position =
    licence.hostedNote ??
    `It does not permit providing ${tool} to third parties as part of a hosted or managed service.`;
  return `${tool} is licensed under ${licence.spdx}: ${position} ${DEPLOYMENT_ENV}=hosted skips it; a self-hosted install runs it.`;
}
