/**
 * Self supply-chain: the checks this project runs on itself before a release.
 *
 * Each module reads files and returns findings; none of them fetches anything
 * or needs a hosting platform. `scripts/supplychain.ts` is the command line
 * over them and the release flow is documented in `docs/supply-chain.md`.
 */

export * from './types.js';
export * from './files.js';
export * from './sign.js';
export * from './sbom.js';
export * from './pins.js';
export * from './drift.js';
export * from './tags.js';
export * from './release.js';
export * from './scorecard.js';
