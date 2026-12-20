/**
 * DAST attack packs: declare the probes, name the oracle, ship the fixtures.
 *
 * The module is the loader half of `rules/dast/`. It reads a pack, validates
 * it against the closed `OracleKind` list and the required-fixture rule, and
 * hands back `AttackProbe`s an engagement can run. It never runs a probe and
 * never judges a response — `src/oracle/*` owns that, under a mandate from
 * `src/scope/*`. A pack that cannot be judged is refused here, at load,
 * where the author is still in the room.
 */

export * from './types.js';
export { DastPackError, validateDastPack, type DastPackValidation } from './validate.js';
export { DAST_PACK_DIR, dastPackDirectory, loadDastPack, loadDastPacks, shippedDastPacks } from './load.js';
