// Negative: a constant two-element tuple is safe to fan out.
const LOOKUPS = ['primary', 'replica'];

export async function loadBoth() {
  return Promise.all(LOOKUPS.map((name) => loadRegion(name)));
}
