// Negative: eval runs only a constant this module defines.
const TWICE = eval('(2 * 2)');

export const value = TWICE;
