/**
 * A pack written for one language runs only where that language is.
 *
 * The default rule set carries three packs: the shared one, a Python web pack
 * and a Java web pack. The adapter runs one engine invocation per source, so a
 * scan of a Python tree used to pay about 120 ms for a Java pack that cannot
 * match a byte of it. Measured on a one-file tree: 119–127 ms for the
 * invocation, 0.1–6 ms for the walk that answers the question.
 *
 * The answer has to be recorded, not acted on quietly. A pack left out of a run
 * is a class nobody looked at, and a scan that says nothing about it reads as a
 * scan that looked and found nothing — the false-clean shape this product
 * exists to prevent. So every skip here is asserted twice: it did not run, and
 * the scan says why.
 *
 * The filter applies to the default selection only. An operator who names a
 * source gets that source over whatever tree they pointed it at, which is what
 * makes the option usable on a repository whose layout the census cannot see.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { languagePresence } from '../../src/scanners/languageCensus.js';

let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-census-bins-'));
});

/**
 * A stub engine that records the `--config` it was given and finds nothing.
 *
 * It reports one scanned file, because the adapter treats a run that read no
 * file as a skip rather than a completed scan, and a skip carries no metadata
 * to assert against. That is the false-clean guard doing its job.
 */
function stub(name: string): { bin: string; argsFile: string } {
  const bin = join(binDir, name);
  const argsFile = join(binDir, `${name}.args`);
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
for a in "$@"; do echo "$a" >> "${argsFile}"; done
echo '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":["src/placeholder.txt"]}}'
exit 0
`
  );
  chmodSync(bin, 0o755);
  return { bin, argsFile };
}

/** A directory holding the named files, with no contents to read. */
function tree(files: string[]): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-census-tree-'));
  for (const file of files) {
    const path = join(root, file);
    mkdirSync(join(path, '..'), { recursive: true });
    writeFileSync(path, '// placeholder\n');
  }
  return root;
}

interface ScanMetadata {
  excludedRuleSources?: Array<{ id: string; reason: string }>;
}

describe('the language census', () => {
  it('finds a language that is there and says so when it is not', () => {
    expect(languagePresence(tree(['src/app.py']), 'python')).toBe('present');
    expect(languagePresence(tree(['src/app.py']), 'java')).toBe('absent');
    expect(languagePresence(tree(['src/main/App.java']), 'java')).toBe('present');
  });

  it('answers unknown for anything it could not read, so a pack is kept', () => {
    // A path that does not exist is the shape of a target the scan will fail on
    // anyway; dropping a pack there would hide a second failure behind the first.
    expect(languagePresence(join(binDir, 'no-such-tree'), 'java')).toBe('unknown');
    // Past the entry cap the walk has not seen the whole tree, and "absent" is
    // a claim about the whole tree.
    const wide = tree(['a.py', 'b.py', 'c.py']);
    expect(languagePresence(wide, 'java', 2)).toBe('unknown');
    // A single file target is answered by its own extension.
    expect(languagePresence(join(wide, 'a.py'), 'python')).toBe('present');
  });

  it('ignores the directories the engine ignores', () => {
    expect(languagePresence(tree(['node_modules/lib/Thing.java', 'src/app.py']), 'java')).toBe('absent');
  });
});

describe('a default scan applies only the packs its target can use', () => {
  const scan = async (root: string, name: string, config: Record<string, unknown> = {}) => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const { bin, argsFile } = stub(name);
    const scanned = await new OpenGrepScanner({ binary: bin, ...config }).run({ type: 'codebase', identifier: root });
    const argv = readFileSync(argsFile, 'utf8');
    return { scanned, argv, metadata: scanned.metadata as ScanMetadata | undefined };
  };

  it('runs the Python pack and leaves the Java pack out of a Python tree', async () => {
    const { argv, metadata } = await scan(tree(['src/app.py']), 'census-python');

    expect(argv).toContain('rules/python-web');
    expect(argv).not.toContain('rules/java-web');
    // The skip is on the record with a reason a reader can act on.
    const excluded = metadata?.excludedRuleSources ?? [];
    const java = excluded.find((entry) => entry.id === 'arniko-java-web');
    expect(java, 'the Java pack was left out without saying so').toBeDefined();
    expect(java?.reason).toContain('.java');
    expect(java?.reason).toContain('not run');
    expect(excluded.some((entry) => entry.id === 'arniko-python-web')).toBe(false);
  });

  it('runs the Java pack and leaves the Python pack out of a Java tree', async () => {
    const { argv, metadata } = await scan(tree(['src/main/App.java']), 'census-java');

    expect(argv).toContain('rules/java-web');
    expect(argv).not.toContain('rules/python-web');
    expect((metadata?.excludedRuleSources ?? []).map((entry) => entry.id)).toEqual(['arniko-python-web']);
  });

  it('runs both when the tree holds both, and neither exclusion is invented', async () => {
    const { argv, metadata } = await scan(tree(['src/app.py', 'src/main/App.java']), 'census-both');

    expect(argv).toContain('rules/python-web');
    expect(argv).toContain('rules/java-web');
    expect(metadata?.excludedRuleSources ?? []).toEqual([]);
  });

  it('runs a pack an operator named whatever the target holds', async () => {
    const { argv, metadata } = await scan(tree(['src/app.py']), 'census-explicit', {
      rules: ['arniko-core', 'arniko-java-web'],
    });

    expect(argv).toContain('rules/java-web');
    expect(metadata?.excludedRuleSources ?? []).toEqual([]);
  });

  it('keeps every pack when the target cannot be read', async () => {
    // The fail-open case, asserted at the level that matters: a tree the census
    // could not answer for still gets all three packs.
    const { argv } = await scan(join(binDir, 'missing-target'), 'census-missing');

    expect(argv).toContain('rules/first-party');
    expect(argv).toContain('rules/python-web');
    expect(argv).toContain('rules/java-web');
  });
});
