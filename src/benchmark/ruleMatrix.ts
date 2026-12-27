/**
 * The rule and language matrix for Arniko's first-party scanners.
 *
 * One source of truth for the tables a reader uses to answer "what does the
 * built-in scanner actually cover, in which language, and with how many rules".
 * The matrix is derived from the shipped packs and registries rather than
 * written by hand, and both the JSON artifact and the Markdown page are checked
 * against it so neither can drift.
 */

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { ECOSYSTEMS, ECOSYSTEM_SOURCES } from '../dependencies/ecosystems.js';
import { shippedChecks } from '../iac/index.js';
import { loadSecretPack } from '../secrets/pack.js';
import { readPackHeaders } from '../scanners/ruleSources.js';
import { scanners } from '../scanners/index.js';

const REPO = fileURLToPath(new URL('../../', import.meta.url));

export const RULE_MATRIX_JSON = 'benchmark/rule-matrix.json';
export const RULE_MATRIX_DOC = 'docs/rule-matrix.md';
export const RULE_MATRIX_SCHEMA = 'arniko.rule-matrix/1';

interface RawRule {
  id?: unknown;
  languages?: unknown;
  metadata?: Record<string, unknown>;
}

interface PackMatrix {
  id: string;
  version: string;
  source: string;
  file: string;
  rules: number;
  ruleCounts: Record<string, number>;
  languages: string[];
  classes: string[];
}

export interface RuleMatrix {
  schema: string;
  scanners: {
    'arniko-secrets': {
      transport: 'in-process';
      pack: {
        id: string;
        version: string;
        rules: number;
        providers: number;
        denylist: number;
        decode: { encodings: string[]; maxDepth: number; confidence: string; rules: number } | null;
      };
      languages: string[];
      classes: string[];
    };
    'arniko-iac': {
      transport: 'in-process';
      frameworks: Record<string, number>;
      totalChecks: number;
      languages: string[];
      classes: string[];
    };
    dependencies: {
      transport: 'in-process';
      ecosystems: Array<{
        id: string;
        versionFormat: string;
        licence: string;
        inputs: string[];
      }>;
      classes: string[];
      limitation: string;
    };
    'first-party-sast': {
      engine: string;
      transport: 'external-engine-local-rules';
      packs: PackMatrix[];
      languages: Array<{ language: string; packs: string[]; rules: number; classes: string[] }>;
      classes: string[];
    };
    otherInProcess: Array<{ id: string; adapter: string }>;
  };
}

const DEPENDENCY_INPUTS: Record<string, string[]> = {
  npm: ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml'],
  PyPI: ['poetry.lock', 'Pipfile.lock', 'requirements*.txt'],
  Go: ['go.mod', 'vendor/modules.txt'],
  'crates.io': ['Cargo.lock', 'rust-toolchain.toml'],
};

function readPack(file: string, source: string): PackMatrix {
  const text = readFileSync(file, 'utf8');
  const headers = readPackHeaders(file);
  const document = parse(text) as { rules?: RawRule[] } | null;
  const rules = document?.rules ?? [];
  const languages = new Set<string>();
  const classes = new Set<string>();
  const ruleCounts: Record<string, number> = {};
  for (const rule of rules) {
    if (Array.isArray(rule.languages)) {
      for (const language of rule.languages) {
        if (typeof language !== 'string') continue;
        languages.add(language);
        ruleCounts[language] = (ruleCounts[language] ?? 0) + 1;
      }
    }
    const klass = rule.metadata?.['arniko.class'];
    if (typeof klass === 'string' && klass !== '') classes.add(klass);
  }
  return {
    id: headers?.id ?? file,
    version: headers?.version ?? 'unversioned',
    source,
    file: file.slice(REPO.length).replace(/\\/g, '/'),
    rules: rules.length,
    ruleCounts: Object.fromEntries(Object.entries(ruleCounts).sort(([a], [b]) => a.localeCompare(b))),
    languages: [...languages].sort(),
    classes: [...classes].sort(),
  };
}

function sastPacks(): PackMatrix[] {
  const packs: PackMatrix[] = [];
  const firstParty = join(REPO, 'rules', 'first-party');
  for (const file of readdirSync(firstParty).filter((name) => name.endsWith('.yml') || name.endsWith('.yaml')).sort()) {
    packs.push(readPack(join(firstParty, file), 'arniko-core'));
  }
  packs.push(readPack(join(REPO, 'rules', 'python-web', 'python-web.yml'), 'arniko-python-web'));
  packs.push(readPack(join(REPO, 'rules', 'java-web', 'java-web.yml'), 'arniko-java-web'));
  packs.push(readPack(join(REPO, 'rules', 'security-extra', 'security-extra.yml'), 'arniko-extra'));
  packs.push(readPack(join(REPO, 'rules', 'agentic', 'agentic-python.yml'), 'arniko-agentic'));
  packs.push(readPack(join(REPO, 'rules', 'agentic', 'agentic-javascript.yml'), 'arniko-agentic'));
  return packs.sort((a, b) => a.id.localeCompare(b.id));
}

/** Builds the matrix from the shipped packs and registries. */
export function buildRuleMatrix(): RuleMatrix {
  const secretPack = loadSecretPack();
  const checks = shippedChecks().checks;
  const frameworks: Record<string, number> = {};
  for (const check of checks) frameworks[check.framework] = (frameworks[check.framework] ?? 0) + 1;

  const packs = sastPacks();
  const languageMap = new Map<string, { packs: Set<string>; rules: number; classes: Set<string> }>();
  for (const pack of packs) {
    for (const language of pack.languages) {
      const entry = languageMap.get(language) ?? { packs: new Set<string>(), rules: 0, classes: new Set<string>() };
      entry.packs.add(pack.id);
      entry.rules += pack.ruleCounts[language] ?? 0;
      for (const klass of pack.classes) entry.classes.add(klass);
      languageMap.set(language, entry);
    }
  }
  const languages = [...languageMap.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([language, entry]) => ({
      language,
      packs: [...entry.packs].sort(),
      rules: entry.rules,
      classes: [...entry.classes].sort(),
    }));

  const classes = new Set<string>();
  for (const language of languages) for (const klass of language.classes) classes.add(klass);

  return {
    schema: RULE_MATRIX_SCHEMA,
    scanners: {
      'arniko-secrets': {
        transport: 'in-process',
        pack: {
          id: secretPack.id,
          version: secretPack.version,
          rules: secretPack.rules.length,
          providers: new Set(secretPack.rules.map((rule) => rule.provider)).size,
          denylist: secretPack.denylist.length,
          decode:
            secretPack.decode === undefined
              ? null
              : {
                  encodings: [...secretPack.decode.encodings],
                  maxDepth: secretPack.decode.maxDepth,
                  confidence: 'high',
                  rules: secretPack.decode.ruleIds.size,
                },
        },
        languages: ['any text file'],
        classes: ['secrets'],
      },
      'arniko-iac': {
        transport: 'in-process',
        frameworks: Object.fromEntries(Object.entries(frameworks).sort(([a], [b]) => a.localeCompare(b))),
        totalChecks: checks.length,
        languages: ['terraform-hcl', 'terraform-state', 'kubernetes-yaml', 'cloudformation-json-yaml', 'dockerfile', 'arm-json', 'cloud-asset-jsonl'],
        classes: ['iac-misconfiguration'],
      },
      dependencies: {
        transport: 'in-process',
        ecosystems: ECOSYSTEMS.map((id) => ({
          id,
          versionFormat: ECOSYSTEM_SOURCES[id].versionFormat,
          licence: ECOSYSTEM_SOURCES[id].licence,
          inputs: DEPENDENCY_INPUTS[id] ?? [],
        })),
        classes: ['dependency-vulnerability'],
        limitation:
          'Matches resolved packages against a locally held advisory database. A package with no fresh database row is unknown, not clean; no symbol-level reachability and no CPE fallback.',
      },
      'first-party-sast': {
        engine: 'opengrep (local binary; rules bundled, no registry fetch)',
        transport: 'external-engine-local-rules',
        packs,
        languages,
        classes: [...classes].sort(),
      },
      otherInProcess: Object.entries(scanners)
        .filter(([, entry]) => entry.transport === 'in-process')
        .map(([id, entry]) => ({ id, adapter: entry.adapter }))
        .filter((entry) => !['arniko-secrets', 'arniko-iac', 'dependencies'].includes(entry.id))
        .sort((a, b) => a.id.localeCompare(b.id)),
    },
  };
}

/** Human-readable page, generated from the same object as the JSON artifact. */
export function renderRuleMatrixMarkdown(matrix: RuleMatrix): string {
  const s = matrix.scanners;
  const lines: string[] = [];
  lines.push('# Rule and language matrix');
  lines.push('');
  lines.push(
    'Generated from the shipped packs and registries by `node --import tsx scripts/scanner-matrix.ts --write`. Do not edit by hand: `tests/scanners/rule-matrix.test.ts` fails when this page or `benchmark/rule-matrix.json` disagrees with the packs.',
  );
  lines.push('');
  lines.push('## First-party scanners');
  lines.push('');
  lines.push('| Scanner | Transport | Coverage | Offline |');
  lines.push('| --- | --- | --- | --- |');
  lines.push(`| \`arniko-secrets\` | in-process | ${s['arniko-secrets'].pack.rules} rules over ${s['arniko-secrets'].pack.providers} providers; ${s['arniko-secrets'].pack.denylist} denylist entries | yes |`);
  lines.push(`| \`arniko-iac\` | in-process | ${s['arniko-iac'].totalChecks} checks across ${Object.keys(s['arniko-iac'].frameworks).length} frameworks | yes |`);
  lines.push(`| \`dependencies\` | in-process | ${s.dependencies.ecosystems?.length ?? s.dependencies.ecosystems.length} ecosystems against a local advisory database | yes, with a local database |`);
  lines.push(`| first-party SAST | opengrep local binary | ${s['first-party-sast'].packs.reduce((sum, pack) => sum + pack.rules, 0)} rules across ${s['first-party-sast'].packs.length} packs and ${s['first-party-sast'].languages.length} languages | yes, rules bundled |`);
  lines.push('');
  lines.push('## SAST language matrix');
  lines.push('');
  lines.push('| Language | Packs | Rules | Classes |');
  lines.push('| --- | --- | --- | --- |');
  for (const entry of s['first-party-sast'].languages) {
    lines.push(`| ${entry.language} | ${entry.packs.map((pack) => `\`${pack}\``).join(', ')} | ${entry.rules} | ${entry.classes.map((klass) => `\`${klass}\``).join(', ')} |`);
  }
  lines.push('');
  lines.push('## SAST packs');
  lines.push('');
  lines.push('| Pack | Version | Source | Rules | Languages | Classes |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  for (const pack of s['first-party-sast'].packs) {
    lines.push(`| \`${pack.id}\` | ${pack.version} | \`${pack.source}\` | ${pack.rules} | ${pack.languages.join(', ')} | ${pack.classes.map((klass) => `\`${klass}\``).join(', ')} |`);
  }
  lines.push('');
  lines.push('`arniko-extra` and `arniko-agentic` are bundled and offline but opt-in: name them with `ARNIKO_RULES_SOURCES=arniko-extra` or `ARNIKO_RULES_SOURCES=arniko-agentic`. Neither is in the default set, so the digests pinned by the published suite results stay unchanged.');
  lines.push('');
  lines.push('## Secrets');
  lines.push('');
  lines.push(`Pack \`${s['arniko-secrets'].pack.id}\` version \`${s['arniko-secrets'].pack.version}\` holds ${s['arniko-secrets'].pack.rules} rules over ${s['arniko-secrets'].pack.providers} providers and ${s['arniko-secrets'].pack.denylist} denylist entries. It reads any text file; it is language-agnostic.`);
  lines.push('');
  const decode = s['arniko-secrets'].pack.decode;
  if (decode) {
    lines.push(`Decode policy: ${decode.encodings.join(', ')} up to depth ${decode.maxDepth}; ${decode.rules} high-confidence rules run inside a decoded payload.`);
    lines.push('');
  }
  lines.push('## IaC');
  lines.push('');
  lines.push('| Framework | Checks |');
  lines.push('| --- | --- |');
  for (const [framework, count] of Object.entries(s['arniko-iac'].frameworks)) lines.push(`| ${framework} | ${count} |`);
  lines.push(`| **Total** | **${s['arniko-iac'].totalChecks}** |`);
  lines.push('');
  lines.push('The per-check catalog is in [iac-coverage.md](iac-coverage.md).');
  lines.push('');
  lines.push('## Dependencies');
  lines.push('');
  lines.push('| Ecosystem | Version order | Licence of upstream feed | Inputs |');
  lines.push('| --- | --- | --- | --- |');
  for (const ecosystem of s.dependencies.ecosystems) {
    lines.push(`| ${ecosystem.id} | ${ecosystem.versionFormat} | ${ecosystem.licence} | ${ecosystem.inputs.map((input) => `\`${input}\``).join(', ')} |`);
  }
  lines.push('');
  lines.push(`Limitation: ${s.dependencies.limitation}`);
  lines.push('');
  lines.push('## Other in-process scanners');
  lines.push('');
  lines.push('These run in-process and do not ship a rule pack; they are listed so the matrix does not imply they are absent.');
  lines.push('');
  for (const entry of s.otherInProcess) lines.push(`- \`${entry.id}\` (\`${entry.adapter}\`)`);
  lines.push('');
  lines.push('## What this matrix does not claim');
  lines.push('');
  lines.push('- A row means the scanner has a rule or check for the class in that language, not that it matches an external engine on recall or precision.');
  lines.push('- The first-party SAST packs run through the local `opengrep` binary. If that binary is absent the SAST pack does not run, and the scan reports it as skipped rather than clean.');
  lines.push('- Secrets rules are language-agnostic text patterns; they do not parse source and cannot follow taint.');
  lines.push('- Dependency matching needs a locally built advisory database; without one the scanner reports unknown, not clean.');
  lines.push('- IaC checks judge the seven frameworks listed above; unrendered templates and Terraform JSON syntax are excluded and named in the scan result.');
  lines.push('');
  return `${lines.join('\n')}`;
}
