/**
 * The counts and language lists the docs quote, checked against the registries
 * that own them.
 *
 * A count written by hand drifts the day the registry gains an entry. The
 * registries are imported here instead of restated, so an adapter or a declared
 * language added without its documentation change fails this file.
 */

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanners } from '../../src/scanners/index.js';
import { LANGUAGE_IDENTITIES } from '../../src/graph/language-identity.js';
import { LANG_EXTENSIONS } from '../../src/graph/languages.js';
import { CYCLONEDX_SPEC_VERSION } from '../../src/compliance/sbom/emit-cyclonedx.js';

const ROOT = resolve(__dirname, '../..');
const read = (...parts: string[]): string => readFileSync(join(ROOT, ...parts), 'utf8');

const WORDS = [
  'zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten',
  'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen',
];
const TENS = ['', '', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];

function words(value: number): string {
  if (value < 20) return WORDS[value] as string;
  const tens = Math.floor(value / 10);
  const unit = value % 10;
  return unit === 0 ? (TENS[tens] as string) : `${TENS[tens]}-${WORDS[unit]}`;
}

const capitalised = (value: string): string => `${value[0]?.toUpperCase()}${value.slice(1)}`;

const TRANSPORT_NAMES = { cli: 'cli', http: 'http', 'in-process': 'in-process' } as const;

/** Capitalisation the docs use for each declared language id. */
function languageLabel(id: string): string {
  const labels: Record<string, string> = {
    typescript: 'TypeScript',
    javascript: 'JavaScript',
    csharp: 'C#',
    cpp: 'C++',
    php: 'PHP',
    jsx: 'JSX',
    yaml: 'YAML',
    json: 'JSON',
    xml: 'XML',
    html: 'HTML',
    ocaml: 'OCaml',
    c: 'C',
    r: 'R',
  };
  return labels[id] ?? `${id[0]?.toUpperCase()}${id.slice(1)}`;
}

const boundLanguageCount = Object.keys(LANG_EXTENSIONS).length;
const boundLanguageNames = LANGUAGE_IDENTITIES.filter((identity) => identity.lang !== null).map((identity) => identity.id);

describe('adapter counts in the docs', () => {
  const registrations = Object.values(scanners);
  const byTransport = registrations.reduce<Record<string, number>>((counts, registration) => {
    counts[registration.transport] = (counts[registration.transport] ?? 0) + 1;
    return counts;
  }, {});

  it('the adapter reference lists exactly the registry', () => {
    const page = read('website/docs/reference/adapters.md');
    const table = page.slice(page.indexOf('## The registry'));
    const listed = [...table.matchAll(/^\| `([^`]+)` \|/gm)].map((match) => match[1]).sort();
    expect(listed).toEqual(Object.keys(scanners).sort());
  });

  it('the adapter reference states each transport count the registry holds', () => {
    const page = read('website/docs/reference/adapters.md');
    for (const transport of Object.keys(TRANSPORT_NAMES) as Array<keyof typeof TRANSPORT_NAMES>) {
      expect(page).toContain(`| \`${transport}\` | ${byTransport[transport]} |`);
    }
  });

  it('the overview and limits pages state the registry size', () => {
    expect(read('website/docs/index.md')).toContain(`Runs ${registrations.length} registered adapters`);
    expect(read('website/docs/project/limits.md')).toContain(
      `${capitalised(words(registrations.length - (byTransport['in-process'] ?? 0)))} of the ${words(registrations.length)} adapters need something you must provide`,
    );
    expect(read('website/docs/project/limits.md')).toContain(
      `${capitalised(words(byTransport.cli as number))} need a binary on \`PATH\`, ${words(byTransport.http as number)} call a service or a provider endpoint,\nand ${words((byTransport['in-process'] ?? 0))} run inside Arniko`,
    );
  });

  it('the observability page states the registry size', () => {
    expect(read('docs/observability.md')).toContain(`how many of the ${registrations.length} adapters can run on this host`);
  });
});

describe('language lists in the docs', () => {
  it('the README states the language count the graph bindings implement', () => {
    const readme = read('README.md');
    expect(readme).toContain(`Reachability covers ${boundLanguageCount} languages`);
    for (const language of boundLanguageNames) {
      expect(readme, language).toContain(languageLabel(language));
    }
  });

  it('the website pages list the same count and every bound language', () => {
    for (const path of ['website/docs/index.md', 'website/docs/project/limits.md']) {
      const page = read(path);
      expect(page, path).toContain(`Reachability covers ${words(boundLanguageCount)} languages`);
      const sentence = page.slice(page.indexOf(`Reachability covers ${words(boundLanguageCount)} languages`));
      for (const language of boundLanguageNames) {
        expect(sentence, `${path} ${language}`).toContain(languageLabel(language));
      }
    }
  });
});

describe('SBOM and publication claims', () => {
  it('the website names the CycloneDX spec version the generator writes', () => {
    expect(read('website/docs/index.md')).toContain(`CycloneDX ${CYCLONEDX_SPEC_VERSION} SBOM`);
    expect(read('website/docs/reference/cli.md')).toContain(`CycloneDX ${CYCLONEDX_SPEC_VERSION}`);
  });

  it('no page says the package is unpublished while the README says it is on npm', () => {
    expect(read('README.md')).toContain('published on npm');
    const pages = [
      'website/docs/quickstart.md',
      'website/docs/reference/mcp.md',
      'website/docs/project/limits.md',
    ];
    for (const path of pages) {
      expect(read(path), path).not.toMatch(/not on npm|not published to npm|not on npm yet/);
    }
  });
});
