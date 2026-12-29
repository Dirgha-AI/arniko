/**
 * XML extractor.
 *
 * Same contract as the other extractors: it returns the functions, calls with
 * the symbol references in their arguments, assignments, returns and sinks a
 * file declares. The grammar is upstream (`@tree-sitter-grammars/tree-sitter-xml`,
 * MIT).
 *
 * An XML document is data, not a program. It declares no functions, calls no
 * code, reads no input and writes nothing, so this extractor records the file's
 * identity and line count and leaves every executable collection empty. That
 * emptiness is the honest answer, not a skipped analysis: the document was read
 * by a native grammar, and a document the grammar rejects is a parse error
 * rather than an empty, apparently clean file.
 *
 * Nothing here decides a finding's state. A data file has no entry point and no
 * sink, so the tracer has nothing to walk and can neither prove nor exclude a
 * path through it.
 */

import { getParser, hasErrorDeep } from '../languages.js';
import type { ParsedFile } from '../types.js';

export class XmlExtractor {
  private readonly out: ParsedFile;

  constructor(
    rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'xml',
      sha: '',
      lines: source.split('\n').length,
      imports: [],
      functions: [],
      classes: [],
      calls: [],
      assigns: [],
      returns: [],
      sinks: [],
      control: [],
      routes: [],
      sources: [],
      console: [],
      callbacks: [],
    };
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('xml');
    const tree = parser.parse(this.source);
    if (hasErrorDeep(tree.rootNode)) this.out.parseError = 'syntax errors present';
    return this.out;
  }
}

export async function parseXmlFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new XmlExtractor(rel, source);
  return extractor.parse();
}
