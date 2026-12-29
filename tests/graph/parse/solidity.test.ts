/**
 * Solidity in the code graph.
 *
 * The claim this file checks is that a Solidity repository is parsed by a
 * native grammar and extractor rather than filed under `language_not_modelled`,
 * and that the Solidity-specific bindings either work or are reported as
 * unknown — never guessed.
 *
 * Pinned here: a contract is a class and its functions are methods; a public or
 * external function is an entry whose parameters are attacker input; named
 * imports bind an alias; `delegatecall` is a code-injection sink whose value is
 * the argument it was handed; and a broken file reports a parse error rather
 * than an empty parse.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseSolidityFile } from '../../../src/graph/parse/solidity.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();

const VAULT = `pragma solidity ^0.8.0;
import "./Base.sol";
import {IERC20 as Token} from "./IERC20.sol";

library Lib {
    function add(uint a, uint b) internal pure returns (uint) {
        return a + b;
    }
}

contract Vault is Base {
    address public owner;
    event Ran(address indexed who, uint amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "no");
        _;
    }

    constructor(address o) {
        owner = o;
    }

    receive() external payable {}

    function run(uint256 x) public onlyOwner returns (bool) {
        uint y = Lib.add(x, 2);
        if (y > 10) { y = 0; }
        for (uint i = 0; i < 3; i++) { y += i; }
        emit Ran(msg.sender, y);
        return true;
    }

    function dyn(address target, bytes memory data) public {
        target.delegatecall(data);
    }

    function safe(address target) public {
        target.delegatecall("");
    }

    function inner(uint a) internal pure returns (uint) {
        return a * 2;
    }

    function outer(uint b) public pure returns (uint) {
        return inner(b);
    }
}
`;

const BROKEN = 'contract {';

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

let root = '';
let graph: Graph;
let tracer: Tracer;

async function index(): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-sol-'));
  fs.writeFileSync(path.join(root, 'Vault.sol'), VAULT);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Solidity extractor', () => {
  it('reads a contract and a library as classes with qualified method names', async () => {
    const parsed = await parseSolidityFile('Vault.sol', VAULT);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('sol');
    expect(parsed.classes.map((decl) => decl.name).sort()).toEqual(['Lib', 'Vault']);
    expect(parsed.classes.find((decl) => decl.name === 'Vault')?.bases).toEqual(['Base']);
    const run = parsed.functions.find((fn) => fn.qname === 'Vault.run');
    expect(run?.name).toBe('run');
    expect(run?.kind).toBe('method');
    expect(run?.className).toBe('Vault');
    expect(run?.params.map((param) => param.name)).toEqual(['x']);
    expect(run?.exported).toBe(true);
    const add = parsed.functions.find((fn) => fn.qname === 'Lib.add');
    expect(add?.kind).toBe('method');
    expect(add?.exported).toBe(false);
    expect(parsed.functions.find((fn) => fn.qname === 'Vault.inner')?.exported).toBe(false);
    expect(parsed.functions.find((fn) => fn.qname === 'Vault.constructor')?.kind).toBe('constructor');
    expect(parsed.functions.find((fn) => fn.qname === 'Vault.receive')?.exported).toBe(true);
  });

  it('records imports by file and a named import by its local alias', async () => {
    const parsed = await parseSolidityFile('Vault.sol', VAULT);
    expect(parsed.imports.find((entry) => entry.source === './Base.sol')?.names).toEqual([]);
    const named = parsed.imports.find((entry) => entry.source === './IERC20.sol');
    expect(named?.names).toEqual([{ imported: 'IERC20', local: 'Token' }]);
  });

  it('records a library call and an internal call with the value each was handed', async () => {
    const parsed = await parseSolidityFile('Vault.sol', VAULT);
    const library = parsed.calls.find((call) => call.calleeText === 'Lib.add');
    expect(library?.root).toBe('Lib');
    expect(library?.prop).toBe('add');
    expect(library?.dynamic).toBeUndefined();
    expect(library?.args[0]?.refs).toEqual([`Vault.sol:Vault.run:${lineIn(VAULT, 'function run(')}::x`]);
    const internal = parsed.calls.find((call) => call.calleeText === 'inner');
    expect(internal?.root).toBe('inner');
    expect(internal?.prop).toBeNull();
    expect(internal?.args[0]?.refs).toEqual([`Vault.sol:Vault.outer:${lineIn(VAULT, 'function outer(')}::b`]);
    const assign = parsed.assigns.find((entry) => entry.target === 'y');
    expect(assign?.value.calls).toEqual([library?.id]);
    expect(parsed.control.some((entry) => entry.kind === 'branch')).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'loop')).toBe(true);
  });

  it('records `delegatecall` as a code-injection sink, literal or not', async () => {
    const parsed = await parseSolidityFile('Vault.sol', VAULT);
    const sinks = parsed.sinks.filter((sink) => sink.text.endsWith('delegatecall'));
    expect(sinks).toHaveLength(2);
    const dynamic = sinks.find((sink) => sink.dynamic);
    expect(dynamic?.kind).toBe('code_injection');
    expect(dynamic?.cwe).toBe('CWE-95');
    expect(dynamic?.args.refs).toEqual([`Vault.sol:Vault.dyn:${lineIn(VAULT, 'function dyn(')}::data`]);
    const literal = sinks.find((sink) => !sink.dynamic);
    expect(literal?.args.refs).toEqual([]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseSolidityFile('Broken.sol', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts Solidity files as modelled', () => {
  it('files a `.sol` file under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path)).toContain('Vault.sol');
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Solidity in the graph', () => {
  it('proves a public function argument reaching `delegatecall`', async () => {
    await index();
    const result = tracer.trace({ file: 'Vault.sol', line: lineIn(VAULT, 'target.delegatecall(data)'), cwe: 'CWE-95' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('code_injection');
  });

  it('reports a literal `delegatecall` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'Vault.sol', line: lineIn(VAULT, 'target.delegatecall("")'), cwe: 'CWE-95' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
