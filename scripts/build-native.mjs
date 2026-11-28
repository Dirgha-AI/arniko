/**
 * Builds the native CSAF 2.0 VEX addon (`crates/arniko-vex-node`) for the host platform and
 * drops it in `native/`, where `src/vex/native.ts` loads it from.
 *
 * A missing Rust toolchain is a skip, not a failure: the TypeScript product runs without the
 * engine and the VEX API answers with a typed error that says what to build. That keeps
 * `pnpm build` working on machines and images that cannot compile Rust (the Docker build stage
 * is Alpine with no toolchain) while still producing the addon wherever cargo exists.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const CRATE = 'arniko-vex-node';
const LIB_NAME = 'arniko_vex_node';

// rustc target triple -> the `platformArchABI` suffix napi-rs names addons with.
const PLATFORM_BY_TRIPLE = {
  'x86_64-unknown-linux-gnu': 'linux-x64-gnu',
  'aarch64-unknown-linux-gnu': 'linux-arm64-gnu',
  'x86_64-unknown-linux-musl': 'linux-x64-musl',
  'aarch64-unknown-linux-musl': 'linux-arm64-musl',
  'armv7-unknown-linux-gnueabihf': 'linux-arm-gnueabihf',
  'x86_64-apple-darwin': 'darwin-x64',
  'aarch64-apple-darwin': 'darwin-arm64',
  'x86_64-pc-windows-msvc': 'win32-x64-msvc',
  'aarch64-pc-windows-msvc': 'win32-arm64-msvc',
  'i686-pc-windows-msvc': 'win32-ia32-msvc',
  'x86_64-unknown-freebsd': 'freebsd-x64',
};

function skip(reason) {
  console.log(`arniko: not building the native VEX engine (${reason})`);
  console.log('arniko: the VEX API stays available and reports the engine as unbuilt; run `pnpm build:native` where cargo exists');
  process.exit(0);
}

function hostTriple() {
  const out = execFileSync('rustc', ['-vV'], { encoding: 'utf8' });
  const match = out.match(/^host: (\S+)$/m);
  if (!match) skip('rustc did not report a host triple');
  return match[1];
}

function artifactPath(triple) {
  const fileName = triple.includes('windows')
    ? `${LIB_NAME}.dll`
    : triple.includes('darwin')
      ? `lib${LIB_NAME}.dylib`
      : `lib${LIB_NAME}.so`;
  return join(root, 'target', 'release', fileName);
}

if (process.env.ARNIKO_SKIP_NATIVE_BUILD === '1') skip('ARNIKO_SKIP_NATIVE_BUILD=1');

try {
  execFileSync('cargo', ['--version'], { stdio: 'ignore' });
} catch {
  skip('cargo is not on PATH');
}

const triple = hostTriple();
const platform = PLATFORM_BY_TRIPLE[triple];
if (!platform) skip(`no napi platform name for the host triple ${triple}`);

console.log(`arniko: building the native VEX engine for ${platform}`);
execFileSync('cargo', ['build', '--release', '-p', CRATE], {
  cwd: root,
  stdio: 'inherit',
});

const built = artifactPath(triple);
if (!existsSync(built)) skip(`cargo produced no ${built}`);

const outDir = join(root, 'native');
const out = join(outDir, `arniko-vex.${platform}.node`);
mkdirSync(outDir, { recursive: true });
copyFileSync(built, out);
const { size } = statSync(out);
console.log(`arniko: native VEX engine at native/arniko-vex.${platform}.node (${Math.round(size / 1024)} KiB)`);
