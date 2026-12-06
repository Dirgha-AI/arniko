/**
 * The `/ui` surface is branded, air-gapped and says how to sign in.
 *
 * Three defects this file exists to catch, each a shipped regression class:
 *
 * 1. A dashboard that needs a second origin to look like itself cannot run in
 *    an air-gapped install. The page must carry every style and font rule in its
 *    one `<style>` block.
 * 2. A palette that is not the suite palette is a second brand. The warm
 *    parchment tokens are asserted verbatim, and every text pair is measured.
 * 3. A development server accepts a token that the page never names. When the
 *    authenticator is in `development-key` mode the sign-in screen says where
 *    the token is printed, and never prints the token itself.
 */

import { describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { createUiRoutes } from '../../src/api/ui.js';
import { Authenticator } from '../../src/auth/authenticator.js';
import type { ApiEnv } from '../../src/auth/types.js';

const PALETTE = {
  '--paper': '#f4efe4',
  '--paper-warm': '#ebe3d4',
  '--ink': '#191612',
  '--ink-soft': '#433c34',
  '--accent': '#963d2b',
  '--hairline': '#d8cdbc',
} as const;

/** An app whose authenticator resolves into the given mode. */
function appWith(authenticator: Authenticator): Hono<ApiEnv> {
  const routes = createUiRoutes({
    orchestrator: {} as never,
    authenticator,
    audit: { record: vi.fn(async () => undefined) } as never,
  });
  const app = new Hono<ApiEnv>();
  app.route('/', routes);
  return app;
}

async function signInPage(app: Hono<ApiEnv>): Promise<string> {
  const response = await app.request('/ui');
  expect(response.status).toBe(200);
  return response.text();
}

/** A key in the environment allowlist means dev mode is off. */
async function configuredAuthenticator(): Promise<Authenticator> {
  const authenticator = new Authenticator(null, {
    production: false,
    envApiKeys: ['arniko-ui-brand-test-key-0123456789'],
  });
  await authenticator.start();
  return authenticator;
}

/** No key configured at all means the documented development token. */
async function developmentAuthenticator(): Promise<Authenticator> {
  const authenticator = new Authenticator(null, { production: false });
  await authenticator.start();
  return authenticator;
}

function styleBlock(html: string): string {
  const match = /<style>([\s\S]*?)<\/style>/.exec(html);
  expect(match, 'the page has no inline <style> block').not.toBeNull();
  return match?.[1] ?? '';
}

function cssVariables(css: string): Map<string, string> {
  const variables = new Map<string, string>();
  for (const match of css.matchAll(/--([a-z-]+):\s*(#[0-9a-fA-F]{6})\b/g)) {
    variables.set(`--${match[1]}`, match[2]!.toLowerCase());
  }
  return variables;
}

function channel(pair: string): number {
  const value = Number.parseInt(pair, 16) / 255;
  return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const value = hex.replace('#', '');
  return (
    0.2126 * channel(value.slice(0, 2)) +
    0.7152 * channel(value.slice(2, 4)) +
    0.0722 * channel(value.slice(4, 6))
  );
}

function contrast(left: string, right: string): number {
  const a = luminance(left);
  const b = luminance(right);
  const lighter = Math.max(a, b);
  const darker = Math.min(a, b);
  return (lighter + 0.05) / (darker + 0.05);
}

describe('the sign-in page carries the suite look in one file', () => {
  it('names the warm-parchment palette as CSS variables', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    const style = styleBlock(html);
    for (const [name, value] of Object.entries(PALETTE)) {
      expect(style, `${name} is not the suite palette`).toMatch(
        new RegExp(`${name}:\\s*${value}\\b`)
      );
    }
  });

  it('makes no request to another origin', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    expect(html).not.toMatch(/<link\b/i);
    expect(html).not.toMatch(/@import/i);
    expect(html).not.toMatch(/https?:\/\//i);
    expect(html).not.toMatch(/fonts\.(googleapis|gstatic)/i);
    expect(html).not.toMatch(/<script\b/i);
  });

  it('gives every focusable control a visible focus ring', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    const style = styleBlock(html);
    const rule = /:focus-visible\s*\{([^}]+)\}/.exec(style)?.[1] ?? '';
    expect(rule).toMatch(/outline:\s*2px\s+solid\s+var\(--accent\)/);
    expect(rule).toMatch(/outline-offset:\s*2px/);
  });

  it('measures every text pair at 4.5:1 or better', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    const style = styleBlock(html);
    const variables = cssVariables(style);
    const textPairs: Array<[string, string]> = [
      ['--ink', '--paper'],
      ['--ink-soft', '--paper'],
      ['--accent', '--paper'],
      ['--ink', '--paper-warm'],
      ['--ink-soft', '--paper-warm'],
      ['--accent', '--paper-warm'],
      ['--ok-ink', '--ok-bg'],
      ['--warn-ink', '--warn-bg'],
      ['--bad-ink', '--bad-bg'],
      ['--muted-ink', '--muted-bg'],
      ['--info-ink', '--info-bg'],
    ];
    for (const [foreground, background] of textPairs) {
      const ink = variables.get(foreground);
      const paper = variables.get(background);
      expect(ink, `${foreground} is not defined`).toBeDefined();
      expect(paper, `${background} is not defined`).toBeDefined();
      const ratio = contrast(ink!, paper!);
      expect(ratio, `${foreground} on ${background} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('measures the button, field border and focus ring at 3:1 or better', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    const style = styleBlock(html);
    const variables = cssVariables(style);
    const accent = variables.get('--accent')!;
    const paper = variables.get('--paper')!;
    const strong = variables.get('--hairline-strong')!;
    expect(contrast('#ffffff', accent), 'white on the accent button').toBeGreaterThanOrEqual(4.5);
    expect(contrast(strong, paper), 'the form field border').toBeGreaterThanOrEqual(3);
    expect(contrast(accent, paper), 'the focus ring').toBeGreaterThanOrEqual(3);
  });
});

describe('the sign-in page explains how to sign in', () => {
  it('asks for the key the dashboard reads with', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    expect(html).toContain('Sign in to the Arniko dashboard');
    expect(html).toContain('API key');
    expect(html).toContain('Paste the key once');
    expect(html).toContain('Sign in</button>');
  });

  it('names where the development token is printed, without printing it', async () => {
    const html = await signInPage(appWith(await developmentAuthenticator()));
    expect(html).toContain('Development mode.');
    expect(html).toContain('printed in its startup log');
    expect(html).not.toContain('arniko-dev-insecure-token');
  });

  it('shows no development hint when a key is configured', async () => {
    const html = await signInPage(appWith(await configuredAuthenticator()));
    expect(html).not.toContain('Development mode.');
    expect(html).not.toContain('startup log');
  });
});
