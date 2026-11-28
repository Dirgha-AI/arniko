import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

/**
 * The site is built from the repository and describes what the code in this
 * repository does. Two settings carry that promise: every broken link fails the
 * build, and the sitemap is generated from the page list rather than written by
 * hand.
 *
 * Nothing is served at `url` today. It is the address GitHub Pages gives a
 * project published from `Dirgha-AI/arniko`, which is where this build would go.
 * The status page says so plainly.
 */
const config: Config = {
  title: 'Arniko',
  tagline: 'A security scanner that records what it did, and what it did not do.',
  favicon: 'img/favicon.svg',

  url: 'https://dirgha-ai.github.io',
  baseUrl: '/arniko/',

  organizationName: 'Dirgha-AI',
  projectName: 'arniko',
  trailingSlash: false,

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: 'throw',
    },
  },

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  presets: [
    [
      'classic',
      {
        docs: {
          // The documentation is the whole site. There is no separate marketing
          // page to fall out of step with the pages behind it.
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
          editUrl: 'https://github.com/Dirgha-AI/arniko/tree/main/website/',
          breadcrumbs: true,
          showLastUpdateAuthor: false,
          showLastUpdateTime: false,
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
        sitemap: {
          changefreq: 'weekly',
          priority: 0.5,
          ignorePatterns: ['/tags/**'],
          filename: 'sitemap.xml',
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      defaultMode: 'light',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'Arniko',
      items: [
        {type: 'docSidebar', sidebarId: 'docs', position: 'left', label: 'Documentation'},
        {
          href: 'https://github.com/Dirgha-AI/arniko',
          label: 'Repository',
          position: 'right',
        },
      ],
    },
    footer: {
      style: 'light',
      links: [
        {
          title: 'Documentation',
          items: [
            {label: 'Overview', to: '/'},
            {label: 'Quickstart', to: '/quickstart'},
            {label: 'Findings contract', to: '/reference/findings-contract'},
            {label: 'Coverage', to: '/reference/coverage'},
          ],
        },
        {
          title: 'Project',
          items: [
            {label: 'Repository', href: 'https://github.com/Dirgha-AI/arniko'},
            {label: 'What is not included', to: '/project/limits'},
            {label: 'Contributing', to: '/project/contributing'},
          ],
        },
      ],
      copyright: `Copyright Salik Shah | Dirgha AI. Licensed Apache-2.0 OR MPL-2.0.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['bash', 'json', 'yaml', 'diff'],
    },
    tableOfContents: {
      minHeadingLevel: 2,
      maxHeadingLevel: 4,
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
