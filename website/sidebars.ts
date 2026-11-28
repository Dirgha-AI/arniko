import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

/**
 * The sidebar follows the order a reader needs: get a scan running, then learn
 * what the output means, then find the exact rule or field.
 */
const sidebars: SidebarsConfig = {
  docs: [
    'index',
    'quickstart',
    {
      type: 'category',
      label: 'Concepts',
      collapsed: false,
      items: [
        'concepts/scan-lifecycle',
        'concepts/finding-states',
        'concepts/reachability',
        'concepts/proof',
        'concepts/risk-and-sla',
      ],
    },
    {
      type: 'category',
      label: 'Reference',
      collapsed: false,
      items: [
        'reference/findings-contract',
        'reference/coverage',
        'reference/adapters',
        'reference/cli',
        'reference/configuration',
        'reference/mcp',
        'reference/http-api',
      ],
    },
    {
      type: 'category',
      label: 'Operations',
      collapsed: false,
      items: ['operations/deployment', 'operations/identity', 'operations/observability', 'operations/kubernetes'],
    },
    {
      type: 'category',
      label: 'Project',
      collapsed: false,
      items: ['project/limits', 'project/contributing', 'project/status'],
    },
  ],
};

export default sidebars;
