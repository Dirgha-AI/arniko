import { spawn } from 'child_process';
import { failedForReportedErrors, failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import type { ScanResult, ScanFinding, ScanSeverity, ScanTarget } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

/**
 * Bandit configuration options.
 */
interface BanditConfig {
  binary?: string;
  timeoutMs?: number;
  severity?: ('low' | 'medium' | 'high')[];
  confidence?: ('low' | 'medium' | 'high')[];
  skipTests?: string[];
  includeTests?: string[];
  profile?: string;
}

/**
 * Bandit JSON output structure.
 */
interface BanditResult {
  /** Bandit's own CWE for the check. Present from 1.7.x onward. */
  issue_cwe?: { id: number; link: string };
  issue_severity: 'LOW' | 'MEDIUM' | 'HIGH';
  issue_confidence: 'LOW' | 'MEDIUM' | 'HIGH';
  issue_text: string;
  filename: string;
  line_number: number;
  column_number?: number;
  test_id: string;
  test_name: string;
  code: string;
  more_info: string;
}

interface BanditMetrics {
  loc: number;
  nosec: number;
  skipped_tests: number;
}

interface BanditOutput {
  errors: Array<{ filename: string; reason: string }>;
  results: BanditResult[];
  metrics: {
    [key: string]: BanditMetrics;
    _totals: BanditMetrics;
  };
}

/**
 * Bandit security scanner adapter for Python codebases.
 * Wraps the PyCQA Bandit CLI to perform static security analysis.
 * 
 * Production-ready implementation with:
 * - Comprehensive error handling and timeout management
 * - Proper severity and confidence level filtering
 * - Standardized finding output
 * - Metrics tracking
 */
export class BanditScanner {
  private config: BanditConfig;
  private readonly DEFAULT_TIMEOUT = 120000; // 2 minutes

  constructor(config: BanditConfig = {}) {
    this.config = {
      severity: ['low', 'medium', 'high'],
      confidence: ['low', 'medium', 'high'],
      ...config
    };
  }

  private get binary(): string {
    return this.config.binary ?? 'bandit';
  }

  /**
   * Parses a captured `bandit -f json` document into findings.
   * Exported for tests so the parser can be checked without the binary.
   */
  parseOutput(rawOutput: string): ScanFinding[] {
    return this.parseResults(JSON.parse(rawOutput) as BanditOutput);
  }

  /**
   * Executes a security scan against the provided Python codebase target.
   * 
   * @param {ScanTarget} target - The target to scan (must be type 'codebase')
   * @returns {Promise<ScanResult>} Promise resolving to standardized scan results
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const scanId = randomUUID();

    try {
      // Bandit scans Python source trees; the orchestrator sends `codebase`
      // for a repository scan.
      if (!['codebase', 'repository', 'repo'].includes(target.type)) {
        throw new Error(`Bandit only supports code targets, received: ${target.type}`);
      }

      const probe = await probeTool('bandit', this.binary, ['--version'], 10_000);
      const unavailable = probeUnavailable(
        'bandit',
        target,
        startedAt,
        probe,
        this.binary,
        ['--version'],
        'install with: pip install bandit'
      );
      if (unavailable) return unavailable;

      const targetPath = target.identifier;
      const run = await runTool(
        {
          tool: 'bandit',
          bin: this.binary,
          args: this.scanArguments(targetPath),
          signals: SIGNALS['bandit'],
          timeoutMs: this.config.timeoutMs ?? this.DEFAULT_TIMEOUT,
          env: scannerEnv(),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('bandit', target, startedAt, run.reason, [], run.failureKind);
      }
      const banditOutput = run.report;

      const findings = this.parseResults(banditOutput);

      // Bandit records a per-file failure in `errors` and carries on, so a tree it
      // could not read at all comes back as a report with no results and an error
      // for every file. Reporting that as "completed, nothing found" is the
      // false-clean this rule exists to prevent, and the tool's own sentence is
      // the reason a reader needs.
      const unread = failedForReportedErrors(
        'bandit',
        target,
        startedAt,
        banditOutput.errors.map((error) => ({
          file: error.filename ?? undefined,
          message: error.reason ?? 'no reason given',
        })),
        findings
      );
      if (unread) return unread;

      const completedAt = new Date();

      return {
        scanId,
        status: 'completed',
        tool: 'bandit',
        target,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          totalResults: banditOutput.results.length,
          totalErrors: banditOutput.errors.length,
          linesOfCode: banditOutput.metrics._totals?.loc,
          nosecCount: banditOutput.metrics._totals?.nosec,
          skippedTests: banditOutput.metrics._totals?.skipped_tests,
          severityFilter: this.config.severity,
          confidenceFilter: this.config.confidence,
        }
      };
    } catch (error) {
      const completedAt = new Date();
      const errorMessage = error instanceof Error ? error.message : String(error);
      
      return {
        scanId,
        status: 'failed',
        tool: 'bandit',
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        error: errorMessage,
      };
    }
  }

  /**
   * Verifies that the Bandit CLI is installed and accessible.
   * 
   * @returns {Promise<boolean>} True if Bandit is installed
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('bandit', this.binary, ['--version'], 10_000)).kind === 'ok';
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(targetPath: string): string[] {
    const args: string[] = [
      // `-q` is bandit's own switch for progress output. Its progress and log
      // lines can land on stdout — a rich console on a terminal, or a build that
      // writes there — and a document with a progress bar in front of it is not
      // JSON, so the scan would come back with an unparseable report instead of
      // the findings it had already computed.
      '-q',
      '-r', // Recursive
      targetPath,
      '-f', 'json', // JSON format
    ];

    // Configure severity level filtering
    if (this.config.severity && this.config.severity.length > 0) {
      const severityMap: Record<string, string> = {
        low: 'low',
        medium: 'medium',
        high: 'high',
      };
      // Bandit's threshold is a floor, so the lowest requested level wins:
      // selecting the highest would drop everything below it before the adapter
      // ever saw the report.
      const levels = ['low', 'medium', 'high'];
      let minLevel: string | null = null;
      for (const level of levels) {
        if (this.config.severity!.includes(level as never)) {
          minLevel = severityMap[level] ?? null;
          break;
        }
      }
      // `critical` is not a bandit level; a caller asking only for it gets high.
      if (!minLevel && this.config.severity!.some((value) => String(value) === 'critical')) {
        minLevel = 'high';
      }
      if (minLevel) {
        args.push('--severity-level', minLevel);
      }
    }

    // Configure confidence level filtering
    if (this.config.confidence && this.config.confidence.length > 0) {
      const confidenceMap: Record<string, string> = { low: 'low', medium: 'medium', high: 'high' };
      const levels = ['low', 'medium', 'high'];
      let minConfidence: string | null = null;
      for (const level of levels) {
        if (this.config.confidence!.includes(level as never)) {
          minConfidence = confidenceMap[level] ?? null;
          break;
        }
      }
      if (minConfidence) {
        args.push('--confidence-level', minConfidence);
      }
    }

    if (this.config.skipTests && this.config.skipTests.length > 0) {
      args.push('-s', this.config.skipTests.join(',')); // --skip
    }
    if (this.config.includeTests && this.config.includeTests.length > 0) {
      args.push('-t', this.config.includeTests.join(',')); // --tests
    }
    if (this.config.profile) {
      args.push('-p', this.config.profile); // --profile
    }

    return args;
  }

  /**
   * The report document, or a thrown error: bandit always writes `results` and
   * `errors` arrays, and a document without them is not its report.
   */
  private readDocument(rawOutput: string): BanditOutput {
    const parsed = JSON.parse(rawOutput) as BanditOutput;
    if (!Array.isArray(parsed?.results) || !Array.isArray(parsed?.errors)) {
      throw new Error('bandit report has no `results` and `errors` arrays');
    }
    return parsed;
  }

  /**
   * Parses Bandit JSON output into standardized ScanFinding objects.
   * 
   * @param {BanditOutput} output - Parsed Bandit JSON output
   * @returns {ScanFinding[]} Array of standardized findings
   */
  private parseResults(output: BanditOutput): ScanFinding[] {
    if (!output.results || !Array.isArray(output.results)) {
      return [];
    }

    return output.results.map((result) => {
      // Map test ID to CWE where applicable
      // Bandit states the CWE itself, and its statement wins over any table:
      // a duplicate table drifts, and this one did (B609 called OS command
      // injection where bandit publishes CWE-155).
      const cwe = result.issue_cwe?.id ? `CWE-${result.issue_cwe.id}` : this.mapTestToCWE(result.test_id);
      
      return {
        id: `${result.test_id}-${randomUUID()}`,
        tool: 'bandit',
        // The scanner's own rule id, at the top level where every adapter puts
        // it and where a caller reads it.
        ruleId: result.test_id,
        severity: this.mapSeverity(result.issue_severity),
        title: `${result.test_name} (${result.test_id})`,
        description: result.issue_text,
        remediation: this.getRemediation(result.test_id),
        evidence: result.code,
        location: {
          file: result.filename,
          line: result.line_number,
          column: result.column_number,
        },
        cwe,
        owasp: this.mapTestToOWASP(result.test_id),
        metadata: {
          testId: result.test_id,
          testName: result.test_name,
          confidence: result.issue_confidence,
          moreInfo: result.more_info,
          code: result.code,
        }
      };
    });
  }

  /**
   * Maps Bandit severity levels to standardized ScanSeverity.
   */
  private mapSeverity(severity: string): ScanSeverity {
    const normalized = severity.toUpperCase();
    switch (normalized) {
      case 'HIGH':
        return 'high';
      case 'MEDIUM':
        return 'medium';
      case 'LOW':
        return 'low';
      default:
        return 'info';
    }
  }

  /**
   * Maps Bandit test IDs to the CWE bandit itself publishes for them.
   *
   * Every entry here is read from bandit's own source: the blacklist entries in
   * `bandit/blacklists/calls.py` carry a `cwe` field and the docstrings in
   * `bandit/plugins/*.py` carry a `CWE:` line. A test id bandit publishes no
   * CWE for returns
   * undefined rather than a plausible one: a guessed weakness class is worse
   * than an absent one, because every consumer downstream classifies on it.
   */
  private mapTestToCWE(testId: string): string | undefined {
    const cweMap: Record<string, string> = {
      'B101': 'CWE-703',  // assert_used
      'B102': 'CWE-78',   // exec_used
      'B103': 'CWE-732',  // set_bad_file_permissions
      'B104': 'CWE-605',  // hardcoded_bind_all_interfaces
      'B105': 'CWE-259',  // hardcoded_password_string
      'B106': 'CWE-259',  // hardcoded_password_funcarg
      'B107': 'CWE-259',  // hardcoded_password_default
      'B108': 'CWE-377',  // hardcoded_tmp_directory
      'B110': 'CWE-703',  // try_except_pass
      'B112': 'CWE-703',  // try_except_continue
      'B113': 'CWE-400',  // request_without_timeout
      'B201': 'CWE-94',   // flask_debug_true
      'B202': 'CWE-22',   // tarfile_unsafe_members
      'B301': 'CWE-502',  // pickle
      'B302': 'CWE-502',  // marshal
      'B303': 'CWE-327',  // md5
      'B304': 'CWE-327',  // ciphers
      'B305': 'CWE-327',  // cipher_modes
      'B306': 'CWE-377',  // mktemp_q
      'B307': 'CWE-78',   // eval
      'B308': 'CWE-79',   // mark_safe
      'B310': 'CWE-22',   // urllib_urlopen
      'B311': 'CWE-330',  // random
      'B312': 'CWE-319',  // telnetlib
      'B313': 'CWE-20',   // xml_bad_cElementTree
      'B314': 'CWE-20',   // xml_bad_ElementTree
      'B315': 'CWE-20',   // xml_bad_expatreader
      'B316': 'CWE-20',   // xml_bad_expatbuilder
      'B317': 'CWE-20',   // xml_bad_sax
      'B318': 'CWE-20',   // xml_bad_minidom
      'B319': 'CWE-20',   // xml_bad_pulldom
      'B321': 'CWE-319',  // ftplib
      'B323': 'CWE-295',  // unverified_context
      'B324': 'CWE-327',  // hashlib_new_insecure_functions
      'B401': 'CWE-319',  // import_telnetlib
      'B402': 'CWE-319',  // import_ftplib
      'B403': 'CWE-502',  // import_pickle
      'B404': 'CWE-78',   // import_subprocess
      'B405': 'CWE-20',   // import_xml_etree
      'B406': 'CWE-20',   // import_xml_sax
      'B407': 'CWE-20',   // import_xml_expat
      'B408': 'CWE-20',   // import_xml_minidom
      'B409': 'CWE-20',   // import_xml_pulldom
      'B411': 'CWE-20',   // import_xmlrpclib
      'B412': 'CWE-284',  // import_httpoxy
      'B413': 'CWE-327',  // import_pycrypto
      'B415': 'CWE-319',  // import_pyghmi
      'B501': 'CWE-295',  // request_with_no_cert_validation
      'B502': 'CWE-327',  // ssl_with_bad_version
      'B503': 'CWE-327',  // ssl_with_bad_defaults
      'B504': 'CWE-327',  // ssl_with_no_version
      'B505': 'CWE-326',  // weak_cryptographic_key
      'B506': 'CWE-20',   // yaml_load
      'B507': 'CWE-295',  // ssh_no_host_key_verification
      'B508': 'CWE-319',  // snmp_insecure_version
      'B509': 'CWE-319',  // snmp_weak_cryptography
      'B601': 'CWE-78',   // paramiko_calls
      'B602': 'CWE-78',   // subprocess_popen_with_shell_equals_true
      'B603': 'CWE-78',   // subprocess_without_shell_equals_true
      'B604': 'CWE-78',   // any_other_function_with_shell_equals_true
      'B605': 'CWE-78',   // start_process_with_a_shell
      'B606': 'CWE-78',   // start_process_with_no_shell
      'B607': 'CWE-78',   // start_process_with_partial_path
      'B608': 'CWE-89',   // hardcoded_sql_expressions
      'B609': 'CWE-155',  // linux_commands_wildcard_injection
      'B610': 'CWE-89',   // django_extra_used
      'B611': 'CWE-89',   // django_rawsql_used
      'B612': 'CWE-94',   // logging_config_insecure_listen
      'B613': 'CWE-838',  // trojan_source
      'B614': 'CWE-502',  // pytorch_load
      'B615': 'CWE-494',  // hugging_face_unsafe_download
      'B701': 'CWE-94',   // jinja2_autoescape_false
      'B702': 'CWE-80',   // use_of_mako_templates
      'B703': 'CWE-80',   // django_mark_safe
      'B704': 'CWE-79',   // markupsafe_markup_xss
    };

    return cweMap[testId];
  }

  /**
   * Maps Bandit test IDs to OWASP Top 10 categories.
   */
  private mapTestToOWASP(testId: string): string | undefined {
    const owaspMap: Record<string, string> = {
      'B608': 'A03:2021 – Injection',
      'B609': 'A03:2021 – Injection',
      'B610': 'A03:2021 – Injection',
      'B611': 'A03:2021 – Injection',
      'B612': 'A03:2021 – Injection',
      'B105': 'A07:2021 – Identification and Authentication Failures',
      'B106': 'A07:2021 – Identification and Authentication Failures',
      'B107': 'A07:2021 – Identification and Authentication Failures',
      'B703': 'A03:2021 – Injection',
      'B701': 'A03:2021 – Injection',
      'B702': 'A03:2021 – Injection',
      'B102': 'A04:2021 – Insecure Design',
      'B307': 'A03:2021 – Injection',
      'B602': 'A03:2021 – Injection',
      'B603': 'A03:2021 – Injection',
      'B604': 'A03:2021 – Injection',
      'B605': 'A03:2021 – Injection',
      'B606': 'A03:2021 – Injection',
      'B310': 'A01:2021 – Broken Access Control',
      'B301': 'A08:2021 – Software and Data Integrity Failures',
      'B501': 'A02:2021 – Cryptographic Failures',
      'B502': 'A02:2021 – Cryptographic Failures',
      'B503': 'A02:2021 – Cryptographic Failures',
      'B504': 'A02:2021 – Cryptographic Failures',
      'B505': 'A02:2021 – Cryptographic Failures',
    };
    
    return owaspMap[testId];
  }

  /**
   * Provides remediation guidance for specific test IDs.
   */
  private getRemediation(testId: string): string | undefined {
    const remediationMap: Record<string, string> = {
      'B102': 'Avoid using exec(). Use safer alternatives like ast.literal_eval() for evaluating expressions.',
      'B105': 'Remove hardcoded passwords. Use environment variables or a secure secrets manager.',
      'B106': 'Remove hardcoded passwords from function arguments. Use secure configuration.',
      'B107': 'Remove hardcoded passwords from default arguments. Use environment variables.',
      'B110': 'Do not use bare except/pass. Catch specific exceptions and handle them appropriately.',
      'B112': 'Do not use bare except/continue. Catch specific exceptions and handle them appropriately.',
      'B301': 'Avoid pickle for serialization. Use json or safer alternatives like marshmallow.',
      'B307': 'Avoid eval(). Use ast.literal_eval() for safe expression evaluation or refactor logic.',
      'B310': 'Validate and sanitize URLs. Use allowlists for acceptable schemes and domains.',
      'B608': 'Use parameterized queries or ORM instead of string formatting for SQL.',
      'B609': 'Sanitize command arguments. Avoid shell=True when possible.',
      'B701': 'Always set autoescape=True in Jinja2 environments.',
      'B501': 'Enable certificate verification in HTTP requests. Never set verify=False in production.',
    };
    
    return remediationMap[testId] || `Review Bandit documentation for test ${testId} at https://bandit.readthedocs.io/`;
  }

}

/**
 * Factory function to create a BanditScanner instance.
 * 
 * @param {BanditConfig} config - Configuration for the Bandit scanner
 * @returns {BanditScanner} Configured BanditScanner instance
 */
export function createBanditScanner(config: BanditConfig = {}): BanditScanner {
  return new BanditScanner(config);
}