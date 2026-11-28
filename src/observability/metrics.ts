/**
 * A Prometheus metrics registry with bounded cardinality.
 *
 * The scrape format is plain text (`# TYPE`, one line per series) because that
 * is what a Prometheus server reads, with no client library or scrape-time
 * allocation.
 *
 * Cardinality is bounded on purpose. A metric labelled by scan id or target
 * path would grow one series per scan forever, which is how a metrics endpoint
 * becomes the reason a process runs out of memory. Each metric declares a
 * fixed label set — route patterns and scanner names come from the code, not
 * from the request — and any combination beyond `MAX_SERIES` collapses into a
 * single `other` series instead of creating new ones.
 */

export type LabelValue = string | number | boolean;
export type Labels = Record<string, LabelValue>;

/** Series allowed per metric name. Past this, combinations fold into `other`. */
export const MAX_SERIES = 64;

export const DEFAULT_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30];

const METRIC_NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

function escapeLabelValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function renderLabels(names: string[], values: LabelValue[]): string {
  if (names.length === 0) return '';
  const parts = names.map((name, index) => `${name}="${escapeLabelValue(String(values[index]))}"`);
  return `{${parts.join(',')}}`;
}

/** Formats a number the way Prometheus expects: no exponent for ordinary sizes. */
function formatValue(value: number): string {
  if (Number.isNaN(value)) return 'NaN';
  if (value === Infinity) return '+Inf';
  if (value === -Infinity) return '-Inf';
  if (Number.isInteger(value)) return String(value);
  return String(Number(value.toPrecision(12)));
}

interface Series {
  values: LabelValue[];
  /** Current value for a counter or gauge; ignored for a histogram. */
  value: number;
  /** Cumulative bucket counts, one per bucket boundary. */
  bucketCounts?: number[];
  sum?: number;
  count?: number;
}

abstract class Metric {
  readonly series = new Map<string, Series>();

  constructor(
    readonly name: string,
    readonly help: string,
    readonly labelNames: string[],
    readonly type: 'counter' | 'gauge' | 'histogram'
  ) {
    if (!METRIC_NAME.test(name)) throw new Error(`invalid metric name: ${name}`);
    for (const label of labelNames) {
      if (!LABEL_NAME.test(label)) throw new Error(`invalid label name on ${name}: ${label}`);
      if (label === 'le') throw new Error(`'le' is reserved in ${name}`);
    }
  }

  /** The series for `labels`, creating it unless the metric is at its cap. */
  protected seriesFor(labels: Labels): Series {
    const values = this.labelNames.map((name) => labels[name] ?? '');
    const key = values.map(String).join('\u0000');
    const existing = this.series.get(key);
    if (existing) return existing;

    if (this.series.size >= MAX_SERIES) {
      return this.overflowSeries();
    }

    const fresh = this.newSeries(values);
    this.series.set(key, fresh);
    return fresh;
  }

  /** The single series every over-cap combination shares. */
  private overflowSeries(): Series {
    const key = '\u0000other';
    const existing = this.series.get(key);
    if (existing) return existing;
    const values = this.labelNames.map(() => 'other');
    const fresh = this.newSeries(values);
    this.series.set(key, fresh);
    return fresh;
  }

  protected abstract newSeries(values: LabelValue[]): Series;

  abstract render(): string[];

  protected header(): string[] {
    return [`# HELP ${this.name} ${this.help.replace(/\n/g, ' ')}`, `# TYPE ${this.name} ${this.type}`];
  }
}

export class Counter extends Metric {
  constructor(name: string, help: string, labelNames: string[] = []) {
    super(name, help, labelNames, 'counter');
  }

  protected newSeries(values: LabelValue[]): Series {
    return { values, value: 0 };
  }

  /** Adds `amount` (default 1). A counter never decreases. */
  inc(labels: Labels = {}, amount = 1): void {
    if (amount < 0) throw new Error(`${this.name} is a counter and cannot decrease`);
    this.seriesFor(labels).value += amount;
  }

  render(): string[] {
    const lines = this.header();
    for (const series of this.series.values()) {
      lines.push(`${this.name}${renderLabels(this.labelNames, series.values)} ${formatValue(series.value)}`);
    }
    return lines;
  }
}

export class Gauge extends Metric {
  constructor(name: string, help: string, labelNames: string[] = []) {
    super(name, help, labelNames, 'gauge');
  }

  protected newSeries(values: LabelValue[]): Series {
    return { values, value: 0 };
  }

  set(labels: Labels, value: number): void {
    this.seriesFor(labels).value = value;
  }

  inc(labels: Labels = {}, amount = 1): void {
    this.seriesFor(labels).value += amount;
  }

  dec(labels: Labels = {}, amount = 1): void {
    this.seriesFor(labels).value -= amount;
  }

  render(): string[] {
    const lines = this.header();
    for (const series of this.series.values()) {
      lines.push(`${this.name}${renderLabels(this.labelNames, series.values)} ${formatValue(series.value)}`);
    }
    return lines;
  }
}

export class Histogram extends Metric {
  constructor(
    name: string,
    help: string,
    labelNames: string[] = [],
    readonly buckets: number[] = DEFAULT_BUCKETS
  ) {
    super(name, help, labelNames, 'histogram');
    this.buckets = [...buckets].sort((a, b) => a - b);
  }

  protected newSeries(values: LabelValue[]): Series {
    return {
      values,
      value: 0,
      bucketCounts: this.buckets.map(() => 0),
      sum: 0,
      count: 0,
    };
  }

  /** Records one observation in seconds. Negative input is clamped at zero. */
  observe(labels: Labels, seconds: number): void {
    const series = this.seriesFor(labels);
    const value = Number.isFinite(seconds) && seconds > 0 ? seconds : 0;
    series.count = (series.count ?? 0) + 1;
    series.sum = (series.sum ?? 0) + value;
    for (let i = 0; i < this.buckets.length; i += 1) {
      if (value <= this.buckets[i]!) {
        series.bucketCounts![i] = (series.bucketCounts![i] ?? 0) + 1;
      }
    }
  }

  render(): string[] {
    const lines = this.header();
    for (const series of this.series.values()) {
      const base = renderLabels(this.labelNames, series.values);
      const open = base === '' ? '{' : `${base.slice(0, -1)},`;
      for (let i = 0; i < this.buckets.length; i += 1) {
        lines.push(
          `${this.name}_bucket${open}le="${formatValue(this.buckets[i]!)}"} ${formatValue(series.bucketCounts![i] ?? 0)}`
        );
      }
      lines.push(`${this.name}_bucket${open}le="+Inf"} ${formatValue(series.count ?? 0)}`);
      lines.push(`${this.name}_sum${base} ${formatValue(series.sum ?? 0)}`);
      lines.push(`${this.name}_count${base} ${formatValue(series.count ?? 0)}`);
    }
    return lines;
  }
}

export class MetricsRegistry {
  private readonly metrics = new Map<string, Metric>();

  private register<T extends Metric>(metric: T): T {
    const existing = this.metrics.get(metric.name);
    if (existing && existing !== metric) {
      throw new Error(`metric ${metric.name} is already registered`);
    }
    this.metrics.set(metric.name, metric);
    return metric;
  }

  counter(name: string, help: string, labelNames: string[] = []): Counter {
    return this.register(new Counter(name, help, labelNames));
  }

  gauge(name: string, help: string, labelNames: string[] = []): Gauge {
    return this.register(new Gauge(name, help, labelNames));
  }

  histogram(name: string, help: string, labelNames: string[] = [], buckets?: number[]): Histogram {
    return this.register(new Histogram(name, help, labelNames, buckets));
  }

  /** The whole registry in Prometheus text exposition format. */
  render(): string {
    const blocks: string[] = [];
    for (const metric of this.metrics.values()) {
      const lines = metric.render();
      if (lines.length > 0) blocks.push(lines.join('\n'));
    }
    return `${blocks.join('\n\n')}\n`;
  }

  /** Drops every series while keeping the declared metrics. Used by tests. */
  reset(): void {
    for (const metric of this.metrics.values()) metric.series.clear();
  }
}
