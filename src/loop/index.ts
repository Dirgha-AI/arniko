/**
 * Public surface of the loop.
 *
 * A loop is arithmetic over contract documents: pair the findings, classify what
 * moved, compute the KPI tree from the movement and the census, and derive the
 * tasks the movement implies. Nothing here runs a scanner or writes a file.
 */

export { censusOf, documentDigest, scannersLost, judgesLost } from './census.js';
export type { DocumentCensus, ScannerCensus } from './census.js';
export { countsForKpi, pairFindings } from './identity.js';
export type { FindingPair, Identity } from './identity.js';
export { DETERMINATION, REACH, isAnalysed, stateFacts } from './states.js';
export type { StateFacts } from './states.js';
export { KIND_ORDER, PROGRESS_KINDS, classifyPair, transitionsOf } from './transitions.js';
export type { LoopTransition, MonitoredScanner, TransitionContext, TransitionKind, TransitionMovement } from './transitions.js';
export { classCensus, comparability, loopKpis, median, timeToNarrow } from './kpi.js';
export type { ClassRow, Kpi } from './kpi.js';
export { deriveTasks } from './tasks.js';
export type { LoopTask, TaskKind } from './tasks.js';
export { appendJournal, entryHash, journalPath, readJournal, verifyJournal } from './journal.js';
export type { JournalDocument, JournalVerification, LoopJournalEntry } from './journal.js';
export { LOOP_SCHEMA, buildLoopReport, renderLoopReport } from './report.js';
export type { LoopBoundary, LoopReport, LoopReportInput, LoopSide } from './report.js';
