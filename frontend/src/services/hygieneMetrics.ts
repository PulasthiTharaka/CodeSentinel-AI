import type { HygieneReport } from '../types';

/** One list of names and values, shared by the page and Excel. */
export const hygieneMetrics = (m: HygieneReport['metrics']): [string, string | number][] => [
  ['Code files', m.codeFiles], ['Lines of code', m.codeLines], ['Longest file', m.longestFile ? `${m.longestFile} (${m.longestFileLines} lines)` : 'None'],
  ['Files over 500 lines', m.oversizedFiles], ['Deeply nested files', m.deeplyNestedFiles], ['Copied blocks', m.duplicateBlocks],
  ...(m.anyTypes === undefined ? [] : [['Uses of the any type', m.anyTypes], ['Hidden type or lint errors', m.suppressions ?? 0]] as [string, number][]),
  ['Unused exports', m.unusedExports], ['console.log calls', m.consoleLogs], ['Test files', m.testFiles], ['Test command in package.json', m.testCommand ? 'Yes' : 'No'],
];
