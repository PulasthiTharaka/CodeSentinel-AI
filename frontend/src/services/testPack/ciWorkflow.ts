import type { FullScan } from '../../types';
import { fileSafe } from '../format';

/** Project text goes in only as a name made of letters, digits, dots and dashes. */
export function buildWorkflow({ summary }: FullScan): string {
  const name = fileSafe(summary.projectName);
  return `# CodeSentinel AI: stops a pull request that adds new critical or high findings.
#
# Before the first run, put the CodeSentinel AI repository on GitHub and set the variable
# CODESENTINEL_REPO (Settings > Secrets and variables > Actions > Variables) to its name, such as my-org/codesentinel-ai.
# If that repository is private, also add a secret CODESENTINEL_TOKEN that may read it.
#
# Only built-in rules run. No AI key is needed, no code leaves the runner, and nothing from the pull request is executed.
name: CodeSentinel

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

concurrency:
  group: codesentinel-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    env:
      SCAN_NAME: ${name}
    steps:
      - name: Check the setup
        env:
          TOOL_REPO: \${{ vars.CODESENTINEL_REPO }}
        run: |
          if [ -z "$TOOL_REPO" ]; then
            echo "::error::Set the repository variable CODESENTINEL_REPO to the repository that holds CodeSentinel AI."
            exit 2
          fi

      - name: Get the changed code
        uses: actions/checkout@v4
        with:
          path: head
          persist-credentials: false

      - name: Get the code before the change
        if: github.event_name == 'pull_request'
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false

      - name: Get CodeSentinel AI
        uses: actions/checkout@v4
        with:
          repository: \${{ vars.CODESENTINEL_REPO }}
          token: \${{ secrets.CODESENTINEL_TOKEN || github.token }}
          path: codesentinel
          persist-credentials: false

      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Install CodeSentinel AI
        run: |
          npm --prefix codesentinel/backend ci --ignore-scripts --no-audit --no-fund
          npm --prefix codesentinel/frontend ci --ignore-scripts --no-audit --no-fund

      - name: Scan the code before the change
        if: github.event_name == 'pull_request'
        run: npm --prefix codesentinel run scan -- "$GITHUB_WORKSPACE/base" --name "$SCAN_NAME" --out "$GITHUB_WORKSPACE/reports/base" --fail-on never

      - name: Scan the pull request and compare
        if: github.event_name == 'pull_request'
        run: npm --prefix codesentinel run scan -- "$GITHUB_WORKSPACE/head" --name "$SCAN_NAME" --out "$GITHUB_WORKSPACE/reports/head" --baseline "$GITHUB_WORKSPACE/reports/base/codesentinel.json" --fail-on high

      - name: Scan the branch
        if: github.event_name != 'pull_request'
        run: npm --prefix codesentinel run scan -- "$GITHUB_WORKSPACE/head" --name "$SCAN_NAME" --out "$GITHUB_WORKSPACE/reports/head" --fail-on never

      # Needs GitHub code scanning, which is free for public repositories.
      - name: Show the findings in GitHub
        if: always() && hashFiles('reports/head/codesentinel.sarif') != ''
        continue-on-error: true
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/head/codesentinel.sarif

      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: codesentinel-reports
          path: reports/head
          if-no-files-found: ignore
          retention-days: 14
`;
}
