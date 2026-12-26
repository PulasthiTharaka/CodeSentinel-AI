# CodeSentinel AI

**Audit a whole codebase for security holes, broken logic and AI-generated mistakes, then download the tests to prove the fixes. Free, with or without AI.**

[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![React 18](https://img.shields.io/badge/React-18-20232A?logo=react&logoColor=61DAFB)](https://react.dev)
[![Node.js 20.19+](https://img.shields.io/badge/Node.js-20.19%2B-5FA04E?logo=nodedotjs&logoColor=white)](https://nodejs.org)
[![Firebase](https://img.shields.io/badge/Firebase-optional-DD2C00?logo=firebase&logoColor=white)](https://firebase.google.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

[Features](#features) · [Screenshots](#screenshots) · [Quick start](#quick-start-windows-powershell) · [Test pack](#test-pack) · [Command line](#scan-from-the-command-line) · [Privacy](#where-data-goes) · [Known limits](#known-limits)

![Overview of a scan: health score 17 of 100, severity chart and issues by category](docs/screenshots/overview.png)

## Features

**Scanning**

- **Whole projects:** a folder, a local path, a ZIP file, a public GitHub repository or a pasted snippet
- **Static Only mode:** free, without an AI or any key
- **AI Enhanced mode:** Gemini, Groq, OpenRouter, Ollama or Anthropic
- **AI Dismissal Lock:** the AI cannot remove critical findings or secrets from the score. You decide
- **Cross-file analysis:** compares frontend requests, API routes, sign-in checks and Firestore rules
- **Live App Check (DAST lite):** read-only requests that look for missing headers, unsafe cookies, open CORS and exposed files
- **Command-line scans:** `npm.cmd run scan -- "<path>"`, with exit codes for CI

**Results**

- **OWASP Top 10:2025**, with a switch to 2021 and a reason for every status
- **Supply-chain and license audit:** known vulnerabilities, invented packages, loose versions, risky install scripts, copyleft licenses
- **Accessibility and hygiene** checks
- **Architecture diagram** in Mermaid, from frontend modules to the database
- **Scan comparison:** new, fixed and unchanged issues, and the change in score
- **Excel and PDF reports**

**Test pack:** nine files built from your own routes, pages and forms

- UAT test cases (Excel)
- k6 load test
- API tests (Vitest)
- Browser tests (Playwright)
- Postman collection v2.1
- OpenAPI 3.1 description
- SARIF 2.1.0 results
- Patch with safe automatic fixes
- GitHub Actions workflow

**Privacy:** uploaded code is deleted from the server's disk during the scan. Source code is never stored in Firestore. Complete results stay in your browser (IndexedDB).

## Screenshots

All screenshots show the built-in sample data.

| | |
| --- | --- |
| **Findings with a before and after fix**<br>![A critical finding with the code before and after the fix](docs/screenshots/findings.png) | **OWASP Top 10:2025 with reasons**<br>![OWASP categories marked Pass or Fail, each with a reason](docs/screenshots/owasp.png) |
| **Scan comparison**<br>![Health score rising from 27 to 40, with three fixed issues](docs/screenshots/compare.png) | **Test pack**<br>![Nine generated files, each with a download button](docs/screenshots/test-pack.png) |

**Architecture diagram**

![Diagram from frontend modules through API routes and the sign-in check to the database](docs/screenshots/architecture.png)

## Tech stack

| Area | Tools |
|---|---|
| Front end | React 18, TypeScript, Vite, Tailwind CSS, Recharts, Mermaid |
| Back end | Node.js, Express, TypeScript, Zod |
| Reports | jsPDF, ExcelJS |
| Accounts | Firebase (optional) |
| Tests | Vitest |

## Quick start (Windows PowerShell)

You need [Node.js](https://nodejs.org) 20.19 or newer, and Git. The commands use `npm.cmd` because PowerShell often blocks the plain `npm` script. On macOS and Linux, use `npm`.

### 1. Install

```powershell
git clone https://github.com/PulasthiTharaka/CodeSentinel-AI.git
cd CodeSentinel-AI
npm.cmd --prefix backend install
npm.cmd --prefix frontend install
Copy-Item backend/.env.example backend/.env
```

### 2. Allow scans without accounts

Open the settings:

```powershell
notepad backend/.env
```

Set `ALLOW_UNAUTHENTICATED=true` and save. Results then stay in your browser. The server refuses to start with this setting unless only your own computer can reach it. To use accounts instead, see [Set up accounts with Firebase](#set-up-accounts-with-firebase).

### 3. Start it in Static Only mode

```powershell
npm.cmd --prefix backend run dev
```

In a second window, in the same folder:

```powershell
npm.cmd --prefix frontend run dev
```

Open http://localhost:5173 and choose one:

- **Start scanning:** an empty workspace for your own projects. Open **New scan** to begin.
- **Open the demo:** sample projects to look around in.

No key is needed. Sample data is never loaded by itself and never shown together with your own scans. Choose **Clear demo data** at the top of any page to go back to them. An empty workspace also has a **Load demo data** button.

### 4. Add Gemini (optional, free plan)

1. Create a key at https://aistudio.google.com/apikey.
2. In `backend/.env`, set `AI_PROVIDER=gemini` and `GEMINI_API_KEY` to your key. Git ignores this file, so the key is not committed.
3. Restart the backend, then choose **AI Enhanced** on the **New scan** page.

On the free plan, Google may use what you send to improve its products, so do not send confidential code. See [other providers](#turn-on-an-ai-provider).

### 5. Scan from the command line

```powershell
npm.cmd run scan -- "D:\Projects\MyApp"
```

See [all options](#scan-from-the-command-line).

### 6. Run the tests

```powershell
npm.cmd --prefix backend test
npm.cmd --prefix frontend test
```

## Project structure

- `frontend/`: React 18, Vite, TypeScript, Tailwind, Recharts
- `backend/`: Node.js, Express, TypeScript, optional AI providers
- `backend/cli/`: the command-line scanner
- `firestore.rules`, `firestore.indexes.json`: per-user data access

## Scan a whole project

On the **New scan** page, choose where the code comes from:

| Source | How it works |
| --- | --- |
| Project folder | Pick the top folder. The browser leaves out dependencies, build output, media, logs and binaries, then packs and uploads the rest |
| ZIP file | The server leaves out the same files while it unpacks |
| Local path | Type a path such as `D:\Projects\MyApp`. The backend reads the folder on its own computer. Shown only with `ALLOW_UNAUTHENTICATED=true`, and only for requests from the same computer |
| GitHub repository, code snippet | A public repository, or pasted code |

Pick the folder that holds frontend, backend and database rules together. The scan then compares them:

- requests from the frontend that no route answers, or that use the wrong method
- routes that lack a sign-in or owner check which the routes beside them have
- a price, total, role, user ID or status that the server takes from the browser
- Firestore collections without a rule, addresses of other services written into the code, routes and components that nothing uses

The **Project coverage** tab states exactly what was read, what was left out and why, and gives scores per module and folder. Modules are recognised from route and folder names, so check them when your project uses unusual names.

Default limits: 200 MB upload, 400 MB unpacked, 20,000 source files, 1 MB per file. Change the first three in `backend/.env`.

## Scan modes

Choose a mode for each scan on the **New scan** page. Every result, Excel file and PDF is labelled with the mode used.

| | Static Only | AI Enhanced |
| --- | --- | --- |
| Cost and keys | Free, no key | Depends on the provider |
| Security and bug rules, secrets, dependency audit | Yes | Yes |
| UAT cases and k6 script | Built from your routes, forms and fields | Written by the model |
| Logic flaws that need understanding of the whole feature | Common patterns only | Yes |
| Your code leaves the server | No | Yes, except with a local Ollama |

Static Only covers JavaScript, TypeScript, React, Express, Next.js, PHP, Python, C#, SQL and Firestore rules. The **Project coverage** tab shows how many rules apply to each language. The rules are in `staticRules.ts`, `moreRules.ts`, `logicRules.ts`, `importChecker.ts`, `a11yScanner.ts` and `hygiene.ts` in `backend/src/services`.

### AI Dismissal Lock

When the AI calls a critical finding or a detected secret a false positive, the finding stays in the score with the label **AI-Reviewed: Dispute** and the AI's reason. Open it and choose **Keep as an issue** or **Agree and ignore**. Less serious findings that the AI rejects start as Ignored.

## What a scan shows

Every part works in Static Only mode.

- **Findings:** security holes, logic flaws such as negative quantities and double submits, invented packages, React mistakes, slow or unlimited queries.
- **OWASP Top 10:** the 2025 edition, with a switch to 2021. Each category shows Pass, Warning or Fail, what is checked, and the reason. Fail means an unresolved critical or high finding. Pass means the checks that ran found nothing.
- **Packages and licenses:** GPL, AGPL and other strict licenses, versions such as `*` and `latest`, deprecated packages, and install scripts that download or run hidden code. Licenses come from `package-lock.json`, or from npm when there is none. This is a technical hint, not legal advice.
- **Database safety:** migrations that drop tables or columns, foreign keys without an index, and raw SQL inside query builders.
- **Architecture:** a diagram from frontend modules through API routes and the sign-in check to the data. Copy it as Mermaid text, or download `.mmd` or `.svg`.
- **Accessibility:** missing alt text and labels, mouse-only elements, low contrast, fixed widths. Styles in CSS files are not read.
- **Hygiene:** loose TypeScript settings, heavy use of `any`, hidden type and lint errors, long files, deep nesting, copied code, unused exports, `.gitignore`, source maps, debug flags.
- **Project coverage:** files read and left out, scores per module and folder, and which request leads to which route.
- **Sub-scores:** six scores from 0 to 100, which change as you mark findings Fixed or Ignored. Accessibility and hygiene issues do not change the health score.

### Test pack

The **Test pack** tab builds these files from the routes, pages and forms that were found, grouped by module:

| File | Run it with |
| --- | --- |
| `uat-test-cases.xlsx` | By hand |
| `load-test.k6.js` | `k6 run load-test.k6.js` |
| `api-tests.spec.ts` | `npx vitest run api-tests.spec.ts`, or Jest after deleting the import line |
| `e2e-tests.spec.ts` | `npx playwright test e2e-tests.spec.ts` |
| `postman-collection.json` | Import into Postman |
| `openapi.yaml` | Any OpenAPI 3.1 tool. Field types are guessed from names, so check them |
| `codesentinel-fixes.patch` | `git apply codesentinel-fixes.patch`, after reading it |
| `codesentinel.yml` | GitHub Actions, see below |
| `codesentinel.sarif` | GitHub code scanning, or the SARIF Viewer extension of VS Code |

The patch holds only fixes that need no judgment: basic security headers in Express, cookie flags, TLS checks, debug mode, public source maps, log lines that print secrets, and `.env` in `.gitignore`. Secrets are never written into it.

Use a test copy of your app. The settings are listed at the top of each test file. Tests that change data run only with `ALLOW_WRITES=1`. The k6 script covers every route, and also sends changes only with `-e ALLOW_WRITES=1`. `-e MODULE=orders` limits it to one module. The Postman collection has no such switch. The generated tests are a starting point: adjust the expected results where your app works differently.

## Check a running app

Enter the address of the running app on the **New scan** page, or use **Live app check** at the bottom of the **Load testing** page to add the results to an existing scan. It checks:

- security headers, cookie flags and shown software versions
- whether any website is accepted by the CORS settings
- whether `/.env`, `/.git/config`, `/swagger.json`, `/phpinfo.php` or `/server-status` can be opened

It sends about 15 `GET` and `HEAD` requests and changes nothing. Only the start page and a few fixed addresses are looked at, without signing in. For a site that is not on your computer, confirm that you may test it. A server that other people use can check only the hosts in `LIVE_CHECK_ALLOWED_HOSTS` in `backend/.env`.

## Compare two scans

Scan the project again with the same project name, then choose **Compare scans** in **History** or in the scan. The page shows new, fixed and unchanged issues and the change in score, such as 62 to 84 (+22). New issues are red. Moved lines do not count as changes. What only one-sided checks found, such as an AI audit in one of the two scans, is left out and named.

## Scan from the command line

In the top folder of this project, after the [installation](#1-install):

```powershell
npm.cmd run scan -- "D:\Projects\MyApp"
```

It prints a summary and writes `codesentinel.json`, `.sarif`, `.xlsx` and, if there are safe fixes, a patch to `codesentinel-reports` in the current folder. The scanned folder is not changed. No server is needed, and no AI is used unless you add `--ai`.

| Option | Meaning |
| --- | --- |
| `--out <folder>` | Where the reports go |
| `--name <name>` | Project name in the reports |
| `--fail-on <severity>` | `critical` (default), `high`, `medium`, `low` or `never` |
| `--baseline <file>` | `codesentinel.json` of an earlier scan. Only new findings then count for `--fail-on` |
| `--live-url <address>` | Also check a running copy. Add `--i-may-test-it` when it is not on your computer |

Exit codes: 0 when no finding reaches the limit, 1 when one does, 2 when the scan could not run.

## Check pull requests with GitHub Actions

1. In the repository you want to check, add the variable `CODESENTINEL_REPO` with the name of that repository, such as `PulasthiTharaka/CodeSentinel-AI`. If it is private, also add the secret `CODESENTINEL_TOKEN` with a token that may read it.
2. Download `codesentinel.yml` from the **Test pack** tab and save it as `.github/workflows/codesentinel.yml`.

A pull request then fails when it adds critical or high findings. Older findings do not block it. Showing results in GitHub code scanning is free for public repositories.

## Turn on an AI provider

Set these in `backend/.env`, then restart the backend:

| `AI_PROVIDER` | Cost | Also set |
| --- | --- | --- |
| `none` (default) | Free | Nothing |
| `ollama` | Free, runs on your computer | Install [Ollama](https://ollama.com), then run `ollama pull qwen2.5-coder:7b` |
| `gemini` | Free plan | `GEMINI_API_KEY` from https://aistudio.google.com/apikey |
| `groq` | Free plan | `GROQ_API_KEY` from https://console.groq.com/keys |
| `openrouter` | Free models | `OPENROUTER_API_KEY` from https://openrouter.ai/settings/keys |
| `anthropic` | Paid | `ANTHROPIC_API_KEY` from https://platform.claude.com |

Free plans have usage limits, and some use what you send to improve their products. Google says so for the free Gemini plan. Do not send confidential code to them.

When the Gemini model is overloaded or out of quota, the scan uses the next one in `GEMINI_FALLBACK_MODELS`, and the results name the model that answered.

Providers retire models often. If a scan says the model is not offered, set a current name in `GEMINI_MODEL`, `GROQ_MODEL`, `OPENROUTER_MODEL` or `OLLAMA_MODEL`.

Each provider has its own default for how much code is sent per scan, because free plans and local models accept less. `AI_TOKEN_BUDGET` and `AI_CHUNK_TOKENS` override it. Files are sent in several requests, grouped by module, with the riskiest first. The results show how many files the AI read and name high-risk files it did not reach. If a provider fails, the scan still finishes with the static results.

## Set up accounts with Firebase

1. Create a project at https://console.firebase.google.com. The free Spark plan is enough.
2. In **Authentication**, turn on **Email/Password** and **Google**.
3. In **Firestore Database**, create a database in production mode.
4. In **Project settings**, add a web app. Copy its values into `frontend/.env.local`:

   ```powershell
   cd frontend
   Copy-Item .env.example .env.local
   ```

5. Set `FIREBASE_PROJECT_ID` in `backend/.env` to the same project ID.
6. Publish the rules and index from the repository root:

   ```powershell
   npx firebase-tools login
   npx firebase-tools deploy --only firestore --project YOUR_PROJECT_ID
   ```

7. Restart both servers.

The backend checks sign-in tokens against Google's public keys, so it needs no service account.

## Optional tools

Each tool is used when it is on the server's `PATH`. When one is missing, the scan continues and marks it "Not installed".

| Tool | Adds | Install |
| --- | --- | --- |
| Gitleaks | More secret patterns | `winget install gitleaks` |
| Semgrep | More static rules | `pipx install semgrep` |
| k6 | Run load tests from the app | `winget install k6 --source winget` |

To run k6 from the app, also set `K6_RUNNER_ENABLED=true` and list the hosts you may test in `K6_ALLOWED_HOSTS`.

## How a scan works

1. The ZIP is unpacked, or the local folder copied, into `<temp folder>/codesentinel/scans/<scanId>`. GitHub repositories are downloaded as a ZIP, not cloned, so no git hooks or saved credentials are involved.
2. Dependencies, build output and binaries are skipped. `package-lock.json` is read only for versions and licenses.
3. Static checks run: secrets, static rules, route checks, accessibility, hygiene, `npm audit`, licenses, invented package names, the live app if you gave an address, and Semgrep and Gitleaks when installed.
4. All files are deleted from disk. Later steps work from memory.
5. In Static Only mode, the summary, test cases and load plan are built by rules. In AI Enhanced mode, the provider audits the code, reviews the static results, and writes fixes and test cases.
6. Every AI finding is checked against the real file. Findings for files that do not exist are dropped, and a fix is shown only when its original code is really there.

## Where data goes

| Data | Destination |
| --- | --- |
| Uploaded source | Server temp folder, deleted during the scan |
| Source code, with detected secrets removed | The AI provider you chose, only for AI Enhanced scans |
| Dependency names and versions, and names of imported packages missing from `package.json` | npm registry |
| Findings, scores, test cases | Your Firestore project, or the browser when you use no account. Sample data is not saved |
| Before and after code, and the patch | The browser that ran the scan (IndexedDB). Never Firestore |
| Complete results of large projects | The browser that ran the scan. Firestore gets a shortened copy |
| Command-line reports | Only the output folder on your computer |

Because the code stays in that browser, opening a scan on another device shows its findings without code comparisons, and exports made there have no fix code.

Finished results stay in server memory for `RESULT_TTL_MINUTES` so the browser can collect them.

## Commands

Run these in `backend` or `frontend`:

```powershell
npm.cmd run typecheck
npm.cmd test
npm.cmd run build
```

`npm run test:rules` in `frontend` tests the Firestore rules in the emulator. It needs Java 25 or newer and the Firebase CLI (`npm install -g firebase-tools`).

## Deploy

- **Backend:** run `npm run build`, then `npm start`. Put it behind an HTTPS reverse proxy and set `TRUST_PROXY=1` and `CORS_ORIGINS`. Run one instance: jobs and rate limits are held in memory.
- **Frontend:** set `VITE_API_URL` to the backend's address, run `npm run build`, and host `dist/` with all routes falling back to `index.html`. Add the domain under **Authentication > Settings > Authorized domains**.

## Known limits

- `npm audit` checks the newest versions your `package.json` allows, not your lockfile, so installed versions may differ.
- Only npm dependencies are audited.
- Static rules match patterns, and the cross-file checks follow common ways to declare routes and send requests. Unusual routing or addresses built at run time are missed, and safe code may be flagged.
- Very large results are shortened to fit one Firestore record. The scan says so. The complete result stays in the browser that ran it. Other devices show a warning, because exports made there are incomplete.
- Results can include false positives and can miss issues. Use them alongside a manual review.

## Author

**Pulasthi Gunasekara** · [GitHub](https://github.com/PulasthiTharaka) · [Portfolio](https://portfolio-9b9f7.web.app)

## License

[MIT](LICENSE)
