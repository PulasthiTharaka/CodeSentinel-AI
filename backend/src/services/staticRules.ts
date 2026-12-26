import { lineFinder, maskComments } from '../utils/sourceText.js';
import { isAuditable, type SourceFile } from './fileFilter.js';
import { LOGIN_ROUTE, PUBLIC_ROUTE, type Route } from './routeExtractor.js';
import { projectInfo, scanLogic, scanRouteLogic } from './logicRules.js';
import { foreignKeys, MORE_RULES } from './moreRules.js';
import { finding, withoutStrings, type Meta } from './rule.js';
import { redactSecrets, type RawFinding } from './secretScanner.js';

/** Deterministic audit rules. They need no network, no API key and no installed tools. */
export interface Rule extends Meta {
  files?: RegExp;
  re: RegExp;
  /** Match the original text, including comments. */
  raw?: boolean;
  /** Skip the match when its line matches this. */
  unless?: RegExp;
  test?: (match: RegExpMatchArray, code: string, raw: string, file: string) => boolean;
  /** Rewrite the matched line. Used only where the change is mechanical and safe. */
  fix?: (line: string) => string;
}

const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const PY = /\.py$/i;
const PHP = /\.php$/i;
const SQL = /\.sql$/i;
const RULES_FILE = /\.rules$/i;
/** Code that ships, leaving out configuration, tests and scripts, where local addresses are normal. */
const DEPLOYED = /^(?!.*(?:config|docker|setup|e2e|(?:^|\/)(?:tests?|__tests__|scripts?|fixtures|mocks?|examples?)\/)).*\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|php)$/i;
const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|php|rb|java|cs|go|kt)$/i;

const REQ = String.raw`\b(?:req|request)\.(?:body|query|params|cookies|headers)\b`;
const re = (source: string, flags = 'g') => new RegExp(source, flags);
const SENSITIVE = /(?:\b|_|\$)(?:\w*(?:password|passwd|secret|api_?key|private_?key|credit_?card|cvv|ssn)\w*|(?:\w*(?:access|refresh|auth|id|jwt|session|reset|bearer))?_?token)\b/i;

const SQL_WHY = 'A value is concatenated into a SQL statement. If any part comes from a request, an attacker can change the query.';
const SQL_FIX = 'Use parameterized queries or the placeholder syntax of your database driver.';
const SQL_EXAMPLE = "// The driver sends values separately from the query text\nconst { rows } = await db.query('SELECT * FROM users WHERE id = $1', [userId]);";

const RULES: Rule[] = [
  // ---------- Access rules and database permissions ----------
  { title: 'Firestore or Storage rules allow public access', files: RULES_FILE, re: /allow\s+[\w\s,]+(?::\s*if\s+true\s*)?;/g, severity: 'Critical', category: 'Security', cwe: 'CWE-284', confidence: 97,
    explanation: 'This rule grants access to anyone on the internet, signed in or not.', recommendation: 'Require request.auth != null and compare request.auth.uid with the owner stored on the document.',
    example: 'allow read, update, delete: if request.auth != null && request.auth.uid == resource.data.userId;\nallow create: if request.auth != null && request.auth.uid == request.resource.data.userId;' },
  { title: 'Rules allow any signed-in user', files: RULES_FILE, re: /allow\s+(?:read|write|create|update|delete)[\w\s,]*:\s*if\s+request\.auth\s*!=\s*null\s*;/g, severity: 'High', category: 'Security', cwe: 'CWE-639', confidence: 78,
    explanation: 'Authentication is checked but ownership is not, so any account can reach every document matched by this rule.', recommendation: 'Also compare request.auth.uid with an owner field on the document.',
    fix: (l) => l.replace(/request\.auth\s*!=\s*null/, 'request.auth != null && request.auth.uid == resource.data.userId') },
  { title: 'Row level security turned off or open to everyone', files: SQL, re: /DISABLE\s+ROW\s+LEVEL\s+SECURITY|\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi, severity: 'High', category: 'Security', cwe: 'CWE-284', confidence: 82,
    explanation: 'With Supabase or PostgREST, clients query tables directly, so this lets any caller reach every row.', recommendation: 'Enable row level security and write policies that compare the row owner with the signed-in user.',
    example: 'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "own rows" ON orders\n  USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);' },
  { title: 'Database permissions granted too widely', files: SQL, re: /\bGRANT\s+ALL\b[^;]{0,200}|\bGRANT\b[^;]{0,200}\bTO\s+(?:PUBLIC|anon)\b/gi, severity: 'High', category: 'Security', cwe: 'CWE-732', confidence: 72,
    explanation: 'The role receives more rights than an application needs, which widens the damage of any injection or leaked password.', recommendation: 'Grant only the statements the application uses, on the tables it uses.',
    example: 'GRANT SELECT, INSERT, UPDATE ON orders TO app_user;' },
  { title: 'Database user created with a password in the script', files: SQL, re: /\b(?:IDENTIFIED\s+BY|(?:WITH\s+)?PASSWORD)\s+'(?!\s*')[^'\n]{3,}'/gi, severity: 'High', category: 'Security', cwe: 'CWE-798', confidence: 85,
    explanation: 'The account password is readable by everyone with access to this file and its history.', recommendation: 'Create the user outside version control, and rotate this password.' },
  { title: 'UPDATE or DELETE without a WHERE clause', files: SQL, re: /(?:^|;)\s*(?:DELETE\s+FROM\s+[\w."`[\]]+|UPDATE\s+[\w."`[\]]+\s+SET\s+(?:(?!\bWHERE\b)[^;])+)\s*(?=;)/gi, severity: 'Medium', category: 'Logic/Edge Cases', cwe: null, confidence: 70,
    explanation: 'The statement changes every row in the table.', recommendation: 'Add a WHERE clause, or a comment that explains why the whole table is meant.' },

  // ---------- Injection ----------
  { title: 'SQL built by string interpolation', files: JS, re: re("(?<![\\w$])`\\s*(?:SELECT\\s[^`]{0,300}?\\sFROM\\s|INSERT\\s+INTO\\s|UPDATE\\s+[\\w.]+\\s+SET\\s|DELETE\\s+FROM\\s)[^`]{0,600}?\\$\\{", 'gi'), severity: 'Critical', category: 'Security', cwe: 'CWE-89', confidence: 84,
    explanation: SQL_WHY, recommendation: SQL_FIX, example: SQL_EXAMPLE },
  { title: 'SQL built by string interpolation', files: CODE, re: /(["'])\s*(?:SELECT\s(?:(?!\1)[^\n]){0,300}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+[\w.]+\s+SET\s|DELETE\s+FROM\s)(?:(?!\1)[^\n]){0,400}?\1\s*(?:\+|\.(?!\w+\())\s*[$\w(]/gi, severity: 'Critical', category: 'Security', cwe: 'CWE-89', confidence: 84,
    explanation: SQL_WHY, recommendation: SQL_FIX, example: SQL_EXAMPLE },
  { title: 'SQL built by string interpolation', files: PHP, re: /"\s*(?:SELECT\s[^"]{0,300}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+\w+\s+SET\s|DELETE\s+FROM\s)[^"]{0,400}?\$[a-z_]/gi, severity: 'Critical', category: 'Security', cwe: 'CWE-89', confidence: 84,
    explanation: SQL_WHY, recommendation: SQL_FIX, example: "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$stmt->execute([$id]);" },
  { title: 'SQL built by string interpolation', files: PY, re: /\bf(["']{1,3})\s*(?:SELECT\s[^"']{0,300}?\sFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"]{0,400}?\{|\.execute\(\s*["'][^"'\n]{0,400}["']\s*(?:%|\.format\()/gi, severity: 'Critical', category: 'Security', cwe: 'CWE-89', confidence: 85,
    explanation: 'A value is formatted into a SQL statement, so input can change the query.', recommendation: 'Pass values as the second argument of execute().', example: 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))' },
  { title: 'Dynamic SQL inside the database', files: SQL, re: /\bEXEC(?:UTE)?\s*(?:IMMEDIATE\s*)?\(?\s*(?:@\w+|'[^'\n]*'\s*(?:\|\||\+))/gi, severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 65,
    explanation: 'The procedure runs text it assembled itself, which allows SQL injection inside the database.', recommendation: 'Use sp_executesql with parameters, or EXECUTE ... USING.', example: "EXECUTE 'SELECT * FROM orders WHERE id = $1' USING order_id;" },
  { title: 'Unsafe raw query helper', files: JS, re: /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g, severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 78,
    explanation: 'This Prisma call sends text to the database without escaping it.', recommendation: 'Use the tagged template $queryRaw, which turns values into parameters.', example: 'const rows = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;' },
  { title: 'NoSQL query takes raw request input', files: JS, re: re(String.raw`\.(?:find|findOne|findOneAnd\w+|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\(\s*(?:${REQ}(?!\s*\.)|\{[^{}\n]{0,200}?:\s*${REQ}\.\w+\s*[,}])|\$where\s*["']?\s*:`), severity: 'High', category: 'Security', cwe: 'CWE-943', confidence: 72,
    explanation: 'A JSON body can hold an object such as {"$ne": null} where text is expected, which turns an exact match into "match anything". This is a common way to bypass a login.', recommendation: 'Convert each value to the expected type, or validate the body with a schema first.',
    example: "const { email, password } = z.object({ email: z.email(), password: z.string() }).parse(req.body);\nconst user = await User.findOne({ email });" },
  { title: 'Shell command built from variables', files: JS, re: /\bexec(?:Sync)?\s*\(\s*(?:`[^`\n]*\$\{|["'][^"'\n]*["']\s*\+)/g, severity: 'High', category: 'Security', cwe: 'CWE-78', confidence: 80,
    explanation: 'The command runs through a shell with an interpolated value, so shell metacharacters can inject commands.', recommendation: 'Use execFile or spawn with an argument array.', example: "execFile('convert', [inputPath, outputPath], callback);" },
  { title: 'Shell command built from variables', files: PY, re: /\bos\.(?:system|popen)\(\s*(?:f["']|["'][^"'\n]*["']\s*(?:\+|%)|\w+\s*[+)])|subprocess\.\w+\([^)\n]{0,300}shell\s*=\s*True/g, severity: 'High', category: 'Security', cwe: 'CWE-78', confidence: 78,
    explanation: 'The command runs through a shell, so input can add commands of its own.', recommendation: 'Pass an argument list and leave shell off.', example: 'subprocess.run(["convert", input_path, output_path], check=True)' },
  { title: 'Shell command built from variables', files: PHP, re: /(?<![\w>$:])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\([^;\n]{0,200}\$\w+/g, unless: /escapeshellarg/, severity: 'High', category: 'Security', cwe: 'CWE-78', confidence: 78,
    explanation: 'A variable reaches the shell, so input can add commands of its own.', recommendation: 'Avoid the shell, or wrap every value in escapeshellarg().', example: "exec('convert ' . escapeshellarg($input) . ' out.png');" },
  { title: 'Dynamic code execution', files: JS, re: /(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]/g, severity: 'High', category: 'Security', cwe: 'CWE-95', confidence: 82,
    explanation: 'Strings are executed as code, which becomes remote code execution if input reaches them.', recommendation: 'Replace with a parser or an explicit lookup table.', example: "const operations = { add: (a, b) => a + b, sub: (a, b) => a - b };\nconst result = operations[name]?.(a, b);" },
  { title: 'Dynamic code execution', files: PY, re: /(?<![\w.])(?:eval|exec)\s*\(\s*(?!["'][^"'\n]*["']\s*\))[\w$f]/g, severity: 'High', category: 'Security', cwe: 'CWE-95', confidence: 78,
    explanation: 'Text is executed as code, which becomes remote code execution if input reaches it.', recommendation: 'Parse the input instead.', example: 'import ast\nvalue = ast.literal_eval(text)' },
  { title: 'Dynamic code execution', files: PHP, re: /(?<![\w>$:])(?:eval|create_function)\s*\(/g, severity: 'High', category: 'Security', cwe: 'CWE-95', confidence: 85,
    explanation: 'Text is executed as code, which becomes remote code execution if input reaches it.', recommendation: 'Replace it with a lookup of allowed functions, or json_decode for data.' },
  { title: 'Unsafe deserialization', files: /\.(?:py|php)$/i, re: /\bpickle\.loads?\(|\byaml\.load\((?![^)\n]*Safe)|(?<![\w>])unserialize\(\s*\$/g, severity: 'High', category: 'Security', cwe: 'CWE-502', confidence: 78,
    explanation: 'Loading this format can run code chosen by whoever produced the data.', recommendation: 'Use JSON, or yaml.safe_load for YAML.', example: 'data = yaml.safe_load(text)' },
  { title: 'File path taken from the request', files: JS, re: re(String.raw`(?:\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile|download)|path\.(?:join|resolve))\(\s*[^;\n]{0,160}?${REQ}`), unless: /basename\(/, test: (m, code) => !/\.startsWith\(|path\.relative\(/.test(code.slice(m.index, m.index! + 400)), severity: 'High', category: 'Security', cwe: 'CWE-22', confidence: 78,
    explanation: 'A value such as ../../.env can point the server at files outside the intended folder.', recommendation: 'Resolve the path, then confirm it is still inside the allowed folder.',
    example: "const full = path.resolve(UPLOADS, path.basename(req.params.name));\nif (!full.startsWith(UPLOADS + path.sep)) return res.status(400).end();\nres.sendFile(full);" },
  { title: 'File included from request input', files: PHP, re: /\b(?:include|require)(?:_once)?\s*\(?[^;\n]{0,120}\$_(?:GET|POST|REQUEST|COOKIE)/g, severity: 'Critical', category: 'Security', cwe: 'CWE-98', confidence: 92,
    explanation: 'The visitor chooses which file PHP runs, which can expose files or run code.', recommendation: 'Map allowed names to fixed files.', example: "$pages = ['home' => 'home.php', 'about' => 'about.php'];\nrequire $pages[$_GET['page'] ?? 'home'] ?? '404.php';" },
  { title: 'Server requests a URL chosen by the caller', files: JS, re: re(String.raw`\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got|request)\(\s*(?:\x60[^\x60\n]{0,20}\$\{\s*)?${REQ}`), severity: 'High', category: 'Security', cwe: 'CWE-918', confidence: 78,
    explanation: 'Attackers can make the server call internal addresses, such as cloud metadata services.', recommendation: 'Allow only listed hosts, and refuse redirects.', example: "const url = new URL(String(req.query.url));\nif (url.protocol !== 'https:' || !ALLOWED_HOSTS.has(url.hostname)) return res.status(400).end();" },
  { title: 'Redirect to an address from the request', files: JS, re: re(String.raw`\.redirect\(\s*(?:\d+\s*,\s*)?${REQ}`), severity: 'Medium', category: 'Security', cwe: 'CWE-601', confidence: 80,
    explanation: 'A link to your site can forward people to a phishing page.', recommendation: 'Redirect only to paths inside your own site.', example: "const next = String(req.query.next ?? '/');\nres.redirect(/^\\/(?![\\/\\\\])/.test(next) ? next : '/');" },

  // ---------- Cross-site scripting ----------
  { title: 'Raw HTML injection sink', files: /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|php|ejs)$/i, re: /dangerouslySetInnerHTML\s*=|\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*(?:"[^"\n]*"|'[^'\n]*'|`[^`$]*`)\s*(?:;|\n|$))|\.insertAdjacentHTML\s*\(|\bv-html\s*=|\{@html\s/g, unless: /DOMPurify|sanitize|JSON\.stringify/i, severity: 'High', category: 'Security', cwe: 'CWE-79', confidence: 72,
    explanation: 'Content is inserted as HTML. If users can influence it, their script runs in other visitors\' browsers.', recommendation: 'Render as text, or sanitize with DOMPurify first.', example: "import DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />" },
  { title: 'Page written with document.write', files: /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|php)$/i, re: /\bdocument\.write(?:ln)?\s*\(/g, severity: 'Medium', category: 'Security', cwe: 'CWE-79', confidence: 68,
    explanation: 'Text passed here is parsed as HTML, and the call also blocks page loading.', recommendation: 'Create elements and set textContent.', example: "const p = document.createElement('p');\np.textContent = message;\ndocument.body.append(p);" },
  { title: 'Request value sent back as HTML', files: JS, re: re(String.raw`\bres\.(?:send|write|end)\(\s*(?:\x60[^\x60]{0,300}<[^\x60]{0,300}\$\{\s*${REQ}|["'][^"'\n]*<[^"'\n]*["']\s*\+\s*${REQ})`), severity: 'High', category: 'Security', cwe: 'CWE-79', confidence: 85,
    explanation: 'The response includes request data without escaping, so a crafted link runs script in the visitor\'s browser.', recommendation: 'Use a template engine that escapes by default, or send JSON.' },
  { title: 'Request value printed without escaping', files: PHP, re: /(?:\becho\b|\bprint\b|<\?=)[^;\n]{0,160}\$_(?:GET|POST|REQUEST|COOKIE)/g, unless: /htmlspecialchars|htmlentities|intval|\(int\)|json_encode/, severity: 'High', category: 'Security', cwe: 'CWE-79', confidence: 88,
    explanation: 'The value reaches the page as HTML, so a crafted link runs script in the visitor\'s browser.', recommendation: 'Wrap the value in htmlspecialchars().', example: "echo htmlspecialchars($_GET['q'] ?? '', ENT_QUOTES, 'UTF-8');" },
  { title: 'Template escaping turned off', files: /\.(?:py|html?|twig|ejs|hbs|php)$/i, re: /\|\s*safe\b|\bmark_safe\(|\|\s*raw\b|<%-(?!\s*include)|\{\{\{|\{!!|render_template_string\(\s*(?!["'][^"'\n]*["']\s*[,)])/g, severity: 'Medium', category: 'Security', cwe: 'CWE-79', confidence: 62,
    explanation: 'The value is printed as HTML instead of text.', recommendation: 'Use the escaped output syntax, or sanitize the value first.' },

  // ---------- Secrets, sessions and transport ----------
  { title: 'JWT signed or checked with a hardcoded secret', files: JS, re: /\bjwt\.(?:sign|verify)\(\s*(?:\{[^{}]*\}|[^,\n]{1,200}),\s*["'`][^"'`\n]+["'`]/g, severity: 'Critical', category: 'Security', cwe: 'CWE-798', confidence: 95,
    explanation: 'Anyone who can read the code can create valid tokens for any user, including administrators.', recommendation: 'Load the secret from an environment variable, stop at startup when it is missing, and rotate this one.',
    example: "const JWT_SECRET = process.env.JWT_SECRET;\nif (!JWT_SECRET) throw new Error('JWT_SECRET is not set');\nconst token = jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });" },
  { title: 'JWT signature check weakened', files: JS, re: /algorithms\s*:\s*\[[^\]\n]*["']none["']|ignoreExpiration\s*:\s*true/g, severity: 'High', category: 'Security', cwe: 'CWE-347', confidence: 90,
    explanation: 'Unsigned or expired tokens are accepted.', recommendation: "Pin one signing algorithm, such as algorithms: ['HS256'], and keep the expiry check on." },
  { title: 'Session secret hardcoded', files: JS, re: /\bsession\(\s*\{[^{}]{0,300}?\bsecret\s*:\s*["'`][^"'`\n]+["'`]/g, severity: 'High', category: 'Security', cwe: 'CWE-798', confidence: 92,
    explanation: 'Session cookies can be forged by anyone who has seen the code.', recommendation: 'Load the secret from an environment variable and rotate this one.', example: 'app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: true, secure: true } }));' },
  { title: 'Hardcoded fallback for a secret', files: JS, re: /process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD)\w*\s*(?:\|\||\?\?)\s*["'`][^"'`\n]+["'`]/g, severity: 'High', category: 'AI-Generated Smells', cwe: 'CWE-1188', confidence: 92,
    explanation: 'When the variable is missing, the app silently runs with a secret that is visible in source. This is common in generated code.', recommendation: 'Throw at startup when the variable is missing.', example: "const secret = process.env.JWT_SECRET;\nif (!secret) throw new Error('JWT_SECRET is not set');" },
  { title: 'Database password in the source', files: PHP, re: /\b(?:mysqli_connect|new\s+(?:mysqli|PDO))\(\s*(?:["'][^"'\n]*["']\s*,\s*){2}["'][^"'\n]+["']|define\(\s*["'][A-Z_]*(?:PASS|PASSWORD|SECRET|KEY)[A-Z_]*["']\s*,\s*["'][^"'\n]+["']/g, severity: 'High', category: 'Security', cwe: 'CWE-798', confidence: 85,
    explanation: 'The credential is readable by everyone with access to the code.', recommendation: "Read it with getenv() and rotate this one." },
  { title: 'JWT decoded without verification', files: JS, re: /\bjwt\.decode\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(/g, severity: 'Medium', category: 'Security', cwe: 'CWE-347', confidence: 55,
    explanation: 'Decoding reads claims without checking the signature. Trusting them on a server allows forged tokens.', recommendation: 'On the server, use jwt.verify with a pinned algorithm list.', example: "const claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });" },
  { title: 'Cookie readable by scripts or sent without HTTPS', files: JS, re: /\b(?:httpOnly|secure)\s*:\s*false\b/g, severity: 'Medium', category: 'Security', cwe: 'CWE-1004', confidence: 72,
    explanation: 'A session cookie with this setting can be stolen by injected scripts or on an open network.', recommendation: 'Set httpOnly and secure to true for session cookies.', fix: (l) => l.replace(/\b(httpOnly|secure)(\s*:\s*)false\b/g, '$1$2true') },
  { title: 'Sign-in token kept in browser storage', files: JS, re: /\b(?:local|session)Storage\.setItem\(\s*["'`][^"'`\n]*(?:token|jwt|auth)[^"'`\n]*["'`]/gi, severity: 'Low', category: 'Security', cwe: 'CWE-922', confidence: 70,
    explanation: 'Any script on the page can read it, so one cross-site scripting bug gives away the account.', recommendation: 'Keep the session in an httpOnly cookie set by the server.' },
  { title: 'Personal data kept in browser storage', files: JS, re: /\b(?:local|session)Storage\.setItem\([^;\n]{0,200}\b(?:password|ssn|cvv|card(?:Number)?|phone|email|address|birth(?:date|day)|user|profile|customer)\b/gi, severity: 'Low', category: 'Security', cwe: 'CWE-922', confidence: 62,
    explanation: 'Any script on the page can read it, and it stays on shared computers after the visit.', recommendation: 'Load personal data from the server when it is needed, and store only an ID or a display preference.' },
  { title: 'TLS certificate checks disabled', files: /\.(?:[cm]?[jt]sx?|py)$/i, re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["']?\]?\s*=\s*["']?0|\bverify\s*=\s*False\b/g, severity: 'High', category: 'Security', cwe: 'CWE-295', confidence: 90,
    explanation: 'Connections accept any certificate and can be intercepted.', recommendation: 'Remove the override, and trust a specific CA if you need one.',
    fix: (l) => l.replace(/(rejectUnauthorized\s*:\s*)false/g, '$1true').replace(/(\bverify\s*=\s*)False\b/g, '$1True') },
  { title: 'TLS certificate checks disabled', files: PHP, re: /CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)/gi, severity: 'High', category: 'Security', cwe: 'CWE-295', confidence: 90,
    explanation: 'Connections accept any certificate and can be intercepted.', recommendation: 'Remove the override.', fix: (l) => l.replace(/(VERIFYPEER\s*,\s*)(?:false|0)/i, '$1true').replace(/(VERIFYHOST\s*,\s*)(?:false|0)/i, '$12') },
  { title: 'CORS open to every origin', files: JS, re: /\bapp\.use\(\s*cors\(\s*\)\s*\)|origin\s*:\s*(?:["'`]\*["'`]|true\b)|Access-Control-Allow-Origin["'`]\s*,\s*["'`]\*/g, severity: 'Medium', category: 'Security', cwe: 'CWE-942', confidence: 75,
    explanation: 'Any website can call this API from a visitor\'s browser.', recommendation: 'List the allowed origins explicitly.', example: "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));" },
  { title: 'CORS open to every origin', files: /\.(?:py|php)$/i, re: /allow_origins\s*=\s*\[\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|Access-Control-Allow-Origin:\s*\*/g, severity: 'Medium', category: 'Security', cwe: 'CWE-942', confidence: 75,
    explanation: 'Any website can call this API from a visitor\'s browser.', recommendation: 'List the allowed origins explicitly.' },
  { title: 'Predictable token from Math.random', files: JS, re: /(?:token|secret|password|otp|session|nonce|code|apiKey)\w*\s*[:=][^;\n]{0,60}Math\.random\(\)/gi, severity: 'High', category: 'Security', cwe: 'CWE-338', confidence: 82,
    explanation: 'Math.random is not cryptographically secure, so values can be predicted.', recommendation: 'Use crypto.randomBytes or crypto.randomUUID.', example: "import { randomBytes } from 'node:crypto';\nconst token = randomBytes(32).toString('hex');" },
  { title: 'Weak password or signature hash', files: CODE, re: /createHash\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\(|(?<![\w>])(?:md5|sha1)\(\s*\$/g, severity: 'Medium', category: 'Security', cwe: 'CWE-328', confidence: 62,
    explanation: 'MD5 and SHA-1 are broken for security use and are far too fast for passwords.', recommendation: 'Use argon2 or bcrypt for passwords, and SHA-256 or better elsewhere.', example: 'const hash = await bcrypt.hash(password, 12);\nconst ok = await bcrypt.compare(password, hash);' },
  { title: 'Password compared as plain text', files: JS, re: /\b\w+(?:\?)?\.password\s*(?:===?|!==?)\s*(?:(?:req|request)\.body\.)?password\b|\bpassword\s*(?:===?|!==?)\s*\w+(?:\?)?\.password\b/g, severity: 'High', category: 'Security', cwe: 'CWE-256', confidence: 75, unless: /confirm|form\.|values\.|repeat/i,
    explanation: 'A direct comparison means passwords are stored unhashed, so a database leak exposes them all.', recommendation: 'Store a bcrypt or argon2 hash and compare with the library function.', example: 'const ok = user && await bcrypt.compare(password, user.passwordHash);' },
  { title: 'Debug mode turned on', files: /\.(?:py|php)$/i, re: /\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*True\b|display_errors["']?\s*,\s*["']?(?:1|on)/g, severity: 'Medium', category: 'Security', cwe: 'CWE-489', confidence: 75,
    explanation: 'Error pages show source code and settings. In Flask, the debugger can also run code.', recommendation: 'Turn debugging on through an environment variable, and only in development.', fix: (l) => l.replace(/(\bdebug\s*=\s*)True\b/i, '$1False') },
  { title: 'Internal error details sent to the client', files: JS, re: /\bres(?:\.status\(\d+\))?\.(?:json|send)\([^;\n]{0,160}\b(?:err|error|e|ex)\.stack\b/g, severity: 'Medium', category: 'Security', cwe: 'CWE-209', confidence: 85,
    explanation: 'Stack traces reveal file paths, libraries and queries to attackers.', recommendation: 'Log the error on the server and return a general message.', example: "console.error(err);\nres.status(500).json({ error: 'Something went wrong.' });" },

  // ---------- Business logic ----------
  { title: 'Price or total trusted from the client', files: JS, re: /\b(?:req|request)\.(?:body|query)\??\.(?:price|total|amount|cost|subtotal|discount|totalPrice|unitPrice|totalAmount)\b|\{[^{}\n]{0,200}\b(?:price|total|amount|cost|subtotal|discount|totalPrice|unitPrice|totalAmount)\b[^{}\n]{0,200}\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:body\b|query\b|json\(\))/g, severity: 'High', category: 'Logic/Edge Cases', cwe: 'CWE-602', confidence: 72,
    explanation: 'The amount comes from the browser, where a customer can change it before it is sent.', recommendation: 'Accept only product IDs and quantities, then calculate the amount from your own database.',
    example: 'const products = await db.product.findMany({ where: { id: { in: items.map((i) => i.id) } } });\nconst total = items.reduce((sum, i) => sum + priceOf(products, i.id) * i.quantity, 0);' },
  { title: 'Role or admin flag trusted from the client', files: JS, re: /\b(?:req|request)\.(?:body|query|headers|cookies)\??\.(?:role|roles|isAdmin|is_admin|admin|permissions)\b|\{[^{}\n]{0,200}\b(?:role|isAdmin|is_admin)\b[^{}\n]{0,200}\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:body\b|json\(\))/g, severity: 'High', category: 'Security', cwe: 'CWE-269', confidence: 78,
    explanation: 'The caller states their own privileges, so anyone can become an administrator.', recommendation: 'Read the role from the verified session or the database.', example: 'const user = await db.user.findUnique({ where: { id: req.user.id } });\nif (user?.role !== \'admin\') return res.status(403).end();' },
  { title: 'Whole request body written to the database', files: JS, re: re(String.raw`\.(?:create|insert|insertOne|insertMany|update|updateOne|findByIdAndUpdate|save|upsert|values|set)\(\s*(?:[^;\n]{0,120}?(?:\.\.\.|data\s*:\s*|,\s*))?(?:req|request)\.body\s*[,)}]|\bnew\s+[A-Z]\w+\(\s*(?:req|request)\.body\s*\)|Object\.assign\([^;\n]{0,80}(?:req|request)\.body\s*\)`), severity: 'High', category: 'Security', cwe: 'CWE-915', confidence: 78,
    explanation: 'Callers can set fields you did not intend, such as role, ownerId or balance.', recommendation: 'Pick the allowed fields by name.', example: 'const { name, bio } = req.body;\nawait User.create({ name, bio, ownerId: req.user.id });' },
  { title: 'Hardcoded login or admin bypass', files: CODE, re: /\b(?:user(?:name)?|email|login|pass(?:word|wd)?|pwd)\b\s*={2,3}\s*["'](?:admin|root|test|demo|password|guest|superuser|administrator)[^"'\n]{0,40}["']|\b(?:pass(?:word|wd)?|pwd)\s*={2,3}\s*["'][^"'\n]{3,}["']|\b(?:skip|bypass|disable)_?(?:auth|login|security|validation|permission)\w*\s*[:=]\s*true\b|\bif\s*\(\s*(?:true\s*\|\||[^()\n]{1,80}\|\|\s*true\s*\))|\b(?:isAdmin|is_admin|isAuthenticated)\s*=\s*true\s*;/gi, unless: /process\.env\.NODE_ENV/, severity: 'High', category: 'AI-Generated Smells', cwe: 'CWE-798', confidence: 80,
    explanation: 'A fixed account or switch gets past the normal checks. These are often left over from generated or test code.', recommendation: 'Remove the shortcut, and use a real account with the role stored in the database.' },
  { title: 'Async callback inside forEach', files: JS, re: /\.forEach\(\s*async\b/g, severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-662', confidence: 82,
    explanation: 'forEach does not wait, so later code runs before the work is done and errors go unhandled.', recommendation: 'Use for...of with await, or Promise.all with map.', example: 'await Promise.all(items.map(async (item) => save(item)));' },

  // ---------- Generated-code smells ----------
  { title: 'Error swallowed by an empty catch', files: /\.(?:[cm]?[jt]sx?|vue|svelte|astro|php|java|cs)$/i, re: /catch\s*(?:\([^)\n]*\))?\s*\{\s*\}|\.catch\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*\{\s*\}\s*\)/g, raw: true, severity: 'Low', category: 'AI-Generated Smells', cwe: 'CWE-390', confidence: 85,
    explanation: 'Failures disappear here, so users see wrong results with no trace of why.', recommendation: 'Handle the error, log it, or rethrow.', example: "} catch (err) {\n  logger.error('Could not save the order', err);\n  throw err;\n}" },
  { title: 'Error swallowed by a bare except', files: PY, re: /\bexcept(?:\s+Exception)?(?:\s+as\s+\w+)?\s*:\s*\n?\s*pass\b/g, severity: 'Low', category: 'AI-Generated Smells', cwe: 'CWE-390', confidence: 85,
    explanation: 'Failures disappear here, so users see wrong results with no trace of why.', recommendation: 'Catch the specific error, and log or re-raise it.' },
  { title: 'Failure reported as success', files: JS, re: /catch\s*(?:\([^)\n]*\))?\s*\{[^}]{0,300}?(?:\breturn\s+true\b|success\s*:\s*true|\.status\(200\))/g, severity: 'Medium', category: 'AI-Generated Smells', cwe: 'CWE-393', confidence: 78,
    explanation: 'The error path returns a success result, so callers and users believe the operation worked.', recommendation: 'Return an error status or rethrow.' },
  { title: 'Error only written to the console', files: JS, re: /catch\s*\(\s*\w+[^)\n]*\)\s*\{\s*console\.(?:log|error|warn)\([^;{}]{0,200}\)\s*;?\s*\}/g, severity: 'Low', category: 'AI-Generated Smells', cwe: 'CWE-390', confidence: 60,
    explanation: 'After logging, the code carries on as if nothing failed, so the user is never told.', recommendation: 'Show an error state, return an error response, or rethrow.' },
  { title: 'Sensitive value written to the log', files: /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|php)$/i, re: /\b(?:console\.(?:log|info|debug|warn|error)|logger?\.\w+|print|error_log|var_dump)\s*\(([^;\n]{1,300})/g, test: (m) => SENSITIVE.test(withoutStrings(m[1]!)), severity: 'Medium', category: 'Security', cwe: 'CWE-532', confidence: 74,
    explanation: 'Passwords or tokens end up in log files, where more people and systems can read them.', recommendation: 'Remove the value from the log line, or log only an ID.', fix: (l) => (/^\s*console\.\w+\(.*\);?\s*$/.test(l) ? '' : l) },
  { title: 'Unfinished security step', re: /(?:\/\/|#|\/\*|--|<!--)\s*(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,100}\b(?:auth|secur|valid|permission|sanitiz|escap|encrypt|hash|token|password|admin|rate.?limit|check|verify)/gi, raw: true, severity: 'Medium', category: 'AI-Generated Smells', cwe: 'CWE-1177', confidence: 68,
    explanation: 'A comment marks a security or validation step as not done yet.', recommendation: 'Implement the step before release, or block the code path.' },
  { title: 'Function throws "not implemented"', files: CODE, re: /\bthrow\s+(?:new\s+)?\w*(?:Error|Exception)\(\s*["'`][^"'`\n]{0,80}\b(?:not\s+(?:yet\s+)?implemented|unimplemented|implement\s+(?:me|this)|todo)\b|\braise\s+NotImplementedError\b/gi, severity: 'Medium', category: 'AI-Generated Smells', cwe: null, confidence: 80,
    explanation: 'The code compiles and looks complete, but fails as soon as someone uses it.', recommendation: 'Write the function, or remove the button, route or menu item that reaches it.' },
  { title: 'Unfinished code marked TODO', re: /(?:\/\/|#|\/\*)\s*(?:TODO|FIXME)\b[^\n]{0,60}\b(?:implement|finish|complete|wire\s+up|hook\s+up|connect|replace\s+with)\b/gi, raw: true, severity: 'Low', category: 'AI-Generated Smells', cwe: null, confidence: 72,
    explanation: 'A comment says this code still has to be written.', recommendation: 'Finish it before release, or move it to your issue tracker and hide the feature.' },
  { title: 'Local or test address in the code', files: DEPLOYED, re: /["'`](?:https?|wss?):\/\/(?:(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b|[\w.-]*\b(?:staging|stage|uat|sandbox|dev|test)[.-][\w-]+\.[a-z])[^"'`\n]*["'`]/gi, unless: /process\.env|import\.meta|getenv|environ|console\.|\blog(?:ger)?\b|cors|origin|example\./i, severity: 'Medium', category: 'AI-Generated Smells', cwe: null, confidence: 70,
    explanation: 'This works on the developer\'s computer, but calls the wrong place once the app is deployed.', recommendation: 'Read the address from an environment variable, and stop at startup when it is missing.', example: "const API_URL = import.meta.env.VITE_API_URL;\nif (!API_URL) throw new Error('VITE_API_URL is not set');" },
  { title: 'Placeholder code left in place', re: /(?:\/\/|#|\/\*)\s*(?:\.\.\.\s*(?:rest of|existing|your)|(?:your|add your|insert) (?:code|logic|implementation) (?:here|goes)|in a real (?:app|application|world)|for (?:demo|simplicity)(?: purposes)?|(?:mock|dummy|fake) (?:data|implementation|response))/gi, raw: true, severity: 'Low', category: 'AI-Generated Smells', cwe: null, confidence: 65,
    explanation: 'The comment says this code stands in for the real thing, which is typical of generated code that was never finished.', recommendation: 'Replace it with the real behavior, or remove the feature.' },

  // ---------- Performance ----------
  { title: 'All rows loaded without a limit', files: JS, re: /\.findMany\(\s*\)|\.find\(\s*(?:\{\s*\})?\s*\)(?!\s*\.(?:limit|skip|sort\([^)]*\)\.limit))(?=\s*;)|(["'`])\s*SELECT\s+(?!COUNT|SUM|MAX|MIN|AVG)[\w*.,\s]{1,200}?\sFROM\s+\w+(?:\s+ORDER\s+BY\s+[\w.,\s]{1,80})?\s*;?\s*\1|\bgetDocs\(\s*collection\(|\bonSnapshot\(\s*collection\(|\.collection\([^()\n]*\)\.(?:get\(\)|onSnapshot\()/gi, severity: 'Low', category: 'Performance', cwe: 'CWE-770', confidence: 62,
    explanation: 'The query returns the whole table, so it slows down and uses more memory as data grows.', recommendation: 'Add pagination with a maximum page size.', example: 'const rows = await db.order.findMany({ take: 50, skip: page * 50, orderBy: { id: \'desc\' } });' },
  { title: 'File read blocks the server', files: JS, re: /=>\s*\{[^{}]{0,300}\b(?:readFileSync|writeFileSync|execSync|pbkdf2Sync)\(/g, test: (_m, code) => /\b(?:express|fastify|router)\b/i.test(code), severity: 'Low', category: 'Performance', cwe: 'CWE-1322', confidence: 60,
    explanation: 'Synchronous calls stop every other request until they finish.', recommendation: 'Use the promise version with await.' },
];

const ALL = [...RULES, ...MORE_RULES];
const MAX_PER_RULE_AND_FILE = 5;

/** How many pattern rules look at files with this name. */
export const rulesFor = (file: string): number => ALL.filter((r) => !r.files || r.files.test(file)).length;

export function scanFile(file: SourceFile): RawFinding[] {
  if (!isAuditable(file)) return [];
  const findings: RawFinding[] = [];
  const raw = file.content;
  const code = maskComments(file.path, raw);
  const lineOf = lineFinder(raw);
  const lines = raw.split('\n');
  let redacted: string[] | null = null;
  for (const rule of ALL) {
    if (rule.files && !rule.files.test(file.path)) continue;
    let count = 0;
    let previous = 0;
    for (const m of (rule.raw ? raw : code).matchAll(rule.re)) {
      // Point at the first visible character, not at whitespace the pattern allowed for.
      const line = lineOf(m.index + (m[0].match(/^[\s;]*/)?.[0].length ?? 0));
      const text = lines[line - 1] ?? '';
      if (rule.unless?.test(text) || (rule.test && !rule.test(m, code, raw, file.path))) continue;
      if (line === previous) continue;
      previous = line;
      if (++count > MAX_PER_RULE_AND_FILE) break;
      let fix: RawFinding['fix'] = null;
      if (rule.fix) {
        const after = rule.fix(text);
        redacted ??= redactSecrets(file).content.split('\n');
        if (after !== text && redacted[line - 1] === text) fix = { before: text, after, startLine: line };
      }
      findings.push(finding(rule, file.path, line, fix));
    }
  }
  return findings;
}

// ---------- Checks that need to see a whole route ----------

export const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const PRIVATE_PATH = /\/(?:admin|users?|accounts?|profiles?|orders?|invoices?|payments?|billing|settings|me|customers?|messages?|reports?)(?:\/|$)/i;
export const VALIDATES = /(?<!JSON)\.(?:safeParse|safeParseAsync|parse|parseAsync|validate|validateSync|validateAsync)\(|\b(?:validationResult|checkSchema|celebrate|joi|zod|yup|ajv|\w*[sS]chema|validat\w+)\b|typeof\s|new URL\(|Number\.is|isEmail|assert|\$request->validate/i;
/** if (!email || ...) counts as a presence check. */
const checksField = (r: Route) => new RegExp("if\\s*\\([^)\\n]*!\\s*(?:req\\.body|body|" + r.bodyFields!.join('|') + ")\\b").test(r.handler);
export const OWNERSHIP = /\b(?:req|request)\.(?:user|auth|session)\b|currentUser|session\??\.user|user_?id|owner|uid|tenant/i;
const EXPRESS_AUTH = "router.post('/orders', requireAuth, async (req, res) => { /* ... */ });";

export function scanRoutes(routes: Route[]): RawFinding[] {
  const findings: RawFinding[] = [];
  const limited = routes.some((r) => /rate_?limit|limiter|throttle|slowDown/i.test(r.handler));
  for (const route of routes) {
    if (route.method === 'PAGE') continue;
    const r = route.impl ? { ...route, handler: `${route.handler}\n${route.impl.code}`, inline: true } : route;
    const name = `${r.method} ${r.path}`;
    const write = WRITE.has(r.method);
    const isPublic = PUBLIC_ROUTE.test(r.path);
    const admin = /\/admin(?:\/|$)/i.test(r.path);
    if (!r.authHint && !isPublic && (write || PRIVATE_PATH.test(r.path))) {
      findings.push(finding({
        title: `No access check seen on ${name}`, severity: admin || write ? 'High' : 'Medium', category: 'Security', cwe: 'CWE-862',
        // A handler defined elsewhere may do the check itself.
        confidence: r.inline ? (admin ? 85 : 70) : 48,
        explanation: `No sign-in middleware or user check was found on this route${r.inline ? '' : ', but its handler is defined in another function that may do it'}. If it is missing, anyone can call it.`,
        recommendation: 'Add authentication middleware to the route or its router, and check the role for admin routes. If the route is meant to be public, mark this as Ignored.',
        example: r.file.endsWith('.py') ? '@app.post("/orders")\n@login_required\ndef create_order(): ...' : r.file.endsWith('.cs') ? '[Authorize]\n[HttpPost]\npublic IActionResult Create(...)' : r.file.endsWith('.php') ? "Route::post('/orders', [OrderController::class, 'store'])->middleware('auth');" : EXPRESS_AUTH,
      }, r.file, r.line));
    }
    if (r.authHint && r.inline && r.path.includes(':') && !admin && /\b(?:params|request)\b/.test(r.handler) && /find|select|update|delete|get|query|doc\(/i.test(r.handler.slice(r.handler.indexOf('=>') + 2)) && !OWNERSHIP.test(r.handler)) {
      findings.push(finding({
        title: `No ownership check seen on ${name}`, severity: 'High', category: 'Security', cwe: 'CWE-639', confidence: 62,
        explanation: 'The record is chosen by the ID in the address, and the handler never compares it with the signed-in user. Changing the ID may show or change another person\'s data.',
        recommendation: 'Include the signed-in user in the query, and return 404 when nothing matches.',
        example: 'const order = await db.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });\nif (!order) return res.status(404).end();',
      }, r.file, r.line));
    }
    if (write && r.bodyFields?.length && r.inline && !VALIDATES.test(r.handler) && !checksField(r)) {
      findings.push(finding({
        title: `Input is not validated on ${name}`, severity: 'Medium', category: 'Logic/Edge Cases', cwe: 'CWE-20', confidence: 62,
        explanation: `The handler uses ${r.bodyFields.slice(0, 5).join(', ')} without checking type, length or presence. Missing or odd values can crash it or be saved as they are.`,
        recommendation: 'Validate the body with a schema before using it, and answer 400 when it does not match.',
        example: `const Body = z.object({\n${r.bodyFields.slice(0, 5).map((f) => `  ${f}: z.string().min(1).max(200),`).join('\n')}\n});\nconst input = Body.safeParse(req.body);\nif (!input.success) return res.status(400).json({ error: 'Invalid input' });`,
      }, r.file, r.line));
    }
    if (r.method === 'POST' && LOGIN_ROUTE.test(r.path) && !limited) {
      findings.push(finding({
        title: `No rate limit seen on ${name}`, severity: 'Medium', category: 'Security', cwe: 'CWE-307', confidence: 55,
        explanation: 'Without a limit, attackers can try passwords as fast as the server answers.',
        recommendation: 'Limit attempts per address and per account.',
        example: "import { rateLimit } from 'express-rate-limit';\nrouter.post('/login', rateLimit({ windowMs: 15 * 60_000, limit: 10 }), login);",
      }, r.file, r.line));
    }
  }
  return findings;
}

/** All static rules. Pauses between files so a large scan does not block other requests. */
export async function scanStatic(files: SourceFile[], routes: Route[], signal?: AbortSignal): Promise<RawFinding[]> {
  const findings: RawFinding[] = [];
  let since = Date.now();
  // Rate limiting is usually applied in one place, so look for it across the project.
  const limited = files.some((f) => /express-rate-limit|rate-limiter-flexible|@upstash\/ratelimit|flask_limiter|slowapi|throttle:/.test(f.content));
  for (const file of files) {
    findings.push(...scanFile(file), ...scanLogic(file));
    if (Date.now() - since > 40) {
      await new Promise((r) => setImmediate(r));
      if (signal?.aborted) throw new Error('aborted');
      since = Date.now();
    }
  }
  findings.push(...foreignKeys(files));
  findings.push(...scanRouteLogic(routes, projectInfo(files)));
  findings.push(...scanRoutes(routes).filter((f) => !(limited && f.cwe === 'CWE-307')));
  return findings;
}
