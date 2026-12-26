import type { SourceFile } from './fileFilter.js';
import { closing, commas, lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import { finding } from './rule.js';
import type { RawFinding } from './secretScanner.js';
import type { Rule } from './staticRules.js';

/** Rules for C#, for ORM escape hatches, and for changes to a database. */
const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;
const CS = /\.(?:cs|cshtml|razor)$/i;
const PY = /\.py$/i;
const PHP = /\.php$/i;
/** SQL files, and migrations written in a programming language. */
const MIGRATION = /\.sql$|(?:^|\/)(?:migrations?|migrate|versions)\/.*\.(?:[cm]?[jt]s|py|php|cs|rb)$/i;

const SQL_WHY = 'A value is placed inside a SQL statement as text. If any part comes from a request, an attacker can change the query.';
const DATA = 'Logic/Edge Cases' as const;

/** A step that undoes a migration is expected to remove things. */
function isRollback(file: string, index: number, code: string, raw: string): boolean {
  if (/(?:^|[/._-])(?:down|rollback|undo|revert)(?:[/._-]|$)/i.test(file)) return true;
  if (/\.sql$/i.test(file)) return /--\s*(?:\+\w+\s+|migrate:)?down\b/i.test(raw.slice(0, index));
  const steps = [...code.slice(0, index).matchAll(/\b(up|down|upgrade|downgrade|change|forwards|backwards)\b\s*(?:[=:]\s*(?:async\s*)?(?:function\b)?\s*)?\(/gi)];
  return /^(?:down|downgrade|backwards)$/i.test(steps.at(-1)?.[1] ?? '');
}
/** SQLite rebuilds a table by copying it, dropping the old one and renaming the copy. Reset scripts create it again. */
function isReplaced(m: RegExpMatchArray, code: string, file: string): boolean {
  const name = /(?:TABLE\s+(?:IF\s+EXISTS\s+)?)["`[]?(?:\w+["`\]]?\.["`[]?)?(\w+)/i.exec(m[0])?.[1];
  if (!name) return false;
  const rest = code.slice(m.index);
  if (new RegExp(`RENAME\\s+TO\\s+["\`[]?${name}\\b`, 'i').test(rest)) return true;
  return !/migrat/i.test(file) && new RegExp(`CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["\`[]?(?:\\w+["\`\\]]?\\.["\`[]?)?${name}\\b`, 'i').test(rest);
}

export const MORE_RULES: Rule[] = [
  // ---------- Database migrations ----------
  { title: 'Migration deletes a whole table', files: MIGRATION, re: /\bDROP\s+(?:TABLE\s+(?:IF\s+EXISTS\s+)?["`[]?[\w."`[\]]+|SCHEMA\b|DATABASE\b)|\bTRUNCATE\s+(?:TABLE\s+)?\w+|(?:\b|\.)(?:dropTable|dropTableIfExists|dropIfExists|drop_table|DropTable|DeleteModel)\s*\(/gi,
    test: (m, code, raw, file) => !isRollback(file, m.index!, code, raw) && !isReplaced(m, code, file), severity: 'High', category: DATA, cwe: null, confidence: 72,
    explanation: 'Every row in the table is lost as soon as this runs. Undoing the release does not bring the data back.', recommendation: 'Make a backup, release code that no longer uses the table first, and delete it in a later release.',
    example: '-- Release 1: stop using the table, keep the data\nALTER TABLE old_orders RENAME TO old_orders_unused;\n-- Release 2, after checking a backup\nDROP TABLE old_orders_unused;' },
  { title: 'Migration deletes a column', files: MIGRATION, re: /\bALTER\s+TABLE\s+[^;]{1,300}?\bDROP\s+(?:COLUMN\s+(?:IF\s+EXISTS\s+)?|(?!COLUMN\b|CONSTRAINT\b|INDEX\b|KEY\b|PRIMARY\b|FOREIGN\b|CHECK\b|DEFAULT\b|NOT\b|EXPRESSION\b|IDENTITY\b|PARTITION\b|POLICY\b))["`[]?\w+|(?:\b|\.)(?:dropColumns?|removeColumn|drop_column|remove_column|DropColumn|RemoveField)\s*\(/gi,
    test: (m, code, raw, file) => !isRollback(file, m.index!, code, raw), severity: 'Medium', category: DATA, cwe: null, confidence: 74,
    explanation: 'The values are lost, and the version of the app that is still running during the release fails when it reads the column.', recommendation: 'Release code that no longer reads the column first. Delete the column in the next release, after a backup.' },
  { title: 'Required column added without a default', files: /\.sql$/i, re: /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?["`[]?(?!CONSTRAINT\b|PRIMARY\b|UNIQUE\b|FOREIGN\b|CHECK\b|INDEX\b|KEY\b)\w+["`\]]?\s+[A-Za-z][^;,]{0,80}?\bNOT\s+NULL\b(?![^;,]*\b(?:DEFAULT|GENERATED|IDENTITY)\b)/gi, unless: /DEFAULT|SERIAL|GENERATED|IDENTITY/i, severity: 'Medium', category: DATA, cwe: null, confidence: 74,
    explanation: 'On a table that already holds rows, the database refuses this change, so the release stops halfway.', recommendation: 'Add the column as optional, fill it in, then make it required. Or give it a default.',
    example: "ALTER TABLE orders ADD COLUMN currency text;\nUPDATE orders SET currency = 'USD' WHERE currency IS NULL;\nALTER TABLE orders ALTER COLUMN currency SET NOT NULL;" },

  // ---------- Raw SQL in ORMs ----------
  { title: 'Raw SQL in a query builder is built from variables', files: JS, re: /\.(?:raw|(?:or|and)?[wW]hereRaw|orderByRaw|groupByRaw|havingRaw|selectRaw|joinRaw|literal|andWhere|orWhere|where|having)\(\s*(?:`[^`]{0,400}?\$\{|(["'])[^\n]{0,300}?\1\s*\+)/g, severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 76,
    explanation: `${SQL_WHY} The query builder does not protect text that is passed to it ready-made.`, recommendation: 'Pass values separately, as bindings or named parameters.', example: "knex('users').whereRaw('lower(email) = ?', [email]);\nqb.where('user.id = :id', { id });" },
  { title: 'Raw SQL in a query builder is built from variables', files: PY, re: /(?:\.raw|\.extra|\bRawSQL|\btext)\(\s*(?:f["']|["'][^"'\n]{0,300}["']\s*(?:%|\+|\.format\())/g, test: (m, code) => /sqlalchemy|django/i.test(code) && /SELECT|INSERT|UPDATE|DELETE|WHERE|=/i.test(code.slice(m.index, m.index! + 200)), severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 76,
    explanation: SQL_WHY, recommendation: 'Pass values as parameters.', example: 'User.objects.raw("SELECT * FROM users WHERE id = %s", [user_id])' },
  { title: 'Raw SQL in a query builder is built from variables', files: PHP, re: /(?:DB::(?:raw|select|statement|unprepared)|(?:->|::)(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw))\(\s*(?:"[^"]{0,400}?\$\w|["'][^"'\n]{0,300}["']\s*\.\s*\$)/g, severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 80,
    explanation: SQL_WHY, recommendation: 'Pass values as the second argument.', example: "User::whereRaw('lower(email) = ?', [$email])->first();" },

  // ---------- C# and .NET ----------
  { title: 'SQL built by string interpolation', files: CS, re: /(?:\$@?|@\$)"[^"]{0,60}?\b(?:SELECT\s[^"]{0,300}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+[\w.[\]]+\s+SET\s|DELETE\s+FROM\s)[^"]{0,400}?\{/gi, unless: /Interpolated|\.(?:FromSql|ExecuteSql|ExecuteSqlAsync|SqlQuery)(?:<[^>]*>)?\s*\(/, severity: 'Critical', category: 'Security', cwe: 'CWE-89', confidence: 84,
    explanation: SQL_WHY, recommendation: 'Use SqlParameter, Dapper parameters, or FromSqlInterpolated.', example: 'using var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = @id", connection);\ncmd.Parameters.AddWithValue("@id", id);' },
  { title: 'Unsafe raw query helper', files: CS, re: /\.(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw)(?:<[^>]*>)?\s*\(\s*(?:\$@?"[^"]*\{|@\$"[^"]*\{|"[^"\n]*"\s*\+)/g, severity: 'High', category: 'Security', cwe: 'CWE-89', confidence: 85,
    explanation: 'The "Raw" helpers of Entity Framework send the text as it is, without turning values into parameters.', recommendation: 'Use the Interpolated version, or pass values as extra arguments.', example: 'var users = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");' },
  { title: 'Shell command built from variables', files: CS, re: /\bProcess\.Start\(\s*(?:\$"|[^;\n]{0,200}(?:"\s*\+|\+\s*"|\$"[^"\n]*\{))|\bArguments\s*=\s*(?:\$"[^"\n]*\{|"[^"\n]*"\s*\+)/g, severity: 'High', category: 'Security', cwe: 'CWE-78', confidence: 74,
    explanation: 'The command line is assembled as text, so input can add options or commands of its own.', recommendation: 'Fill ProcessStartInfo.ArgumentList, one entry per argument.', example: 'var info = new ProcessStartInfo("convert");\ninfo.ArgumentList.Add(inputPath);' },
  { title: 'Unsafe deserialization', files: CS, re: /\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter|ObjectStateFormatter)\b|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)/g, severity: 'High', category: 'Security', cwe: 'CWE-502', confidence: 84,
    explanation: 'Loading this format can create any type and run code chosen by whoever produced the data.', recommendation: 'Use System.Text.Json with fixed types, and leave type names out of the data.' },
  { title: 'Template escaping turned off', files: CS, re: /\bHtml\.Raw\(|\(\s*MarkupString\s*\)|\bValidateInput\(\s*false\s*\)/g, severity: 'Medium', category: 'Security', cwe: 'CWE-79', confidence: 66,
    explanation: 'The value is printed as HTML instead of text.', recommendation: 'Print it with @value, or clean it with an HTML sanitizer first.' },
  { title: 'TLS certificate checks disabled', files: CS, re: /ServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*[^;]{0,120}?(?:=>\s*true|return\s+true)|DangerousAcceptAnyServerCertificateValidator/g, severity: 'High', category: 'Security', cwe: 'CWE-295', confidence: 90,
    explanation: 'Connections accept any certificate and can be intercepted.', recommendation: 'Remove the callback, and trust a specific certificate if you need one.' },
  { title: 'Weak password or signature hash', files: CS, re: /\b(?:MD5|SHA1)\.(?:Create|HashData)\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\b/g, severity: 'Medium', category: 'Security', cwe: 'CWE-328', confidence: 62,
    explanation: 'MD5 and SHA-1 are broken for security use and are far too fast for passwords.', recommendation: 'Use PasswordHasher<T> or Rfc2898DeriveBytes for passwords, and SHA256 or better elsewhere.' },
  { title: 'CORS open to every origin', files: CS, re: /\.AllowAnyOrigin\(\)|SetIsOriginAllowed\(\s*\w+\s*=>\s*true\s*\)/g, severity: 'Medium', category: 'Security', cwe: 'CWE-942', confidence: 76,
    explanation: 'Any website can call this API from a visitor\'s browser.', recommendation: 'List the allowed origins with WithOrigins.' },
  { title: 'Debug mode turned on', files: CS, re: /\.UseDeveloperExceptionPage\(\)/g, test: (m, code) => !/IsDevelopment\(\)/.test(code.slice(Math.max(0, m.index! - 250), m.index)), severity: 'Medium', category: 'Security', cwe: 'CWE-489', confidence: 74,
    explanation: 'Visitors see source code and settings when an error happens.', recommendation: 'Call it only inside if (app.Environment.IsDevelopment()).' },
  { title: 'Database password in the source', files: CS, re: /"[^"\n]*\b(?:Server|Data Source|Host)\s*=[^"\n]*\b(?:Password|Pwd)\s*=\s*[^;"\s{}][^;"\n]{2,}/gi, severity: 'High', category: 'Security', cwe: 'CWE-798', confidence: 84,
    explanation: 'The credential is readable by everyone with access to the code.', recommendation: 'Read the connection string from user secrets or an environment variable, and replace this password.' },
  { title: 'Predictable token from Random', files: CS, re: /\b\w*(?:token|password|otp|secret|code)\w*\s*=\s*[^;\n]{0,80}new\s+Random\(\)/gi, severity: 'High', category: 'Security', cwe: 'CWE-338', confidence: 80,
    explanation: 'Values from Random can be predicted.', recommendation: 'Use RandomNumberGenerator.', example: 'var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));' },
  { title: 'Async method returns void', files: CS, re: /\basync\s+void\s+\w+\s*\((?![^)]*EventArgs)/g, severity: 'Low', category: DATA, cwe: 'CWE-755', confidence: 72,
    explanation: 'Nobody can wait for this method, and an error inside it stops the whole process.', recommendation: 'Return Task instead.' },

  // ---------- Python and PHP ----------
  { title: 'Protection against forged requests turned off', files: PY, re: /@csrf_exempt\b|\bWTF_CSRF_ENABLED["']?\]?\s*=\s*False/g, severity: 'Medium', category: 'Security', cwe: 'CWE-352', confidence: 72,
    explanation: 'Another website can send this request in the name of a signed-in visitor.', recommendation: 'Remove the exemption, or check a signature if another server sends the request.' },
  { title: 'Uploaded file saved under its original name', files: PHP, re: /move_uploaded_file\([^;]{0,200}\$_FILES\[[^\]]+\]\s*\[\s*["']name["']\s*\]/g, severity: 'High', category: 'Security', cwe: 'CWE-434', confidence: 80,
    explanation: 'A visitor can upload a .php file and then open it, which runs their code on the server.', recommendation: 'Check the type, choose the file name yourself, and store uploads outside the web root.' },
  { title: 'Request values turned into variables', files: PHP, re: /\bextract\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/g, severity: 'High', category: 'Security', cwe: 'CWE-915', confidence: 88,
    explanation: 'A visitor can set any variable of the script, such as $isAdmin.', recommendation: 'Read each expected value by name.' },
];

const plain = (s: string) => s.replace(/["`[\]]/g, '').split('.').at(-1)!.toLowerCase();

/** Foreign keys that no index starts with. PostgreSQL, SQL Server and SQLite do not add one on their own. */
export function foreignKeys(files: SourceFile[]): RawFinding[] {
  const keys: { table: string; column: string; file: string; line: number }[] = [];
  const indexed = new Set<string>();
  const cover = (table: string, columns: string) => indexed.add(`${table}.${plain(columns.split(',')[0]!.trim().split(/\s/)[0]!)}`);
  for (const f of files) {
    if (/\.sql$/i.test(f.path)) {
      const code = maskComments(f.path, f.content);
      // MySQL creates the index together with the key.
      if (/\bENGINE\s*=|\bAUTO_INCREMENT\b/i.test(code)) continue;
      const lineOf = lineFinder(code);
      for (const m of code.matchAll(/\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w."`[\]]+)\s*\(/gi)) {
        const table = plain(m[1]!);
        const open = m.index + m[0].length - 1;
        const end = closing(code, open, 50_000);
        if (end < 0) continue;
        const cuts = [open, ...commas(code, open, end), end];
        for (let i = 0; i + 1 < cuts.length; i++) {
          const part = code.slice(cuts[i]! + 1, cuts[i + 1]);
          const text = part.trim();
          const line = lineOf(cuts[i]! + 1 + part.length - part.trimStart().length);
          const whole = /^(?:CONSTRAINT\s+\S+\s+)?(PRIMARY\s+KEY|UNIQUE|FOREIGN\s+KEY)[^(]*\(([^)]*)\)/i.exec(text);
          if (whole) {
            if (/^FOREIGN/i.test(whole[1]!)) keys.push({ table, column: plain(whole[2]!.split(',')[0]!.trim()), file: f.path, line });
            else cover(table, whole[2]!);
            continue;
          }
          const column = plain(text.split(/\s/)[0] ?? '');
          if (/\bPRIMARY\s+KEY\b|\bUNIQUE\b/i.test(text)) indexed.add(`${table}.${column}`);
          if (/\bREFERENCES\b/i.test(text)) keys.push({ table, column, file: f.path, line });
        }
      }
      for (const m of code.matchAll(/\bALTER\s+TABLE\s+(?:ONLY\s+)?([\w."`[\]]+)\s+[^;]{0,200}?\bFOREIGN\s+KEY\s*\(([^)]+)\)/gi)) keys.push({ table: plain(m[1]!), column: plain(m[2]!.split(',')[0]!.trim()), file: f.path, line: lineOf(m.index) });
      for (const m of code.matchAll(/\bCREATE\s+(?:UNIQUE\s+)?(?:CLUSTERED\s+|NONCLUSTERED\s+)?INDEX\b[^;(]*?\bON\s+(?:ONLY\s+)?([\w."`[\]]+)\s*(?:USING\s+\w+\s*)?\(([^)]+)\)/gi)) cover(plain(m[1]!), m[2]!);
    } else if (/\.prisma$/i.test(f.path)) {
      const code = maskComments(f.path, f.content);
      if (/provider\s*=\s*"(?:mysql|mongodb)"/.test(code)) continue;
      const lineOf = lineFinder(code);
      for (const m of code.matchAll(/^\s*model\s+(\w+)\s*\{([\s\S]*?)^\s*\}/gm)) {
        const table = m[1]!.toLowerCase();
        for (const i of m[2]!.matchAll(/@@(?:index|unique|id)\(\s*(?:fields:\s*)?\[([^\]]+)\]/g)) cover(table, i[1]!);
        for (const i of m[2]!.matchAll(/^\s*(\w+)\s+[^\n]*@(?:unique|id)\b/gm)) indexed.add(`${table}.${i[1]!.toLowerCase()}`);
        for (const i of m[2]!.matchAll(/@relation\([^)\n]*fields:\s*\[\s*(\w+)/g)) keys.push({ table, column: i[1]!.toLowerCase(), file: f.path, line: lineOf(m.index + m[0].indexOf(m[2]!) + i.index) });
      }
    }
  }
  const seen = new Set<string>();
  return keys.filter((k) => { const id = `${k.table}.${k.column}`; return !indexed.has(id) && !seen.has(id) && seen.add(id); }).slice(0, 40).map((k) => finding({
    title: `Foreign key has no index: ${k.table}.${k.column}`, severity: 'Low', category: 'Performance', cwe: null, confidence: 72,
    explanation: 'Joins on this column, and every delete in the parent table, have to read the whole table. That gets slower as data grows.',
    recommendation: 'Add an index that starts with this column.', example: k.file.endsWith('.prisma') ? `@@index([${k.column}])` : `CREATE INDEX idx_${k.table}_${k.column} ON ${k.table} (${k.column});`,
  }, k.file, k.line));
}

/** Weak spots in how TypeScript and its checks are set up. */
export interface StrictnessCounts { anyTypes: number; suppressions: number }
export function typeEscapes(file: SourceFile): StrictnessCounts & { nocheck: number[]; ignores: number[] } {
  const bare = maskStrings(maskComments(file.path, file.content));
  const lineOf = lineFinder(file.content);
  const lines = (re: RegExp) => [...file.content.matchAll(re)].map((m) => lineOf(m.index));
  const nocheck = lines(/(?:\/\/|\/\*)\s*(?:@ts-nocheck\b|eslint-disable\s*(?:\*\/|$))/gm);
  const ignores = lines(/(?:\/\/|\/\*)\s*@ts-ignore\b/g);
  return {
    anyTypes: /\.[cm]?tsx?$/.test(file.path) ? (bare.match(/(?::|\bas|<|,|\|)\s*any\b(?!\s*[:(])/g) ?? []).length : 0,
    suppressions: ignores.length + nocheck.length + lines(/(?:\/\/|\/\*)\s*(?:@ts-expect-error|eslint-disable(?:-next-line|-line|\s+[\w@]))/g).length,
    nocheck, ignores,
  };
}
