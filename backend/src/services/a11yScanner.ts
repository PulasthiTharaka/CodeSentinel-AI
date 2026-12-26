import type { A11yReport, QualityIssue } from '../types.js';
import { lineFinder, maskComments, maskStrings } from '../utils/sourceText.js';
import type { SourceFile } from './fileFilter.js';
import { tagEnd } from './logicRules.js';

const UI_FILE = /\.(?:[jt]sx|html?|vue|svelte|astro|ejs|hbs|php|twig|cshtml)$/i;
const MAX_ISSUES = 200;
const MAX_PER_RULE_AND_FILE = 10;
const MAX_TAGS = 5000;

type Rule = Pick<QualityIssue, 'rule' | 'severity' | 'reference' | 'recommendation'>;
const RULES = {
  alt: { rule: 'Image has no alt text', severity: 'High', reference: 'WCAG 1.1.1', recommendation: 'Describe the image in alt, or use alt="" when it is only decoration.' },
  label: { rule: 'Field has no label', severity: 'High', reference: 'WCAG 1.3.1, 4.1.2', recommendation: 'Add a <label> linked with htmlFor and id, or an aria-label. A placeholder is not a label.' },
  button: { rule: 'Icon button has no name', severity: 'High', reference: 'WCAG 4.1.2', recommendation: 'Add an aria-label that says what the button does.' },
  click: { rule: 'Clickable element does not work with a keyboard', severity: 'High', reference: 'WCAG 2.1.1', recommendation: 'Use a <button>. If that is not possible, add role="button", tabIndex={0} and an onKeyDown handler for Enter and Space.' },
  width: { rule: 'Fixed width can overflow small screens', severity: 'Medium', reference: 'WCAG 1.4.10', recommendation: 'Use w-full with a max-width, or add the fixed width only at a larger breakpoint, such as lg:w-[1200px].' },
  contrast: { rule: 'Text contrast is too low', severity: 'Medium', reference: 'WCAG 1.4.3', recommendation: 'Use a darker text color. Normal text needs a contrast of at least 4.5 to 1.' },
  lang: { rule: 'Page language is not set', severity: 'Medium', reference: 'WCAG 3.1.1', recommendation: 'Add lang to the <html> element, such as lang="en".' },
  viewport: { rule: 'Page has no mobile viewport', severity: 'Medium', reference: 'Responsive', recommendation: 'Add <meta name="viewport" content="width=device-width, initial-scale=1"> to the head.' },
  zoom: { rule: 'Zooming is turned off', severity: 'Medium', reference: 'WCAG 1.4.4', recommendation: 'Remove user-scalable=no and maximum-scale from the viewport tag.' },
  frame: { rule: 'Embedded frame has no title', severity: 'Low', reference: 'WCAG 4.1.2', recommendation: 'Add a title that says what the frame shows.' },
  tabindex: { rule: 'Tab order is overridden', severity: 'Low', reference: 'WCAG 2.4.3', recommendation: 'Use tabIndex 0 or -1, and put elements in the right order in the page.' },
} satisfies Record<string, Rule>;

const has = (tag: string, name: string) => new RegExp(`(?:^|[\\s:])(?::|v-bind:)?${name}(?=[\\s=/>])`, 'i').test(tag);
const attribute = (tag: string, name: string) => tag.match(new RegExp(`(?:^|\\s):?${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|\\{\\s*["'\`]?([^{}"'\`]*)["'\`]?\\s*\\})`, 'i'))?.slice(1).find((v) => v !== undefined);
const CLICK = /(?:^|\s)(?:onClick|onclick|@click|v-on:click|on:click)(?:[.\w|]*)\s*=/;
const KEYS = /(?:onKey(?:Down|Up|Press)|onkey(?:down|up|press)|@key(?:down|up|press)|on:key(?:down|up|press))/;

/** Tailwind grays and yellows that fail 4.5 to 1 on white or near-white. */
const PALE_TEXT = /(?<![\w:-])text-(?:(?:gray|slate|zinc|neutral|stone)-(?:100|200|300|400)|(?:yellow|amber|lime)-(?:100|200|300|400|500)|(?:green|emerald|teal|cyan|sky|orange)-(?:100|200|300|400)|white)(?![\w/-])/;
const LIGHT_BACKGROUND = /(?<![\w:-])bg-(?:white|(?:gray|slate|zinc|neutral|stone|yellow|amber|green|blue|red|sky)-(?:50|100))(?![\w/-])/;

function luminance(hex: string): number | null {
  const h = hex.length === 4 ? [...hex.slice(1)].map((c) => c + c).join('') : hex.slice(1, 7);
  if (!/^[0-9a-f]{6}$/i.test(h)) return null;
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}
export function contrast(a: string, b: string): number | null {
  const [x, y] = [luminance(a), luminance(b)];
  return x === null || y === null ? null : (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

function scanFile(file: SourceFile, report: (rule: Rule, line: number, detail: string) => void): number {
  const jsx = /\.[jt]sx$/i.test(file.path);
  const code = maskComments(file.path, file.content);
  // Tags inside strings are samples, not interface.
  const bare = jsx ? maskStrings(code) : code;
  const lineOf = lineFinder(file.content);
  const linked = new Set([...code.matchAll(/\b(?:htmlFor|for)\s*=\s*(?:["']([^"'\n]+)["']|\{\s*["'`]?([^{}"'`\n]+)["'`]?\s*\})/g)].map((m) => (m[1] ?? m[2])!.trim()));
  let elements = 0;
  let labels = 0;
  for (const m of bare.matchAll(/<(\/?)([A-Za-z][\w.]*)(?=[\s/>])/g)) {
    if (elements > MAX_TAGS) break;
    const raw = m[2]!;
    const name = raw.toLowerCase();
    if (name === 'label') { labels = Math.max(0, labels + (m[1] ? -1 : 1)); if (m[1]) continue; }
    if (m[1]) continue;
    const native = raw === name;
    const end = tagEnd(code, m.index);
    const tag = code.slice(m.index + 1, end);
    const line = lineOf(m.index);
    const spread = /\{\s*\.\.\./.test(tag);
    const named = has(tag, 'aria-label') || has(tag, 'aria-labelledby') || has(tag, 'title');
    if (native || raw === 'Image') elements++;

    if ((native && name === 'img') || raw === 'Image') {
      if (!has(tag, 'alt') && !spread && !/aria-hidden|role=["']presentation/.test(tag)) report(RULES.alt, line, `<${raw}> has no alt attribute.`);
    }
    if (native && (name === 'input' || name === 'select' || name === 'textarea') && !/\btype\s*=\s*["'{]*(?:hidden|submit|button|reset|image)/i.test(tag)) {
      const id = attribute(tag, 'id')?.trim();
      const wraps = labels > 0;
      if (!named && !wraps && !spread && !(id && linked.has(id))) {
        report(RULES.label, line, `<${name}${attribute(tag, 'name') ? ` name="${attribute(tag, 'name')!.slice(0, 40)}"` : ''}> has no label${has(tag, 'placeholder') ? ', only a placeholder that disappears while typing' : ''}.`);
      }
    }
    if (native && name === 'button' && !named && !spread && !tag.endsWith('/>')) {
      const close = code.indexOf('</button>', end);
      const content = close < 0 || close - end > 3000 ? 'text' : code.slice(end, close);
      // What is left after removing tags: any text or expression counts as a name.
      const inner = content.replace(/<title\b[^>]*>[^<]+<\/title>/gi, 'text').replace(/<img\b[^>]*\balt=["'][^"']+["'][^>]*>/gi, 'text').replace(/<[^<>]*(?:=>[^<>]*)*>/g, '').trim();
      if (!inner && content.trim()) report(RULES.button, line, 'The button contains only an icon, so a screen reader says just "button".');
      else if (/^[×✕✖xX+\-<>←→]$/.test(inner)) report(RULES.button, line, `The button says only "${inner}".`);
    }
    if (native && /^(?:div|span|li|td|tr|p|img|section|article|h[1-6]|svg|i|a)$/.test(name) && CLICK.test(tag) && !spread) {
      const link = name === 'a' && has(tag, 'href');
      const stops = /onClick\s*=\s*\{\s*\(?\w*\)?\s*=>\s*\{?\s*\w+\.stopPropagation\(\)\s*;?\s*\}?\s*\}/.test(tag);
      if (!link && !stops && !KEYS.test(tag) && !/aria-hidden|role=["'](?:presentation|none)/.test(tag)) report(RULES.click, line, `<${name}> reacts to clicks but has no keyboard handler${has(tag, 'role') ? '' : ' or role'}.`);
    }

    const classes = attribute(tag, 'class(?:Name)?') ?? tag.match(/class(?:Name)?=\{`([^`]*)`/)?.[1] ?? '';
    const fixed = classes.match(/(?<![\w:-])(?:min-)?w-\[(\d+)(px|rem)\]/);
    const px = fixed ? Number(fixed[1]) * (fixed[2] === 'rem' ? 16 : 1) : Number(tag.match(/\bstyle\s*=\s*(?:\{\{[^}]*?\b|["'][^"']*?(?<![\w-]))(?:minWidth|min-width|width)\s*:\s*["']?(\d{3,5})(?:px)?\b(?!\s*%)/)?.[1] ?? 0);
    if (px >= 420 && !/max-w-(?:full|screen)|\bmaxWidth\b|max-width/.test(tag) && !/overflow-(?:x-)?(?:auto|scroll)|overflowX?\s*:\s*["'](?:auto|scroll)/.test(code.slice(Math.max(0, m.index - 300), end))) {
      report(RULES.width, line, `<${raw}> is ${px} pixels wide at every screen size.`);
    }
    if (PALE_TEXT.test(classes) && LIGHT_BACKGROUND.test(classes) && !/\bdark:bg-/.test(classes)) {
      report(RULES.contrast, line, `${classes.match(PALE_TEXT)![0]} on ${classes.match(LIGHT_BACKGROUND)![0]}.`);
    } else {
      const text = tag.match(/(?:[{\s;"'])color\s*:\s*["']?(#[0-9a-f]{3,6})\b/i)?.[1];
      const back = tag.match(/\bbackground(?:-?color)?\s*:\s*["']?(#[0-9a-f]{3,6})\b/i)?.[1];
      const ratio = text && back ? contrast(text, back) : null;
      if (ratio !== null && ratio < 4.5) report(RULES.contrast, line, `${text} on ${back} has a contrast of ${ratio.toFixed(1)} to 1.`);
    }

    if (name === 'html' && native && !has(tag, 'lang')) report(RULES.lang, line, 'The <html> element has no lang attribute.');
    if (native && name === 'meta' && /user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0)?\b/i.test(tag)) report(RULES.zoom, line, 'People who need larger text cannot zoom in.');
    if (native && name === 'iframe' && !named && !spread) report(RULES.frame, line, 'Screen readers announce the frame without saying what it is.');
    if (native && /\btabindex\s*=\s*["'{]*\s*[1-9]/i.test(tag)) report(RULES.tabindex, line, 'A positive tabIndex makes the keyboard jump around the page.');
  }
  if (/\.html?$/i.test(file.path) && /<head[\s>]/i.test(code) && !/name=["']viewport["']/i.test(code)) report(RULES.viewport, 1, 'Phones will show the desktop layout, zoomed out.');
  return elements;
}

/** Static accessibility and small-screen checks for markup. Colors and layout set elsewhere are not seen. */
export async function scanAccessibility(files: SourceFile[], signal?: AbortSignal): Promise<A11yReport> {
  const issues: QualityIssue[] = [];
  let total = 0;
  let elements = 0;
  let checked = 0;
  for (const file of files) {
    if (!UI_FILE.test(file.path) || /\.(?:test|spec|stories)\./.test(file.path)) continue;
    const counts = new Map<string, number>();
    const n = scanFile(file, (rule, line, detail) => {
      total++;
      const c = (counts.get(rule.rule) ?? 0) + 1;
      counts.set(rule.rule, c);
      if (c <= MAX_PER_RULE_AND_FILE) issues.push({ ...rule, file: file.path, line, detail });
    });
    if (n) checked++;
    elements += n;
    if (checked % 20 === 0) {
      await new Promise((r) => setImmediate(r));
      if (signal?.aborted) throw new Error('aborted');
    }
  }
  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  issues.sort((a, b) => order[a.severity] - order[b.severity]);
  return { filesChecked: checked, elementsChecked: elements, totalIssues: total, issues: issues.slice(0, MAX_ISSUES) };
}
