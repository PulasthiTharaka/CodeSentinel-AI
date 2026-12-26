/** Languages where `#` or `--` starts a comment. Everything else is treated as C-style. */
const HASH = /\.(?:py|rb|sh|bash|ya?ml|toml|php)$/i;
const DASH = /\.sql$/i;
const NOT_C_STYLE = /\.(?:py|rb|sh|bash|ya?ml|toml)$/i;
const MARKUP = /\.(?:vue|svelte|astro|html?|php|hbs|ejs|twig)$/i;

/**
 * Replace comments with spaces, keeping every offset and line break, so rules do not
 * match commented-out code. Strings are kept, because many rules look inside them.
 */
export function maskComments(path: string, src: string): string {
  const hash = HASH.test(path);
  const dash = DASH.test(path);
  const cStyle = !NOT_C_STYLE.test(path);
  const markup = MARKUP.test(path);
  const out: string[] = [];
  let copied = 0;
  const blank = (from: number, to: number) => {
    out.push(src.slice(copied, from), src.slice(from, to).replace(/[^\n]/g, ' '));
    copied = to;
  };
  const endOf = (needle: string, from: number) => { const at = src.indexOf(needle, from); return at < 0 ? src.length : at; };
  /** Last character that was not whitespace; tells a regular expression from a division. */
  let last = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === '"' || c === "'" || c === '`') {
      const multi = c === '`' || dash || (path.endsWith('.py') && src.startsWith(c.repeat(3), i));
      let j = i + 1;
      if (multi && path.endsWith('.py') && src.startsWith(c.repeat(3), i)) j = Math.min(endOf(c.repeat(3), i + 3) + 3, src.length);
      else {
        while (j < src.length && src[j] !== c && (multi || src[j] !== '\n')) j += src[j] === '\\' ? 2 : 1;
        j++;
      }
      i = j - 1;
      last = c;
      continue;
    }
    let end = -1;
    if (cStyle && c === '/' && src[i + 1] === '*') end = Math.min(endOf('*/', i + 2) + 2, src.length);
    else if (cStyle && !dash && c === '/' && src[i + 1] === '/' && src[i - 1] !== ':') end = endOf('\n', i);
    else if (hash && c === '#' && src[i + 1] !== '[' && (i === 0 || /\s/.test(src[i - 1]!))) end = endOf('\n', i);
    else if (dash && c === '-' && src[i + 1] === '-') end = endOf('\n', i);
    else if (markup && src.startsWith('<!--', i)) end = Math.min(endOf('-->', i + 4) + 3, src.length);
    if (end >= 0) {
      blank(i, end);
      i = end - 1;
      continue;
    }
    if (c === '/' && cStyle && !dash && (last === '' || '(,=:[!&|?{};>'.includes(last))) {
      // A regular expression literal: skip it, since it may contain quotes or slashes.
      let j = i + 1;
      let inClass = false;
      while (j < src.length && src[j] !== '\n' && (inClass || src[j] !== '/')) {
        if (src[j] === '\\') j++;
        else if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        j++;
      }
      if (src[j] === '/') { i = j; last = '/'; continue; }
    }
    if (c > ' ') last = c;
  }
  out.push(src.slice(copied));
  return out.join('');
}

/** Fast offset-to-line lookup for one file. */
export function lineFinder(src: string): (index: number) => number {
  const starts = [0];
  for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) starts.push(i + 1);
  return (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid]! <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/**
 * Blank out strings, templates and regular expressions in code whose comments are already
 * masked. Offsets stay the same, so brackets can be counted without being misled by text.
 */
export function maskStrings(code: string): string {
  const out: string[] = [];
  let copied = 0;
  let last = '';
  const blank = (from: number, to: number) => {
    out.push(code.slice(copied, from), code.slice(from, to).replace(/[^\n]/g, ' '));
    copied = to;
  };
  /** End of a template that starts at i, following nested templates inside ${}. */
  const template = (i: number): number => {
    const depth: number[] = [];
    let j = i + 1;
    let text = true;
    for (; j < code.length; j++) {
      const c = code[j];
      if (text) {
        if (c === '\\') j++;
        else if (c === '`') {
          if (!depth.length) return j + 1;
          text = false;
        } else if (c === '$' && code[j + 1] === '{') { depth.push(0); text = false; j++; }
      } else if (c === '`') { text = true; depth.push(-1); }
      else if (c === '{') depth[depth.length - 1]!++;
      else if (c === '}') {
        if (depth[depth.length - 1] === 0) { depth.pop(); text = true; } else depth[depth.length - 1]!--;
      }
      if (!text && depth[depth.length - 1] === -1) depth.pop();
    }
    return code.length;
  };
  for (let i = 0; i < code.length; i++) {
    const c = code[i]!;
    // An apostrophe inside a word is text in JSX or HTML, such as "don't".
    if (c === '"' || c === '`' || (c === "'" && !/[A-Za-z]/.test(code[i - 1] ?? ''))) {
      let end = i + 1;
      if (c === '`') end = template(i);
      else {
        while (end < code.length && code[end] !== c && code[end] !== '\n') end += code[end] === '\\' ? 2 : 1;
        end = Math.min(end + 1, code.length);
      }
      if (end - 1 > i + 1) blank(i + 1, end - 1);
      i = end - 1;
      last = c;
      continue;
    }
    if (c === '/' && (last === '' || '(,=:[!&|?;'.includes(last))) {
      const m = /^\/(?:[^\/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\//.exec(code.slice(i, i + 500));
      if (m) { blank(i + 1, i + m[0].length - 1); i += m[0].length - 1; last = '/'; continue; }
    }
    if (c > ' ') last = c;
  }
  out.push(code.slice(copied));
  return out.join('');
}

/** Index of the bracket that closes the one at `open`, or -1 when it is not within reach. */
export function closing(bare: string, open: number, limit = 20_000): number {
  let depth = 0;
  const end = Math.min(bare.length, open + limit);
  for (let i = open; i < end; i++) {
    const c = bare[i]!;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return i;
  }
  return -1;
}

/** Offsets of the commas that separate the arguments of a call. */
export function commas(bare: string, open: number, end: number): number[] {
  const found: number[] = [];
  let depth = 0;
  for (let i = open; i < end; i++) {
    const c = bare[i]!;
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 1) found.push(i);
  }
  return found;
}

/** Body of the function whose `async`, name or parameters start at `from`. */
export function bodyAfter(bare: string, from: number): [start: number, end: number] | null {
  const near = bare.slice(from, from + 400);
  const paren = near.indexOf('(');
  const arrow = near.indexOf('=>');
  let after = from;
  if (paren >= 0 && (arrow < 0 || paren < arrow)) {
    const close = closing(bare, from + paren, 3000);
    if (close < 0) return null;
    after = close + 1;
  }
  const brace = bare.slice(after, after + 200).indexOf('{');
  if (brace < 0 || !/^\s*(?:[A-Za-z_$][\w$]*\s*=>|(?::[^=;]{0,150})?(?:=>)?)\s*$/.test(bare.slice(after, after + brace).replace(/^\s*async\b/, ''))) return null;
  const end = closing(bare, after + brace);
  return end < 0 ? null : [after + brace, end];
}
