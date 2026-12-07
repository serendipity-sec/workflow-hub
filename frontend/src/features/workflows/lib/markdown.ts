/**
 * Safe, dependency-free Markdown parser producing a typed AST for React
 * rendering without `dangerouslySetInnerHTML`.
 *
 * Raw HTML tags are never interpreted and stay plain text nodes. Links are
 * restricted to `http:` / `https:` URLs without embedded credentials.
 */

export type MarkdownInline =
  | { type: 'text'; value: string }
  | { type: 'code'; value: string }
  | { type: 'strong'; children: MarkdownInline[] }
  | { type: 'em'; children: MarkdownInline[] }
  | { type: 'link'; href: string; label: string };

export type MarkdownBlock =
  | { type: 'heading'; level: 1 | 2 | 3 | 4; children: MarkdownInline[] }
  | { type: 'paragraph'; children: MarkdownInline[] }
  | { type: 'code'; language: string; value: string }
  | {
      type: 'list';
      ordered: boolean;
      /** Starting item number when an ordered list does not begin at 1. */
      start?: number;
      items: MarkdownInline[][];
    }
  | { type: 'blockquote'; children: MarkdownInline[] }
  | { type: 'hr' };

function hasForbiddenUrlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return true;
  }
  return /\s/.test(value);
}

/**
 * Normalizes and validates http/https web URLs without embedded credentials
 * or control/whitespace characters. Returns canonical `URL.href` or `null`.
 */
export function normalizeSafeMarkdownUrl(raw: string): string | null {
  const value = raw.trim();
  if (!value || hasForbiddenUrlChar(value)) return null;
  try {
    const parsed = new URL(value);
    if (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.hostname !== '' &&
      parsed.username === '' &&
      parsed.password === ''
    ) {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

/** Allows only http/https web URLs without embedded credentials or control chars. */
export function isSafeMarkdownUrl(raw: string): boolean {
  return normalizeSafeMarkdownUrl(raw) !== null;
}

function pushText(nodes: MarkdownInline[], text: string) {
  if (!text) return;
  const last = nodes[nodes.length - 1];
  if (last && last.type === 'text') {
    last.value += text;
  } else {
    nodes.push({ type: 'text', value: text });
  }
}

type LinkCursors = {
  openBracket: number;
  closeBracket: number;
  openParen: number;
  closeParen: number;
};

function createLinkCursors(): LinkCursors {
  return { openBracket: 0, closeBracket: 0, openParen: 0, closeParen: 0 };
}

function advanceToken(
  source: string,
  cached: number,
  token: string,
  from: number,
): number {
  return cached === -1 || cached >= from ? cached : source.indexOf(token, from);
}

/**
 * Matches a `[label](url)` link starting at `i` (`source[i] === '['`) in
 * amortized O(1) using monotonically advancing delimiter cursors.
 */
function matchLinkSpan(
  source: string,
  i: number,
  cursors: LinkCursors,
): { label: string; rawUrl: string; end: number } | null {
  cursors.closeBracket = advanceToken(source, cursors.closeBracket, ']', i + 1);
  if (
    cursors.closeBracket <= i + 1 ||
    source[cursors.closeBracket + 1] !== '('
  ) {
    return null;
  }
  cursors.openBracket = advanceToken(source, cursors.openBracket, '[', i + 1);
  if (
    cursors.openBracket !== -1 &&
    cursors.openBracket < cursors.closeBracket
  ) {
    return null;
  }
  const urlStart = cursors.closeBracket + 2;
  cursors.closeParen = advanceToken(source, cursors.closeParen, ')', urlStart);
  if (cursors.closeParen <= urlStart) return null;
  let urlEnd = cursors.closeParen;
  cursors.openParen = advanceToken(source, cursors.openParen, '(', urlStart);
  if (cursors.openParen !== -1 && cursors.openParen < urlEnd) {
    const outerClose = source.indexOf(')', urlEnd + 1);
    if (outerClose !== -1) {
      cursors.closeParen = outerClose;
      urlEnd = outerClose;
    }
  }
  return {
    label: source.slice(i + 1, cursors.closeBracket),
    rawUrl: source.slice(urlStart, urlEnd).trim(),
    end: urlEnd + 1,
  };
}

/**
 * Collects atomic inline spans (closed `` `...` `` code spans and `[label](url)`
 * links) in linear time so emphasis delimiter search never terminates inside a
 * code span or link, and backticks inside link spans never pair with later ones.
 */
function collectProtectedSpans(source: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  if (!source.includes('`') && !source.includes('[')) return spans;
  const linkCursors = createLinkCursors();
  let i = 0;
  while (i < source.length) {
    if (source[i] === '`') {
      const close = source.indexOf('`', i + 1);
      if (close > i + 1) {
        spans.push([i, close]);
        i = close + 1;
        continue;
      }
      i += 1;
      continue;
    }
    if (source[i] === '[') {
      const link = matchLinkSpan(source, i, linkCursors);
      if (link) {
        spans.push([i, link.end - 1]);
        i = link.end;
        continue;
      }
    }
    i += 1;
  }
  return spans;
}

/** Parses inline code, bold, italic, and safe http(s) links in linear time. */
export function parseInline(source: string, depth = 0): MarkdownInline[] {
  const nodes: MarkdownInline[] = [];
  let i = 0;

  // Monotonically advancing delimiter cursors prevent quadratic rescanning on
  // adversarial inputs such as repeated unclosed `[` or `*` sequences.
  const protectedSpans = collectProtectedSpans(source);
  const linkCursors = createLinkCursors();
  const boldSpanCursor = { index: 0 };
  const starSpanCursor = { index: 0 };
  let nextBacktick = 0;
  let nextBold = 0;
  let nextStar = 0;

  const advance = (cached: number, token: string, from: number): number =>
    advanceToken(source, cached, token, from);

  const advanceOutsideProtected = (
    cached: number,
    token: string,
    from: number,
    cursor: { index: number },
  ): number => {
    let pos = advance(cached, token, from);
    while (pos !== -1 && cursor.index < protectedSpans.length) {
      const [start, end] = protectedSpans[cursor.index];
      if (end < pos) {
        cursor.index += 1;
        continue;
      }
      if (start < pos && pos < end) {
        pos = source.indexOf(token, end + 1);
        cursor.index += 1;
        continue;
      }
      break;
    }
    return pos;
  };

  while (i < source.length) {
    // 1. Inline code: `...`
    if (source[i] === '`') {
      nextBacktick = advance(nextBacktick, '`', i + 1);
      if (nextBacktick > i + 1) {
        nodes.push({ type: 'code', value: source.slice(i + 1, nextBacktick) });
        i = nextBacktick + 1;
        continue;
      }
    }

    // 2. Link: [label](url) (rejects nested `[` inside label; supports one balanced paren pair in URL)
    if (source[i] === '[') {
      const link = matchLinkSpan(source, i, linkCursors);
      if (link) {
        const safeHref = normalizeSafeMarkdownUrl(link.rawUrl);
        if (safeHref !== null) {
          nodes.push({ type: 'link', href: safeHref, label: link.label });
        } else {
          // Unsafe protocol (javascript:, data:, vbscript:, etc.) stays plain text.
          pushText(nodes, link.label);
        }
        i = link.end;
        continue;
      }
    }

    // 3. Bold: **...** (skips delimiters inside inline code spans and links)
    if (depth < 4 && source.startsWith('**', i)) {
      nextBold = advanceOutsideProtected(nextBold, '**', i + 2, boldSpanCursor);
      if (nextBold > i + 2) {
        nodes.push({
          type: 'strong',
          children: parseInline(source.slice(i + 2, nextBold), depth + 1),
        });
        i = nextBold + 2;
        continue;
      }
    }

    // 4. Italic: *...* (skips delimiters inside inline code spans and links)
    if (depth < 4 && source[i] === '*' && !source.startsWith('**', i)) {
      nextStar = advanceOutsideProtected(nextStar, '*', i + 1, starSpanCursor);
      if (nextStar > i + 1) {
        nodes.push({
          type: 'em',
          children: parseInline(source.slice(i + 1, nextStar), depth + 1),
        });
        i = nextStar + 1;
        continue;
      }
    }

    pushText(nodes, source[i]);
    i += 1;
  }

  return nodes;
}

const HEADING_RE = /^(#{1,6})\s+(.+)$/;
const UNORDERED_RE = /^[-*+]\s+(.+)$/;
const ORDERED_RE = /^(\d+)\.\s+(.+)$/;
const HR_RE = /^(?:-{3,}|\*{3,}|_{3,})$/;
const FENCE_RE = /^```([A-Za-z0-9_+-]*)\s*$/;
const FENCE_CLOSE_RE = /^`{3,}\s*$/;

function isBlockStarter(trimmed: string): boolean {
  return (
    FENCE_RE.test(trimmed) ||
    HEADING_RE.test(trimmed) ||
    HR_RE.test(trimmed) ||
    trimmed.startsWith('>') ||
    UNORDERED_RE.test(trimmed) ||
    ORDERED_RE.test(trimmed)
  );
}

/** Parses Markdown text into safe block AST nodes. Raw HTML is never executed. */
export function parseMarkdown(source: string): MarkdownBlock[] {
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fence = FENCE_RE.exec(trimmed);
    if (fence) {
      const language = fence[1] ?? '';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !FENCE_CLOSE_RE.test(lines[i].trim())) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ type: 'code', language, value: codeLines.join('\n') });
      continue;
    }

    // Horizontal rule
    if (HR_RE.test(trimmed)) {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    // Heading (# .. ######, clamped to levels 1..4 so SafeMarkdown renders h3..h6)
    const heading = HEADING_RE.exec(trimmed);
    if (heading) {
      const clampedLevel = Math.min(heading[1].length, 4) as 1 | 2 | 3 | 4;
      blocks.push({
        type: 'heading',
        level: clampedLevel,
        children: parseInline(heading[2].trim()),
      });
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push({
        type: 'blockquote',
        children: parseInline(quoteLines.join(' ').trim()),
      });
      continue;
    }

    // Unordered list
    if (UNORDERED_RE.test(trimmed)) {
      const items: MarkdownInline[][] = [];
      while (i < lines.length) {
        const match = UNORDERED_RE.exec(lines[i].trim());
        if (!match) break;
        items.push(parseInline(match[1]));
        i += 1;
      }
      blocks.push({ type: 'list', ordered: false, items });
      continue;
    }

    // Ordered list
    const firstOrdered = ORDERED_RE.exec(trimmed);
    if (firstOrdered) {
      const startNum = Number(firstOrdered[1]);
      const start =
        Number.isSafeInteger(startNum) && startNum !== 1 ? startNum : undefined;
      const items: MarkdownInline[][] = [];
      while (i < lines.length) {
        const match = ORDERED_RE.exec(lines[i].trim());
        if (!match) break;
        items.push(parseInline(match[2]));
        i += 1;
      }
      blocks.push(
        start !== undefined
          ? { type: 'list', ordered: true, start, items }
          : { type: 'list', ordered: true, items },
      );
      continue;
    }

    // Paragraph
    const paragraphLines: string[] = [];
    while (i < lines.length) {
      const current = lines[i].trim();
      if (!current || (paragraphLines.length > 0 && isBlockStarter(current))) {
        break;
      }
      paragraphLines.push(current);
      i += 1;
    }
    blocks.push({
      type: 'paragraph',
      children: parseInline(paragraphLines.join(' ')),
    });
  }

  return blocks;
}
