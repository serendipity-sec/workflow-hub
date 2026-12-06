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

function collectClosedCodeSpans(source: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  if (!source.includes('`')) return spans;
  let pos = source.indexOf('`');
  while (pos !== -1) {
    const close = source.indexOf('`', pos + 1);
    if (close === -1) break;
    if (close > pos + 1) {
      spans.push([pos, close]);
      pos = source.indexOf('`', close + 1);
    } else {
      pos = source.indexOf('`', pos + 1);
    }
  }
  return spans;
}

/** Parses inline code, bold, italic, and safe http(s) links in linear time. */
export function parseInline(source: string, depth = 0): MarkdownInline[] {
  const nodes: MarkdownInline[] = [];
  let i = 0;

  // Monotonically advancing delimiter cursors prevent quadratic rescanning on
  // adversarial inputs such as repeated unclosed `[` or `*` sequences.
  const codeSpans = collectClosedCodeSpans(source);
  const boldSpanCursor = { index: 0 };
  const starSpanCursor = { index: 0 };
  let nextBacktick = 0;
  let nextOpenBracket = 0;
  let nextCloseBracket = 0;
  let nextOpenParen = 0;
  let nextCloseParen = 0;
  let nextBold = 0;
  let nextStar = 0;

  const advance = (cached: number, token: string, from: number): number =>
    cached === -1 || cached >= from ? cached : source.indexOf(token, from);

  const advanceOutsideCode = (
    cached: number,
    token: string,
    from: number,
    cursor: { index: number },
  ): number => {
    let pos = advance(cached, token, from);
    while (pos !== -1 && cursor.index < codeSpans.length) {
      const [start, end] = codeSpans[cursor.index];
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
      nextCloseBracket = advance(nextCloseBracket, ']', i + 1);
      if (nextCloseBracket > i + 1 && source[nextCloseBracket + 1] === '(') {
        nextOpenBracket = advance(nextOpenBracket, '[', i + 1);
        const hasNestedBracket =
          nextOpenBracket !== -1 && nextOpenBracket < nextCloseBracket;
        if (!hasNestedBracket) {
          const urlStart = nextCloseBracket + 2;
          nextCloseParen = advance(nextCloseParen, ')', urlStart);
          if (nextCloseParen > urlStart) {
            let urlEnd = nextCloseParen;
            nextOpenParen = advance(nextOpenParen, '(', urlStart);
            if (nextOpenParen !== -1 && nextOpenParen < urlEnd) {
              const outerClose = source.indexOf(')', urlEnd + 1);
              if (outerClose !== -1) {
                nextCloseParen = outerClose;
                urlEnd = outerClose;
              }
            }
            const label = source.slice(i + 1, nextCloseBracket);
            const rawUrl = source.slice(urlStart, urlEnd).trim();
            const safeHref = normalizeSafeMarkdownUrl(rawUrl);
            if (safeHref !== null) {
              nodes.push({ type: 'link', href: safeHref, label });
            } else {
              // Unsafe protocol (javascript:, data:, vbscript:, etc.) stays plain text.
              pushText(nodes, label);
            }
            i = urlEnd + 1;
            continue;
          }
        }
      }
    }

    // 3. Bold: **...** (skips delimiters inside closed inline code spans)
    if (depth < 4 && source.startsWith('**', i)) {
      nextBold = advanceOutsideCode(nextBold, '**', i + 2, boldSpanCursor);
      if (nextBold > i + 2) {
        nodes.push({
          type: 'strong',
          children: parseInline(source.slice(i + 2, nextBold), depth + 1),
        });
        i = nextBold + 2;
        continue;
      }
    }

    // 4. Italic: *...* (skips delimiters inside closed inline code spans)
    if (depth < 4 && source[i] === '*' && !source.startsWith('**', i)) {
      nextStar = advanceOutsideCode(nextStar, '*', i + 1, starSpanCursor);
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
