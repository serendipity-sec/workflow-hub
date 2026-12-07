import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { SafeMarkdown } from '../components/SafeMarkdown';
import {
  isSafeMarkdownUrl,
  normalizeSafeMarkdownUrl,
  parseInline,
  parseMarkdown,
} from './markdown';

describe('isSafeMarkdownUrl', () => {
  it('allows only http and https URLs without credentials and normalizes href', () => {
    expect(isSafeMarkdownUrl('https://docs.n8n.io/workflows/')).toBe(true);
    expect(isSafeMarkdownUrl('http://localhost:5678')).toBe(true);
    expect(normalizeSafeMarkdownUrl('https://docs.n8n.io')).toBe(
      'https://docs.n8n.io/',
    );
  });

  it('rejects script, data, file, protocol-relative, mailto, blob, control-char, and credential-bearing URLs', () => {
    expect(isSafeMarkdownUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeMarkdownUrl('JAVASCRIPT:alert(1)')).toBe(false);
    expect(isSafeMarkdownUrl('data:text/html,<script>alert(1)</script>')).toBe(
      false,
    );
    expect(isSafeMarkdownUrl('vbscript:msgbox(1)')).toBe(false);
    expect(isSafeMarkdownUrl('file:///etc/passwd')).toBe(false);
    expect(isSafeMarkdownUrl('//evil.example/payload')).toBe(false);
    expect(isSafeMarkdownUrl('mailto:user@example.com')).toBe(false);
    expect(isSafeMarkdownUrl('blob:https://example.com/1234')).toBe(false);
    expect(isSafeMarkdownUrl('https://user@example.com')).toBe(false);
    expect(isSafeMarkdownUrl('https://user:pass@example.com')).toBe(false);
    expect(isSafeMarkdownUrl('java\nscript:alert(1)')).toBe(false);
    expect(isSafeMarkdownUrl('java\tscript:alert(1)')).toBe(false);
    expect(isSafeMarkdownUrl('https://example.com/\u0000')).toBe(false);
  });
});

describe('parseMarkdown and SafeMarkdown sanitization', () => {
  it('parses headings, lists, code fences, blockquotes, and inline styles', () => {
    const md = [
      '# 로컬 n8n 적용 안내',
      '',
      '먼저 **JSON 파일**을 *가져오기* 하세요. `Webhook` 노드의 URL을 확인합니다.',
      '',
      '1. n8n 편집기를 엽니다.',
      '2. [공식 문서](https://docs.n8n.io/)를 참고합니다.',
      '',
      '- 자격 증명을 새로 연결합니다.',
      '- 테스트 실행으로 확인합니다.',
      '',
      '> 보안 검사 결과를 먼저 확인하세요.',
      '',
      '```bash',
      'n8n start',
      '```',
    ].join('\n');

    const blocks = parseMarkdown(md);
    expect(blocks.map((block) => block.type)).toEqual([
      'heading',
      'paragraph',
      'list',
      'list',
      'blockquote',
      'code',
    ]);

    const html = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: md }),
    );
    expect(html).toContain('<h3>로컬 n8n 적용 안내</h3>');
    expect(html).toContain('<strong>JSON 파일</strong>');
    expect(html).toContain('<em>가져오기</em>');
    expect(html).toContain('<code>Webhook</code>');
    expect(html).toContain(
      '<a href="https://docs.n8n.io/" target="_blank" rel="noopener noreferrer nofollow">공식 문서</a>',
    );
    expect(html).toContain(
      '<pre class="guide-code"><code>n8n start</code></pre>',
    );
  });

  it('escapes raw HTML tags in headings, lists, links, and code blocks so scripts never execute', () => {
    const hostile = [
      '# 제목 <script>alert("h")</script>',
      '- 항목 <img src=x onerror="alert(1)">',
      '<svg onload=alert(1)>',
      '<iframe src="https://evil.example"></iframe>',
      '클릭: [<b>악성 링크</b>](javascript:alert(1))',
      '프로토콜 생략: [외부](//evil.example/x)',
      '데이터: [데이터 링크](data:text/html,<script>alert(1)</script>)',
      '**굵게 <script>evil()</script>**',
      '```html\n<script>alert("code")</script>\n```',
    ].join('\n\n');

    const html = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: hostile }),
    );
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('<svg');
    expect(html).not.toContain('<iframe');
    expect(html).not.toContain('<b>');
    expect(html).not.toContain('javascript:');
    expect(html).not.toContain('data:text/html');
    expect(html).not.toMatch(/href=/i);
    expect(html).toContain('&lt;script&gt;alert(&quot;h&quot;)&lt;/script&gt;');
    expect(html).toContain('악성 링크');
  });

  it('supports h5/h6 headings, code fences containing backticks, nested brackets, and balanced-paren URLs', () => {
    const md = [
      '##### 다섯째 제목',
      '###### 여섯째 제목',
      '',
      '참고: [메모: [위키](https://en.wikipedia.org/wiki/Workflow_(computing))',
      '',
      '```markdown',
      '```inner',
      'code line',
      '```',
    ].join('\n');

    const html = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: md }),
    );
    expect(html).toContain('<h6>다섯째 제목</h6>');
    expect(html).toContain('<h6>여섯째 제목</h6>');
    expect(html).toContain(
      '<a href="https://en.wikipedia.org/wiki/Workflow_(computing)" target="_blank" rel="noopener noreferrer nofollow">위키</a>',
    );
    expect(html).toContain('```inner\ncode line');
  });

  it('handles pathological unclosed-delimiter inputs in linear time', () => {
    const start = performance.now();
    parseInline('[a'.repeat(20_000));
    parseInline('['.repeat(20_000) + ']');
    parseInline('[a](b'.repeat(20_000));
    parseInline('**a'.repeat(20_000));
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(500);
  });

  it('skips delimiters inside closed inline code spans when closing emphasis', () => {
    const md = '*패턴 `a*b` 확인* 및 **굵게 `x**y` 끝**';
    const html = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: md }),
    );
    expect(html).toContain('<em>패턴 <code>a*b</code> 확인</em>');
    expect(html).toContain('<strong>굵게 <code>x**y</code> 끝</strong>');
  });

  it('does not treat backticks inside link labels as code spans hiding emphasis', () => {
    const wrapped = renderToStaticMarkup(
      createElement(SafeMarkdown, {
        content: '*[a`b](https://example.com)* tail `end',
      }),
    );
    expect(wrapped).toContain(
      '<em><a href="https://example.com/" target="_blank" rel="noopener noreferrer nofollow">a`b</a></em> tail `end',
    );

    const following = renderToStaticMarkup(
      createElement(SafeMarkdown, {
        content: '[문`서](https://example.com) *강조* `코드`',
      }),
    );
    expect(following).toContain(
      '<a href="https://example.com/" target="_blank" rel="noopener noreferrer nofollow">문`서</a> <em>강조</em> <code>코드</code>',
    );
  });

  it('skips emphasis delimiters inside link spans when closing bold or italic', () => {
    const italicLink = renderToStaticMarkup(
      createElement(SafeMarkdown, {
        content: '*[`x*y`](https://example.com)*',
      }),
    );
    expect(italicLink).toContain(
      '<em><a href="https://example.com/" target="_blank" rel="noopener noreferrer nofollow">`x*y`</a></em>',
    );

    const mixed = renderToStaticMarkup(
      createElement(SafeMarkdown, {
        content: '**`a**b` [c**d](https://example.com/e**f)**',
      }),
    );
    expect(mixed).toContain(
      '<strong><code>a**b</code> <a href="https://example.com/e**f" target="_blank" rel="noopener noreferrer nofollow">c**d</a></strong>',
    );
  });

  it('preserves ordered list starting numbers while omitting start on 1-based lists', () => {
    const oneBased = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: '1. 첫째\n2. 둘째' }),
    );
    expect(oneBased).toContain('<ol><li>첫째</li><li>둘째</li></ol>');

    const customStart = renderToStaticMarkup(
      createElement(SafeMarkdown, { content: '3. 가져오기\n4. 실행하기' }),
    );
    expect(customStart).toContain(
      '<ol start="3"><li>가져오기</li><li>실행하기</li></ol>',
    );
  });

  it('keeps unclosed markers as literal text', () => {
    expect(parseInline('**미닫힘 `코드 [링크](javascript:x)')).toEqual([
      { type: 'text', value: '**미닫힘 `코드 링크' },
    ]);
  });
});
