import { Fragment } from 'react';
import type { ReactNode } from 'react';
import { parseMarkdown } from '../lib/markdown';
import type { MarkdownBlock, MarkdownInline } from '../lib/markdown';

function renderInline(nodes: MarkdownInline[], keyPrefix: string): ReactNode[] {
  return nodes.map((node, index) => {
    const key = `${keyPrefix}-${index}`;
    switch (node.type) {
      case 'text':
        return <Fragment key={key}>{node.value}</Fragment>;
      case 'code':
        return <code key={key}>{node.value}</code>;
      case 'strong':
        return (
          <strong key={key}>{renderInline(node.children, `${key}-b`)}</strong>
        );
      case 'em':
        return <em key={key}>{renderInline(node.children, `${key}-i`)}</em>;
      case 'link':
        return (
          <a
            key={key}
            href={node.href}
            target="_blank"
            rel="noopener noreferrer nofollow"
          >
            {node.label}
          </a>
        );
    }
  });
}

function renderBlock(block: MarkdownBlock, index: number): ReactNode {
  const key = `md-${index}`;
  switch (block.type) {
    case 'heading': {
      const content = renderInline(block.children, key);
      // Shift heading levels down so rendered guide content never competes with
      // the page <h1> or card <h2>.
      if (block.level === 1) return <h3 key={key}>{content}</h3>;
      if (block.level === 2) return <h4 key={key}>{content}</h4>;
      if (block.level === 3) return <h5 key={key}>{content}</h5>;
      return <h6 key={key}>{content}</h6>;
    }
    case 'paragraph':
      return <p key={key}>{renderInline(block.children, key)}</p>;
    case 'code':
      return (
        <pre key={key} className="guide-code">
          <code>{block.value}</code>
        </pre>
      );
    case 'blockquote':
      return (
        <blockquote key={key}>{renderInline(block.children, key)}</blockquote>
      );
    case 'hr':
      return <hr key={key} />;
    case 'list': {
      const items = block.items.map((item, itemIndex) => (
        <li key={`${key}-li-${itemIndex}`}>
          {renderInline(item, `${key}-li-${itemIndex}`)}
        </li>
      ));
      return block.ordered ? (
        <ol key={key} start={block.start}>
          {items}
        </ol>
      ) : (
        <ul key={key}>{items}</ul>
      );
    }
  }
}

/**
 * Renders untrusted Markdown (AI-generated or user-edited guides) as React
 * elements without `dangerouslySetInnerHTML`, ensuring HTML and script payloads
 * are always escaped as text.
 */
export function SafeMarkdown({ content }: { content: string }) {
  const blocks = parseMarkdown(content);
  if (blocks.length === 0) return null;
  return (
    <div className="guide-markdown">
      {blocks.map((block, index) => renderBlock(block, index))}
    </div>
  );
}
