import React from 'react';

interface MarkdownViewProps {
  content: string;
}

function renderInline(text: string): React.ReactNode[] {
  const tokens: React.ReactNode[] = [];
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      tokens.push(text.slice(lastIndex, match.index));
    }
    const raw = match[0];
    if (raw.startsWith('**') && raw.endsWith('**')) {
      tokens.push(
        <strong key={key++} className="font-semibold text-slate-900">
          {raw.slice(2, -2)}
        </strong>
      );
    } else if (raw.startsWith('`') && raw.endsWith('`')) {
      tokens.push(
        <code
          key={key++}
          className="font-mono text-[12px] bg-orange-50 text-orange-900 px-1.5 py-0.5 rounded"
        >
          {raw.slice(1, -1)}
        </code>
      );
    } else if (raw.startsWith('*') && raw.endsWith('*')) {
      tokens.push(
        <em key={key++} className="italic text-stone-700">
          {raw.slice(1, -1)}
        </em>
      );
    }
    lastIndex = pattern.lastIndex;
  }
  if (lastIndex < text.length) {
    tokens.push(text.slice(lastIndex));
  }
  return tokens;
}

export function MarkdownView({ content }: MarkdownViewProps) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const elements: React.ReactNode[] = [];
  let i = 0;
  let key = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === '' || line.trim() === '<details><summary>Packet Event Timeline (Sanitized)</summary>' || line.trim() === '</details>') {
      if (line.trim().startsWith('<details>')) {
        elements.push(
          <p key={key++} className="mt-5 mb-2 text-xs font-semibold text-stone-700">
            Activity Timeline (Secrets Removed)
          </p>
        );
      }
      i++;
      continue;
    }

    if (/^---+$/.test(line.trim())) {
      elements.push(<hr key={key++} className="my-6 border-orange-100" />);
      i++;
      continue;
    }

    if (line.startsWith('### ')) {
      elements.push(
        <h3
          key={key++}
          className="mt-6 mb-2 text-base font-semibold text-stone-900 font-display"
        >
          {renderInline(line.slice(4))}
        </h3>
      );
      i++;
      continue;
    }

    if (line.startsWith('## ')) {
      elements.push(
        <h2
          key={key++}
          className="mt-8 mb-3 pb-2 border-b border-orange-200/80 text-lg font-semibold text-orange-950 font-display"
        >
          {renderInline(line.slice(3))}
        </h2>
      );
      i++;
      continue;
    }

    if (line.startsWith('# ')) {
      elements.push(
        <h1
          key={key++}
          className="mb-3 text-xl font-semibold text-orange-950 font-display"
        >
          {renderInline(line.slice(2))}
        </h1>
      );
      i++;
      continue;
    }

    if (line.startsWith('> ')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].startsWith('> ')) {
        quoteLines.push(lines[i].slice(2));
        i++;
      }
      elements.push(
        <div
          key={key++}
          className="my-4 px-4 py-3 bg-orange-50 border border-orange-200 rounded-lg text-sm text-orange-950 leading-relaxed"
        >
          {renderInline(quoteLines.join(' '))}
        </div>
      );
      continue;
    }

    if (line.startsWith('|')) {
      const tableLines: string[] = [];
      while (i < lines.length && lines[i].startsWith('|')) {
        tableLines.push(lines[i]);
        i++;
      }
      if (tableLines.length >= 2) {
        const parseRow = (r: string) =>
          r
            .split('|')
            .slice(1, -1)
            .map((cell) => cell.trim());
        const headers = parseRow(tableLines[0]);
        const bodyRows = tableLines.slice(2).map(parseRow);
        elements.push(
          <div key={key++} className="my-4 overflow-x-auto border border-orange-200/80 rounded-lg">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-orange-50 border-b border-orange-200/80">
                <tr>
                  {headers.map((h, idx) => (
                    <th key={idx} className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">
                      {renderInline(h)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-orange-100 bg-white">
                {bodyRows.map((row, rIdx) => (
                  <tr key={rIdx} className="hover:bg-orange-50/60 transition-colors">
                    {row.map((cell, cIdx) => (
                      <td key={cIdx} className="px-3 py-2.5 text-stone-700 align-top tabular-nums">
                        {renderInline(cell)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
        continue;
      }
    }

    if (/^\s*-\s+/.test(line)) {
      const items: Array<{ indent: boolean; checked?: boolean; text: string }> = [];
      while (i < lines.length && /^\s*-\s+/.test(lines[i])) {
        const indent = lines[i].startsWith('  ');
        let itemText = lines[i].replace(/^\s*-\s+/, '');
        let checked: boolean | undefined;
        if (itemText.startsWith('[ ] ')) {
          checked = false;
          itemText = itemText.slice(4);
        } else if (itemText.startsWith('[x] ') || itemText.startsWith('[X] ')) {
          checked = true;
          itemText = itemText.slice(4);
        }
        items.push({ indent, checked, text: itemText });
        i++;
      }
      elements.push(
        <ul key={key++} className="my-2 space-y-1.5 text-sm text-slate-700 leading-relaxed">
          {items.map((item, idx) => (
            <li
              key={idx}
              className={`flex items-start gap-2 ${item.indent ? 'pl-5 text-[13px]' : ''}`}
            >
              {item.checked !== undefined ? (
                <span className="mt-0.5 font-mono text-xs text-slate-500">
                  {item.checked ? '[x]' : '[ ]'}
                </span>
              ) : (
                <span className="mt-2 h-1 w-1 rounded-full bg-slate-400 shrink-0" />
              )}
              <span>{renderInline(item.text)}</span>
            </li>
          ))}
        </ul>
      );
      continue;
    }

    elements.push(
      <p key={key++} className="my-2 text-sm text-slate-700 leading-relaxed max-w-[75ch]">
        {renderInline(line)}
      </p>
    );
    i++;
  }

  return <div>{elements}</div>;
}
