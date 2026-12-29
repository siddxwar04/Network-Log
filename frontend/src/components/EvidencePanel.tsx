// The right side of the incident page: the log lines the incident rests on, grouped by step
// of the causal chain. Each shows its line number, device, time and raw text, and can show
// the lines around it. Log text is untrusted, so it is only ever a text node. The panel sits
// on the log surface (see index.css): a dark terminal in both themes.

import { ChevronsUpDown, Crosshair } from "lucide-react";
import { useState } from "react";
import { useLinesAround } from "../api/queries";
import type { EvidenceLine } from "../api/types";
import { lineAnchor, type EvidenceGroup } from "../lib/evidence";
import { plural, utcTime } from "../lib/format";
import { ErrorState, Spinner } from "./ui";

function LineText({ text, faint = false }: { text: string; faint?: boolean }) {
  return (
    <span
      className={`block font-mono text-xs break-all whitespace-pre-wrap ${faint ? "text-faint" : "text-ink"}`}
    >
      {text}
    </span>
  );
}

function Context({ uploadId, line }: { uploadId: string; line: number }) {
  const around = useLinesAround(uploadId, line, true);
  if (around.error) return <ErrorState error={around.error} onRetry={() => around.refetch()} />;
  if (!around.data) return <Spinner label="Reading the lines around it" className="px-3 py-2" />;
  return (
    <ol aria-label={`Lines around line ${line}`} className="mt-2 space-y-1 border-l border-line-strong pl-3">
      {around.data.lines.map((item) => (
        <li key={item.line} className="flex gap-2">
          <span className="w-12 shrink-0 text-right font-mono text-2xs text-faint">{item.line}</span>
          <LineText text={item.text} faint={item.line !== line} />
        </li>
      ))}
    </ol>
  );
}

function Row({
  uploadId,
  line,
  selected,
}: {
  uploadId: string;
  line: EvidenceLine;
  selected: boolean;
}) {
  const [context, setContext] = useState(false);
  return (
    <li
      id={lineAnchor(line.line)}
      tabIndex={-1}
      data-selected={selected || undefined}
      aria-current={selected ? "true" : undefined}
      className={`scroll-mt-10 border-l-2 py-2 pr-3 pl-3 transition-colors ${
        selected ? "cite-flash border-mark bg-mark/12" : "border-transparent hover:bg-raised/60"
      }`}
    >
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-2xs text-muted">
        <span className={`font-mono font-medium tabular-nums ${selected ? "text-mark" : "text-faint"}`}>
          Line {line.line}
        </span>
        {line.host && (
          <span className="tag">{line.host}</span>
        )}
        {line.time && <span className="font-mono tabular-nums">{utcTime(line.time)} UTC</span>}
        {selected && (
          <span className="inline-flex items-center gap-1 font-medium text-mark">
            <Crosshair aria-hidden="true" className="size-3" /> cited
          </span>
        )}
        <button
          type="button"
          onClick={() => setContext((open) => !open)}
          aria-expanded={context}
          className="ml-auto inline-flex items-center gap-1 rounded-xs px-1 text-faint hover:text-ink"
        >
          <ChevronsUpDown aria-hidden="true" className="size-3" />
          {context ? "Hide context" : "Show context"}
        </button>
      </div>
      <div className="mt-1">
        <LineText text={line.text} />
      </div>
      {context && <Context uploadId={uploadId} line={line.line} />}
    </li>
  );
}

export function EvidencePanel({
  uploadId,
  groups,
  selected,
}: {
  uploadId: string;
  groups: EvidenceGroup[];
  selected: ReadonlySet<number>;
}) {
  const total = groups.reduce((sum, group) => sum + group.lines.length, 0);
  return (
    <div>
      <p className="border-b border-line px-3 py-2.5 text-xs text-muted">
        {plural(total, "line")} from the uploaded file, by step of the chain. Click a line number in
        the explanation to find it here.
      </p>
      {groups.map((group) => (
        <section key={group.key} aria-label={group.title} className="border-b border-line last:border-b-0">
          <h3 className="sticky top-0 z-10 flex flex-wrap items-baseline gap-x-2 border-b border-line bg-raised px-3 py-1.5 text-xs font-semibold text-ink">
            {group.root && (
              <span className="rounded-xs bg-root px-1.5 text-2xs leading-[1.125rem] font-semibold tracking-[0.07em] text-sunken uppercase [font-stretch:88%]">
                Root cause
              </span>
            )}
            <span>{group.root ? group.title.replace(/^Root cause: /, "") : group.title}</span>
            {group.when && <span className="font-normal text-faint">{group.when}</span>}
          </h3>
          <ul className="divide-y divide-line/60">
            {group.lines.map((line) => (
              <Row key={line.line} uploadId={uploadId} line={line} selected={selected.has(line.line)} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
