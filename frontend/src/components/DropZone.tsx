// Where a log file is dropped, or chosen with the file picker. While a file is sent, it
// shows how much has gone.

import { FileUp } from "lucide-react";
import { useRef, useState, type DragEvent } from "react";
import { formatBytes } from "../lib/format";

export interface Sending {
  name: string;
  size: number;
  fraction: number; // 0 to 1
}

export function DropZone({
  maxBytes,
  sending,
  disabled,
  onFile,
}: {
  maxBytes: number | undefined;
  sending: Sending | null;
  disabled?: boolean;
  onFile: (file: File) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const busy = sending !== null || Boolean(disabled);

  function take(files: FileList | null) {
    const file = files?.[0];
    if (file && !busy) onFile(file);
  }

  function onDrop(event: DragEvent) {
    event.preventDefault();
    setOver(false);
    take(event.dataTransfer.files);
  }

  const percent = sending ? Math.round(sending.fraction * 100) : 0;
  return (
    // Drawn as an empty listing waiting for its file: a gutter of line numbers, no lines yet.
    <div
      onDragOver={(event) => {
        event.preventDefault();
        if (!busy) setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={onDrop}
      onClick={() => !busy && input.current?.click()}
      data-testid="drop-zone"
      className={`relative flex min-h-52 cursor-pointer overflow-hidden rounded-sm border transition-colors ${
        over ? "border-ink bg-mark/20" : "border-dashed border-line-strong bg-panel hover:border-faint"
      } ${busy ? "cursor-wait" : ""}`}
    >
      <ol
        aria-hidden="true"
        className="hidden w-12 shrink-0 border-r border-line py-4 pr-3 text-right font-mono text-2xs leading-6 text-faint/70 select-none sm:block"
      >
        {Array.from({ length: 7 }, (_, i) => (
          <li key={i}>{i + 1}</li>
        ))}
      </ol>
      <div className="flex min-w-0 flex-1 flex-col justify-center px-6 py-6">
        {sending ? (
          <div className="w-full max-w-md">
            <p className="truncate text-sm font-medium text-ink">
              Uploading <span className="font-mono">{sending.name}</span>
            </p>
            <div
              role="progressbar"
              aria-label={`Uploading ${sending.name}`}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent}
              className="mt-3 h-1 overflow-hidden bg-raised"
            >
              <div className="h-full bg-ink transition-[width]" style={{ width: `${percent}%` }} />
            </div>
            <p className="mt-2 font-mono text-xs text-muted tabular-nums">
              {percent < 100
                ? `${percent}% of ${formatBytes(sending.size)}`
                : "Sent. Starting the analysis..."}
            </p>
          </div>
        ) : (
          <>
            <p className="display flex items-center gap-2.5 text-2xl text-ink">
              <FileUp aria-hidden="true" className="size-5 text-faint" />
              Drop a log file here
            </p>
            <p className="mt-1.5 text-sm text-muted">
              Syslog, Cisco IOS, Linux auth or ISC dhcpd
              {maxBytes !== undefined && <> &middot; up to {formatBytes(maxBytes)}</>}
            </p>
            <div className="mt-5">
              <button
                type="button"
                disabled={busy}
                onClick={(event) => {
                  event.stopPropagation();
                  input.current?.click();
                }}
                className="rounded-sm border border-accent bg-accent px-3.5 py-1.5 text-sm font-medium text-accent-ink transition-colors hover:bg-transparent hover:text-ink disabled:opacity-50"
              >
                Choose a file
              </button>
            </div>
          </>
        )}
      </div>
      <input
        ref={input}
        type="file"
        className="hidden"
        data-testid="file-input"
        aria-label="Log file"
        onChange={(event) => {
          take(event.target.files);
          event.target.value = ""; // the same file can be chosen again
        }}
      />
    </div>
  );
}
