// The dashboard of one upload: is anything wrong in this log, how bad, and where to start?
//
//   1. the verdict: the most serious incident, or that nothing is wrong
//   2. incident cards   3. events over time, with incident bands   4. stat tiles
//   5. the noisiest message patterns and the busiest devices

import { ArrowRight, Download, ShieldCheck, TriangleAlert } from "lucide-react";
import { lazy, Suspense, useMemo, useState, type ReactNode } from "react";
import { Navigate, useNavigate, useParams } from "react-router";
import { api } from "../api/client";
import { useIncidents, useSummary, useUnparsedLines, useUpload } from "../api/queries";
import type { IncidentSummary, UploadSummary } from "../api/types";
import { LEVELS } from "../api/types";
import { IncidentCard } from "../components/IncidentCard";
import { Button, EmptyState, ErrorState, LinkButton, PageHeader, Panel, SkeletonRows } from "../components/ui";
import { describeEvents, eventsSeries } from "../lib/eventsChart";
import { formatBytes, formatDuration, formatLocalTime, formatNumber, plural, utcSpan, utcTime } from "../lib/format";
import { SEVERITY, SeverityCounts } from "../lib/severity";

const EventsChart = lazy(() => import("../components/EventsChart"));

// Below this share of understood lines, problems may have been missed.
const COVERAGE_WARNING = 95;

/** One reading about the file: a label on a short rule, the figure large under it. */
function Tile({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: "warn";
}) {
  return (
    <div className={`min-w-0 border-t pt-2 ${tone === "warn" ? "border-warn" : "border-line-strong"}`}>
      <dt className={`eyebrow ${tone === "warn" ? "text-warn" : ""}`}>{label}</dt>
      <dd className="display mt-1 text-3xl leading-none text-ink tabular-nums">{value}</dd>
      {sub && <dd className="mt-1.5 truncate text-xs text-muted">{sub}</dd>}
    </div>
  );
}

function Stats({ summary }: { summary: UploadSummary }) {
  const file = summary.file;
  const span =
    file.start && file.end ? (Date.parse(file.end) - Date.parse(file.start)) / 1000 : null;
  const perPattern = file.templates ? Math.round(file.lines / file.templates) : 0;
  const lowCoverage = file.percent_parsed < COVERAGE_WARNING;
  const incidents = summary.summary.incidents_by_severity;
  const total = LEVELS.reduce((sum, level) => sum + incidents[level], 0);
  return (
    <dl aria-label="About this file" className="grid grid-cols-2 gap-x-6 gap-y-6 md:grid-cols-3 xl:grid-cols-6">
      <Tile label="Lines" value={formatNumber(file.lines)} sub={formatBytes(file.size_bytes)} />
      <Tile
        label="Devices"
        value={formatNumber(file.devices.length)}
        sub={file.devices.slice(0, 4).map((d) => d.host).join(", ") + (file.devices.length > 4 ? ", ..." : "")}
      />
      <Tile
        label="Time span"
        value={span === null ? "-" : formatDuration(span)}
        sub={file.start && file.end ? utcSpan(file.start, file.end) : "No times in the file"}
      />
      <Tile
        label="Parsed"
        value={`${file.percent_parsed.toFixed(1)}%`}
        sub={file.unparsed ? `${plural(file.unparsed, "line")} not understood` : "Every line understood"}
        tone={lowCoverage ? "warn" : undefined}
      />
      <Tile
        label="Message patterns"
        value={formatNumber(file.templates)}
        sub={perPattern ? `${formatNumber(perPattern)} lines per pattern` : undefined}
      />
      <Tile label="Incidents" value={formatNumber(total)} sub={<SeverityCounts counts={incidents} />} />
    </dl>
  );
}

const CONFIDENCE = {
  high: "High confidence",
  medium: "Medium confidence",
  low: "Low confidence: treat the cause as uncertain",
};

/** The answer in one look: the most serious incident and the way into it, or that nothing
 * is wrong. Everything else on the dashboard is detail behind this. */
function Verdict({ id, incidents }: { id: string; incidents: IncidentSummary[] }) {
  if (incidents.length === 0) {
    return (
      <section aria-label="Verdict" className="border-y border-line-strong py-6">
        <div className="flex gap-4">
          <span className="flex size-12 shrink-0 items-center justify-center rounded-sm bg-ok text-canvas">
            <ShieldCheck aria-hidden="true" className="size-6" />
          </span>
          <div className="min-w-0">
            <p className="display text-2xl leading-tight text-ink sm:text-3xl">No incidents found in this log.</p>
            <p className="mt-2 max-w-2xl text-sm text-muted">
              Nothing reached low severity or above. Routine events, such as configuration changes and
              single interfaces going down, are recorded but are not problems on their own.
            </p>
            <div className="mt-4">
              <LinkButton to="/">Analyze another file</LinkButton>
            </div>
          </div>
        </div>
      </section>
    );
  }
  const worst = incidents[0];
  const style = SEVERITY[worst.severity];
  const Icon = style.icon;
  const root = worst.root_cause;
  const others = incidents.length - 1;
  return (
    <section aria-label="Most serious incident" className={`border-t-[3px] border-b border-b-line-strong py-6 ${style.rule}`}>
      <div className="flex flex-wrap items-end gap-x-10 gap-y-5">
        <div className="flex min-w-0 flex-1 basis-[38rem] gap-4">
          {/* The level as a placard: a solid block in its color, with its own icon. */}
          <span className={`mt-1 flex size-12 shrink-0 items-center justify-center rounded-sm ${style.badge}`}>
            <Icon aria-hidden="true" className="size-6" strokeWidth={2.25} />
          </span>
          <div className="min-w-0">
            <p className="eyebrow text-ink">
              {`Start here: ${style.label} incident`}
              {others > 0 && (
                <span className="font-normal text-muted normal-case tracking-normal">{`, and ${others} more below`}</span>
              )}
            </p>
            <p className="display mt-1.5 text-3xl leading-[1.08] text-balance text-ink sm:text-[2.5rem]">
              {worst.headline}
            </p>
            {root && root.summary !== worst.headline && (
              <p className="mt-3 max-w-3xl text-base text-ink">
                <span className="text-muted">
                  {root.kind === "config_change" ? "Suspected cause " : "Probable cause "}
                </span>
                {root.summary}
              </p>
            )}
            <p className="mt-3 text-sm text-muted">
              {`Affects ${worst.devices.join(", ")} · began ${utcTime(worst.start)} UTC · ${CONFIDENCE[worst.confidence]}`}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <LinkButton to={`/uploads/${id}/incidents/${encodeURIComponent(worst.id)}`} variant="primary">
            See what to do
            <ArrowRight aria-hidden="true" className="size-4" />
          </LinkButton>
          <LinkButton href={api.postmortemUrl(id, worst.id, "senior")} download>
            <Download aria-hidden="true" className="size-4" />
            Post-mortem
          </LinkButton>
        </div>
      </div>
    </section>
  );
}

function CoverageWarning({ id, summary }: { id: string; summary: UploadSummary }) {
  const [open, setOpen] = useState(false);
  const lines = useUnparsedLines(id, open);
  if (summary.file.percent_parsed >= COVERAGE_WARNING) return null;
  return (
    <div role="alert" className="rounded-sm border border-warn/60 bg-warn/10 p-4 text-sm">
      <p className="flex items-start gap-2 text-ink">
        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
        <span>
          {summary.warnings[0] ??
            `Only ${summary.file.percent_parsed.toFixed(1)}% of lines were understood, so problems may have been missed.`}
        </span>
      </p>
      <Button className="mt-3" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        {open ? "Hide the lines not understood" : "Show the lines not understood"}
      </Button>
      {open && (
        <div className="log-surface mt-3 overflow-hidden rounded-sm border border-line">
          {lines.error ? (
            <ErrorState error={lines.error} onRetry={() => lines.refetch()} />
          ) : !lines.data ? (
            <SkeletonRows rows={3} />
          ) : (
            <>
              <ol className="max-h-72 overflow-auto py-1 font-mono text-xs">
                {lines.data.items.map((line) => (
                  <li key={line.id} className="flex gap-3 px-3 py-0.5">
                    <span className="w-14 shrink-0 text-right text-faint tabular-nums">{line.line_no}</span>
                    <span className="break-all whitespace-pre-wrap text-ink">{line.raw}</span>
                  </li>
                ))}
              </ol>
              <p className="border-t border-line px-3 py-1.5 text-xs text-faint">
                The first {lines.data.items.length} of {formatNumber(lines.data.total)} lines not understood, with
                their line numbers in the file.
              </p>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Timeline({ summary, onOpen }: { summary: UploadSummary; onOpen: (id: string) => void }) {
  const series = useMemo(
    () => eventsSeries(summary.events_over_time, summary.incident_periods),
    [summary.events_over_time, summary.incident_periods],
  );
  const description = describeEvents(series);
  return (
    <Panel
      title="Events over time"
      action={
        series.bands.length > 0 && (
          <span className="text-xs text-faint">Shaded: incidents. Click one to open it.</span>
        )
      }
    >
      <figure className="-mx-2" role="img" aria-label={description}>
        {series.bars.length === 0 ? (
          <EmptyState title="No events with a time to chart." />
        ) : (
          <Suspense fallback={<div className="mx-2 h-64 animate-pulse rounded-sm bg-raised" />}>
            <EventsChart series={series} onOpenIncident={onOpen} />
          </Suspense>
        )}
        <figcaption className="sr-only">{description}</figcaption>
      </figure>
    </Panel>
  );
}

function Incidents({ id, incidents }: { id: string; incidents: IncidentSummary[] }) {
  return (
    <ul className="border-b border-line">
      {incidents.map((incident) => (
        <li key={incident.id}>
          <IncidentCard uploadId={id} incident={incident} />
        </li>
      ))}
    </ul>
  );
}

function BarList({
  rows,
  mono,
}: {
  rows: { key: string; label: string; count: number; title?: string }[];
  mono?: boolean;
}) {
  const top = Math.max(1, ...rows.map((row) => row.count));
  return (
    <ol className="border-t border-line">
      {rows.map((row) => (
        // The count is also drawn as a thin bar under the row, the longest row full width.
        <li key={row.key} className="relative border-b border-line py-2 text-sm" title={row.title ?? row.label}>
          <span
            aria-hidden="true"
            className="absolute -bottom-px left-0 h-0.5 bg-ink"
            style={{ width: `${(row.count / top) * 100}%` }}
          />
          <span className="flex items-baseline justify-between gap-4">
            <span className={`truncate text-ink ${mono ? "font-mono text-xs" : "font-mono text-[13px]"}`}>{row.label}</span>
            <span className="shrink-0 font-mono text-xs text-muted tabular-nums">{formatNumber(row.count)}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}

function SideLists({ summary }: { summary: UploadSummary }) {
  const devices = [...summary.file.devices].sort((a, b) => b.lines - a.lines || a.host.localeCompare(b.host));
  return (
    <div className="grid gap-x-10 gap-y-8 lg:grid-cols-[3fr_2fr]">
      <Panel title="Noisiest message patterns" action={<span className="text-xs text-faint">lines</span>}>
        {summary.top_templates.length === 0 ? (
          <EmptyState title="No message patterns." />
        ) : (
          <BarList
            mono
            rows={summary.top_templates.map((t, i) => ({
              key: `${i}`,
              label: t.pattern,
              count: t.count,
              title: `${t.pattern} (${t.event_key ?? t.source_type})`,
            }))}
          />
        )}
      </Panel>
      <Panel title="Busiest devices" action={<span className="text-xs text-faint">lines</span>}>
        {devices.length === 0 ? (
          <EmptyState title="No devices named in the file." />
        ) : (
          <BarList rows={devices.slice(0, 10).map((d) => ({ key: d.host, label: d.host, count: d.lines }))} />
        )}
      </Panel>
    </div>
  );
}

export default function DashboardPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const upload = useUpload(id);
  const done = upload.data?.status === "done";
  const summary = useSummary(id, done);
  const incidents = useIncidents(id, done);

  const error = upload.error ?? summary.error ?? incidents.error;
  if (error) {
    return (
      <Panel>
        <ErrorState error={error} onRetry={() => [upload, summary, incidents].forEach((q) => q.refetch())} />
      </Panel>
    );
  }
  if (upload.data && !done) {
    // Still being processed, or failed: the processing screen says where it stands.
    return <Navigate to={`/uploads/${id}/processing`} replace />;
  }
  const name = upload.data?.filename ?? `Upload ${id}`;
  const header = (
    <PageHeader
      crumbs={[{ label: "Uploads", to: "/" }, { label: name }]}
      title={<span className="font-mono">{name}</span>}
      meta={
        upload.data && (
          <>
            Analyzed {formatLocalTime(upload.data.finished_at ?? upload.data.created_at)}
            {upload.data.source === "demo" && " · demo scenario"}
          </>
        )
      }
      actions={
        <LinkButton to={`/uploads/${id}/incidents`}>All incidents</LinkButton>
      }
    />
  );
  if (!summary.data || !incidents.data) {
    return (
      <div>
        {header}
        <div className="space-y-4">
          <Panel>
            <SkeletonRows rows={2} />
          </Panel>
          <Panel>
            <SkeletonRows rows={6} />
          </Panel>
        </div>
      </div>
    );
  }
  const data = summary.data;
  return (
    <div className="settle">
      {header}
      <div className="space-y-10">
        <Verdict id={id} incidents={incidents.data.items} />
        <CoverageWarning id={id} summary={data} />
        {incidents.data.items.length > 0 && (
          <section aria-labelledby="incidents-heading">
            <h2 id="incidents-heading" className="eyebrow pb-2 text-ink">
              Incidents <span className="font-normal text-faint normal-case tracking-normal">most severe first</span>
            </h2>
            <Incidents id={id} incidents={incidents.data.items} />
          </section>
        )}
        <Timeline
          summary={data}
          onOpen={(incidentId) => navigate(`/uploads/${id}/incidents/${encodeURIComponent(incidentId)}`)}
        />
        <Stats summary={data} />
        <SideLists summary={data} />
        {data.assumptions.length > 0 && (
          <Panel title="Assumptions">
            <ul className="max-w-3xl space-y-1.5 text-sm text-muted">
              {data.assumptions.map((text) => (
                <li key={text} className="flex gap-2.5">
                  <span aria-hidden="true" className="text-faint">
                    &ndash;
                  </span>
                  {text}
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </div>
  );
}
