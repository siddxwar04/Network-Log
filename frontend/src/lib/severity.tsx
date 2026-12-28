// The severity colors, defined once and used everywhere. A color never stands alone: each
// level also has its own icon shape and its name, for readers who cannot tell the colors
// apart and for screen readers. The colors themselves are tokens in index.css.

import {
  CircleAlert,
  CircleDot,
  Info,
  OctagonAlert,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import type { Level, SeverityCounts as Counts } from "../api/types";
import { LEVELS } from "../api/types";

interface LevelStyle {
  label: string;
  icon: LucideIcon;
  // A solid flag in the level's color, with text that reads on it in both themes.
  badge: string;
  // The color alone, for an icon, a bar or a ruled line.
  text: string;
  bar: string;
  rule: string;
  // The name of the CSS variable holding the solid color, for charts.
  cssVar: string;
}

export const SEVERITY: Record<Level, LevelStyle> = {
  critical: {
    label: "Critical",
    icon: OctagonAlert,
    badge: "bg-sev-critical text-sev-critical-on",
    text: "text-sev-critical",
    bar: "bg-sev-critical",
    rule: "border-sev-critical",
    cssVar: "--sev-critical",
  },
  high: {
    label: "High",
    icon: TriangleAlert,
    badge: "bg-sev-high text-sev-high-on",
    text: "text-sev-high",
    bar: "bg-sev-high",
    rule: "border-sev-high",
    cssVar: "--sev-high",
  },
  medium: {
    label: "Medium",
    icon: CircleAlert,
    badge: "bg-sev-medium text-sev-medium-on",
    text: "text-sev-medium",
    bar: "bg-sev-medium",
    rule: "border-sev-medium",
    cssVar: "--sev-medium",
  },
  low: {
    label: "Low",
    icon: CircleDot,
    badge: "bg-sev-low text-sev-low-on",
    text: "text-sev-low",
    bar: "bg-sev-low",
    rule: "border-sev-low",
    cssVar: "--sev-low",
  },
  info: {
    label: "Info",
    icon: Info,
    badge: "bg-sev-info text-sev-info-on",
    text: "text-sev-info",
    bar: "bg-sev-info",
    rule: "border-sev-info",
    cssVar: "--sev-info",
  },
};

export function SeverityIcon({ level, className = "size-4" }: { level: Level; className?: string }) {
  const Icon = SEVERITY[level].icon;
  return <Icon aria-hidden="true" className={`${SEVERITY[level].text} shrink-0 ${className}`} />;
}

export function SeverityBadge({ level, count }: { level: Level; count?: number }) {
  const style = SEVERITY[level];
  const Icon = style.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-xs px-1.5 py-px text-2xs leading-[1.125rem] font-semibold tracking-[0.07em] whitespace-nowrap uppercase [font-stretch:88%] ${style.badge}`}
    >
      <Icon aria-hidden="true" className="size-3 shrink-0" strokeWidth={2.5} />
      {count !== undefined && <span className="tabular-nums">{count}</span>}
      <span>{style.label}</span>
    </span>
  );
}

/** One small badge per severity that has incidents, most severe first. */
export function SeverityCounts({ counts }: { counts: Counts }) {
  const present = LEVELS.filter((level) => (counts[level] ?? 0) > 0);
  if (present.length === 0) {
    return <span className="text-sm text-muted">None</span>;
  }
  return (
    <span className="flex flex-wrap gap-1">
      {present.map((level) => (
        <SeverityBadge key={level} level={level} count={counts[level]} />
      ))}
    </span>
  );
}

/** The solid color of a level as the current theme draws it, for a chart. */
export function severityColor(level: Level): string {
  if (typeof document === "undefined") return "#888";
  const value = getComputedStyle(document.documentElement).getPropertyValue(SEVERITY[level].cssVar);
  return value.trim() || "#888";
}
