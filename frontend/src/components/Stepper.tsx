// The pipeline as a row of steps: Parse, Templates, Detect, Correlate, Explain.

import { Check, LoaderCircle, X } from "lucide-react";
import type { Stage } from "../api/types";

export const STEPS: { stage: Stage; label: string; doing: string }[] = [
  { stage: "parsing", label: "Parse", doing: "Reading and parsing the lines" },
  { stage: "templates", label: "Templates", doing: "Finding message patterns" },
  { stage: "detection", label: "Detect", doing: "Running the detection rules" },
  { stage: "correlation", label: "Correlate", doing: "Grouping findings into incidents" },
  { stage: "explanation", label: "Explain", doing: "Writing the explanations" },
];

export type StepState = "done" | "active" | "pending" | "failed";

/** Where each step stands, given the pipeline's stage. */
export function stepStates(stage: Stage, failedStage: Stage | null = null): StepState[] {
  if (stage === "done") return STEPS.map(() => "done");
  const order = STEPS.map((step) => step.stage);
  if (stage === "failed") {
    const at = failedStage ? order.indexOf(failedStage) : -1;
    // Failed before any step began (or the stage is not known): mark the first.
    const failedAt = at < 0 ? 0 : at;
    return STEPS.map((_, i) => (i < failedAt ? "done" : i === failedAt ? "failed" : "pending"));
  }
  const at = order.indexOf(stage);
  return STEPS.map((_, i) => (at < 0 ? "pending" : i < at ? "done" : i === at ? "active" : "pending"));
}

const WORDS: Record<StepState, string> = {
  done: "done",
  active: "in progress",
  pending: "not started",
  failed: "failed",
};

const BAR: Record<StepState, string> = {
  done: "bg-ink",
  active: "bg-mark animate-pulse",
  pending: "bg-line",
  failed: "bg-danger",
};

/** The pipeline as one rule cut into five lengths. Each fills in as its stage finishes; the
 * one in progress is drawn in highlighter. */
export function Stepper({ stage, failedStage }: { stage: Stage; failedStage?: Stage | null }) {
  const states = stepStates(stage, failedStage ?? null);
  return (
    <ol className="grid grid-cols-5 gap-1.5" aria-label="Pipeline stages">
      {STEPS.map((step, i) => {
        const state = states[i];
        return (
          <li key={step.stage} className="min-w-0" aria-current={state === "active" ? "step" : undefined} data-state={state}>
            <span aria-hidden="true" className={`block h-1.5 ${BAR[state]}`} />
            <span className="mt-2.5 flex min-w-0 items-center gap-1.5">
              <span aria-hidden="true" className="font-mono text-2xs text-faint tabular-nums">
                {i + 1}
              </span>
              <span
                className={`truncate text-xs sm:text-sm ${
                  state === "pending" ? "text-muted" : state === "failed" ? "font-medium text-danger" : "font-medium text-ink"
                }`}
              >
                {step.label}
                <span className="sr-only">: {WORDS[state]}</span>
              </span>
              {state === "done" && <Check aria-hidden="true" className="size-3.5 shrink-0 text-ok" strokeWidth={3} />}
              {state === "failed" && <X aria-hidden="true" className="size-3.5 shrink-0 text-danger" strokeWidth={3} />}
              {state === "active" && <LoaderCircle aria-hidden="true" className="size-3.5 shrink-0 animate-spin text-muted" />}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
