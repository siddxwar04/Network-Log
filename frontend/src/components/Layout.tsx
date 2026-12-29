// The frame around every screen: the navigation, the server's status, the theme switch,
// and a warning when the server cannot be reached.

import { EyeOff, FlaskConical, Moon, ServerOff, Sun, TriangleAlert } from "lucide-react";
import { useEffect } from "react";
import { NavLink, Outlet, useLocation, useMatch } from "react-router";
import { START_SERVER } from "../api/client";
import { useHealth } from "../api/queries";
import { useApp } from "../lib/app-state";
import { ErrorBoundary } from "./ErrorBoundary";

function NavItem({ to, label, end }: { to: string | null; label: string; end?: boolean }) {
  // Tabs that sit on the header's bottom rule: the current one is underlined in ink.
  const base = "relative flex h-12 items-center px-2.5 text-sm";
  if (to === null) {
    return (
      <span className={`${base} cursor-not-allowed text-faint opacity-55`} aria-disabled="true" title="Open an upload first">
        {label}
      </span>
    );
  }
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        `${base} ${
          isActive
            ? "font-semibold text-ink after:absolute after:inset-x-2.5 after:-bottom-px after:h-0.5 after:bg-ink"
            : "text-muted hover:text-ink"
        }`
      }
    >
      {label}
    </NavLink>
  );
}

// The width every screen shares, and its side margins.
const FRAME = "mx-auto w-full max-w-[86rem] px-5 sm:px-8";

/** The product's mark, drawn bare so it sits in either theme: the root cause in violet,
 * joined to the three devices it affected. The favicon is the same mark on its tile. */
function Logo() {
  return (
    <svg viewBox="8 8 48 48" aria-hidden="true" className="size-6">
      <path d="M32 35V19M32 35L18.1 43M32 35l13.9 8" className="stroke-faint" strokeWidth="3" strokeLinecap="round" />
      <g className="fill-ink">
        <circle cx="32" cy="19" r="4.5" />
        <circle cx="18.1" cy="43" r="4.5" />
        <circle cx="45.9" cy="43" r="4.5" />
      </g>
      <circle cx="32" cy="35" r="6.5" className="fill-root" />
    </svg>
  );
}

/** A small notice that the app runs without an LLM, and what that means. */
function DemoBanner({ stored }: { stored: number }) {
  return (
    <div role="status" className="no-print border-b border-line bg-panel text-muted">
      <div className={`${FRAME} flex items-start gap-2 py-1.5 text-xs`}>
        <FlaskConical aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-faint" />
        <span>
          <span className="font-semibold text-ink">Demo mode.</span> No LLM is set up, so nothing is
          sent anywhere.{" "}
          {stored > 0
            ? "The demo scenarios show explanations an LLM wrote earlier, stored with the app; your own files get the built-in explanations."
            : "Every explanation comes from the built-in templates."}
        </span>
      </div>
    </div>
  );
}

/** The server's state, read like the status lights of a device: a lamp and a short label. */
function ServerStatus() {
  const health = useHealth();
  if (health.isPending) return null;
  const up = !health.error;
  const llm = health.data?.llm;
  const item = "font-mono text-2xs tracking-wide uppercase";
  return (
    <span className="hidden items-center gap-4 text-muted sm:flex">
      <span className={`inline-flex items-center gap-1.5 ${item}`} title={up ? "The API answers" : "The API does not answer"}>
        <span aria-hidden="true" className={`size-1.5 rounded-full ${up ? "bg-ok" : "bg-danger"}`} />
        {up ? "Connected" : "Offline"}
      </span>
      {up && llm && (
        <span
          className={`hidden md:inline ${item}`}
          title={
            llm.configured
              ? "Explanations are written by an LLM and checked against the evidence"
              : "Explanations come from the built-in templates; no LLM is set up"
          }
        >
          {llm.configured ? `LLM: ${llm.provider || "on"}` : "LLM: off"}
        </span>
      )}
      {up && llm?.configured && health.data?.redaction && (
        // What leaves this machine, said where it can always be seen.
        <span
          className={`hidden items-center gap-1 text-xs lg:inline-flex ${health.data.redaction.enabled ? "" : "font-medium text-warn"}`}
          title={
            health.data.redaction.enabled
              ? "Addresses, device names and usernames are replaced by stand-ins before anything is sent to the LLM. Change it with redaction.enabled in the settings."
              : "Addresses, device names and usernames are sent to the LLM as they are. Passwords and keys are still removed. Change it with redaction.enabled in the settings."
          }
        >
          {health.data.redaction.enabled ? (
            <EyeOff aria-hidden="true" className="size-3.5" />
          ) : (
            <TriangleAlert aria-hidden="true" className="size-3.5" />
          )}
          {health.data.redaction.enabled ? "Names hidden from the LLM" : "Names sent to the LLM"}
        </span>
      )}
    </span>
  );
}

export function Layout() {
  const { theme, toggleTheme, currentUpload, setCurrentUpload } = useApp();
  const health = useHealth();
  // The upload in the address, when there is one, becomes the current upload.
  const match = useMatch("/uploads/:id/*");
  const { pathname } = useLocation();
  const inAddress = Number(match?.params.id);
  useEffect(() => {
    if (Number.isInteger(inAddress) && inAddress > 0) setCurrentUpload(inAddress);
  }, [inAddress, setCurrentUpload]);

  const upload = currentUpload;
  return (
    <div className="flex min-h-screen flex-col overflow-x-clip">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-sm focus:bg-panel focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <header className="no-print sticky top-0 z-30 border-b border-line-strong bg-canvas">
        <div className={`${FRAME} flex h-12 items-center gap-4`}>
          <NavLink to="/" className="display flex items-center gap-2 text-lg tracking-tight text-ink">
            <Logo />
            <span>CauseLine</span>
          </NavLink>
          <nav aria-label="Main" className="flex min-w-0 flex-1 items-center overflow-x-auto overflow-y-hidden pl-2">
            <NavItem to="/" label="Upload" end />
            <NavItem to={upload ? `/uploads/${upload}` : null} label="Dashboard" end />
            <NavItem to={upload ? `/uploads/${upload}/incidents` : null} label="Incidents" />
            <NavItem to="/live" label="Live" />
            <NavItem to="/evaluation" label="Accuracy" />
          </nav>
          <ServerStatus />
          <button
            type="button"
            onClick={toggleTheme}
            className="rounded-sm p-1.5 text-muted hover:text-ink"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title={theme === "dark" ? "Light theme" : "Dark theme"}
          >
            {theme === "dark" ? (
              <Sun aria-hidden="true" className="size-4" />
            ) : (
              <Moon aria-hidden="true" className="size-4" />
            )}
          </button>
        </div>
        {health.error?.unreachable && (
          <div role="alert" className="border-t border-danger/50 bg-danger/10 text-ink">
            <div className={`${FRAME} flex items-center gap-2 py-2 text-sm`}>
              <ServerOff aria-hidden="true" className="size-4 shrink-0 text-danger" />
              <span>
                The CauseLine server is not reachable. Start it with{" "}
                <code className="font-mono text-xs">{START_SERVER}</code>. This page checks again
                every few seconds.
              </span>
            </div>
          </div>
        )}
      </header>
      {/* Below the bar, not part of it: it scrolls away, so nothing that sticks under the
          bar has to know whether it is showing. */}
      {health.data?.demo?.active && <DemoBanner stored={health.data.demo.stored_explanations} />}
      <main id="main" className={`${FRAME} flex-1 pt-8 pb-16`}>
        <ErrorBoundary resetKey={pathname}>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  );
}
