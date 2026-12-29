// Small building blocks shared by every screen: panels, buttons, page headers, and the
// loading, empty and error states.

import { LoaderCircle, ServerOff, TriangleAlert } from "lucide-react";
import { useId, type ButtonHTMLAttributes, type ReactNode } from "react";
import { Link } from "react-router";
import { ApiError, START_SERVER } from "../api/client";

/**
 * A section of a screen. With a title it is an open section of the page: a ruled line, the
 * title as a label on it, and the content below, flush with the page's left edge. Without
 * one it is a plain box, for a notice standing alone. `boxed` gives a titled section a
 * frame as well, for something that is an object in its own right, like the log listing.
 */
export function Panel({
  title,
  action,
  children,
  boxed = false,
  className = "",
  bodyClassName = "",
}: {
  title?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  boxed?: boolean;
  className?: string;
  bodyClassName?: string;
}) {
  // A titled panel is a region named by its title, so screen readers can jump between them.
  const heading = useId();
  const frame = !title
    ? "rounded-sm border border-line bg-panel"
    : boxed
      ? "rounded-sm border border-line-strong bg-panel"
      : "border-t border-line-strong";
  return (
    <section aria-labelledby={title ? heading : undefined} className={`${frame} ${className}`}>
      {title && (
        <header
          className={`flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 ${
            boxed ? "border-b border-line px-3 py-2" : "pt-2 pb-3"
          }`}
        >
          <h2 id={heading} className="eyebrow text-ink">
            {title}
          </h2>
          {action}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

type Variant = "primary" | "secondary" | "danger" | "ghost";

const VARIANTS: Record<Variant, string> = {
  primary: "border border-accent bg-accent text-accent-ink hover:bg-transparent hover:text-ink",
  secondary: "border border-line-strong text-ink hover:border-ink",
  danger: "border border-danger bg-danger text-white hover:bg-transparent hover:text-danger dark:text-canvas",
  ghost: "border border-transparent text-muted hover:text-ink",
};

const BUTTON =
  "inline-flex items-center justify-center gap-1.5 rounded-sm px-3 py-1.5 text-sm font-medium whitespace-nowrap transition-colors";

export function Button({
  variant = "secondary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      type="button"
      className={`${BUTTON} disabled:cursor-not-allowed disabled:opacity-50 ${VARIANTS[variant]} ${className}`}
      {...props}
    />
  );
}

/** A link that looks like a button: to a screen of the app (`to`) or to a file (`href`). */
export function LinkButton({
  to,
  href,
  download,
  variant = "secondary",
  children,
}: {
  to?: string;
  href?: string;
  download?: boolean;
  variant?: Variant;
  children: ReactNode;
}) {
  const className = `${BUTTON} ${VARIANTS[variant]}`;
  if (to !== undefined) {
    return (
      <Link to={to} className={className}>
        {children}
      </Link>
    );
  }
  return (
    <a href={href} download={download} className={className}>
      {children}
    </a>
  );
}

export function Spinner({ label, className = "" }: { label?: string; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-2 text-sm text-muted ${className}`} role="status">
      <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
      {label ?? <span className="sr-only">Loading</span>}
    </span>
  );
}

/** Grey bars in the shape of what is about to appear. */
export function SkeletonRows({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-2.5 p-4" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <div
          key={i}
          className="h-3.5 animate-pulse rounded-xs bg-raised"
          style={{ width: `${100 - ((i * 17) % 35)}%` }}
        />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  icon,
  children,
}: {
  title: string;
  icon?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="px-4 py-8">
      {icon}
      <p className="display text-lg text-ink">{title}</p>
      {children && <div className="mt-1.5 max-w-xl text-sm text-muted">{children}</div>}
    </div>
  );
}

/** A problem, said plainly, with a way to try again. */
export function ErrorState({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  const Icon = error.unreachable ? ServerOff : TriangleAlert;
  return (
    <div role="alert" className="flex items-start gap-3 px-4 py-4">
      <Icon aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-danger" />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-ink">
          {error.unreachable ? "The CauseLine server is not reachable." : error.message}
        </p>
        {error.unreachable && (
          <p className="mt-1 text-sm text-muted">
            Start it from the project folder with <Code>{START_SERVER}</Code>
          </p>
        )}
      </div>
      {onRetry && (
        <Button onClick={onRetry} className="shrink-0">
          Try again
        </Button>
      )}
    </div>
  );
}

export function Code({ children }: { children: ReactNode }) {
  return (
    <code className="rounded-xs bg-raised px-1 py-0.5 font-mono text-[0.8em] text-ink">{children}</code>
  );
}

export interface Crumb {
  label: string;
  to?: string;
}

/** Where this screen sits ("Uploads > router.log > Incidents"), its title and its actions. */
export function PageHeader({
  crumbs,
  title,
  meta,
  actions,
}: {
  crumbs: Crumb[];
  title: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        {/* The way here, written like a path: uploads / router.log / incidents. */}
        <nav aria-label="Breadcrumb">
          <ol className="flex flex-wrap items-center gap-x-1.5 font-mono text-2xs text-faint">
            {crumbs.map((crumb, i) => (
              <li key={i} className="flex min-w-0 items-center gap-x-1.5">
                {i > 0 && <span aria-hidden="true">/</span>}
                {crumb.to ? (
                  <Link to={crumb.to} className="truncate hover:text-ink hover:underline">
                    {crumb.label}
                  </Link>
                ) : (
                  <span aria-current="page" className="truncate text-muted">
                    {crumb.label}
                  </span>
                )}
              </li>
            ))}
          </ol>
        </nav>
        <h1 className="display mt-2 text-3xl leading-[1.1] text-balance break-words text-ink sm:text-4xl">{title}</h1>
        {meta && <div className="mt-2 text-sm text-muted">{meta}</div>}
      </div>
      {actions && <div className="flex shrink-0 gap-2">{actions}</div>}
    </div>
  );
}
