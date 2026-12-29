import { ArrowLeft } from "lucide-react";
import { Link } from "react-router";
import { Panel } from "../components/ui";

export function NotFoundPage() {
  return (
    <Panel>
      <div className="space-y-3 p-6">
        <p className="display text-2xl text-ink">There is no page at this address.</p>
        <Link to="/" className="link inline-flex items-center gap-1 text-sm">
          <ArrowLeft aria-hidden="true" className="size-4" /> Back to uploads
        </Link>
      </div>
    </Panel>
  );
}
