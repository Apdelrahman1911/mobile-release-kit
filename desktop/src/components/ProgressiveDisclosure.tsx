import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { setupDisclosureOpen } from '../setupOverview.ts';

// Keep the original controls mounted once opened, including drafts and confirmation
// dialogs. Closing a details element is not closing/cancelling a native task.
// Defer mounting until the section is first opened (or needs attention) so
// collapsed panels do not bloat the DOM/Accessibility tree or trigger mount-time
// IPC calls before the user reveals them.
export function ProgressiveDisclosure({ title, description, children, needsAttention = false, reveal = 0 }: {
  title: string;
  description?: string;
  children: ReactNode;
  needsAttention?: boolean;
  reveal?: number;
}) {
  const details = useRef<HTMLDetailsElement>(null);
  const summary = useRef<HTMLElement>(null);
  const [expanded, setExpanded] = useState(false);
  const isOpen = setupDisclosureOpen(expanded, needsAttention);
  const [mounted, setMounted] = useState(isOpen);
  if (isOpen && !mounted) setMounted(true);
  useEffect(() => {
    if (reveal === 0) return;
    setExpanded(true);
    setMounted(true);
    // Focus follows only an explicit "open this section" click. Background
    // status changes may reveal attention, but never steal keyboard focus.
    summary.current?.focus({ preventScroll: true });
    details.current?.scrollIntoView({ block: 'nearest' });
  }, [reveal]);
  return <details ref={details} className="guided-disclosure ui-disclosure" open={isOpen}
    onToggle={(event) => {
      const requested = event.currentTarget.open;
      if (!requested && needsAttention) event.currentTarget.open = true;
      else {
        if (requested) setMounted(true);
        setExpanded(requested);
      }
    }}>
    <summary ref={summary} onClick={(event) => { if (needsAttention) event.preventDefault(); }}>
      {title}{needsAttention && <span className="guided-attention-label">Needs your attention · kept open</span>}
    </summary>
    {mounted && <>
      {description && <p className="guided-disclosure-description">{description}</p>}
      {children}
    </>}
  </details>;
}
