import { useEffect, useRef, useState } from 'react';

/** Seconds → `m:ss`, or `h:mm:ss` once past an hour. */
function fmt(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${m}:${pad(sec)}`;
}

/**
 * Live elapsed-time display for a running job. Ticks every second while
 * `running`; when it stops it freezes on the final duration. Renders nothing
 * until `since` is set.
 */
export function Elapsed({ since, running }: { since?: number; running: boolean }) {
  const [, tick] = useState(0);
  const frozen = useRef<number | null>(null);

  useEffect(() => {
    if (since === undefined) return;
    if (running) {
      frozen.current = null;
      const t = setInterval(() => tick((n) => n + 1), 1000);
      return () => clearInterval(t);
    }
    if (frozen.current === null) frozen.current = Date.now(); // freeze on stop
  }, [running, since]);

  if (since === undefined) return null;
  const end = running ? Date.now() : (frozen.current ?? Date.now());
  return <span className="elapsed mono">{fmt((end - since) / 1000)}</span>;
}
