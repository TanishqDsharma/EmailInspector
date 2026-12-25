import { MoveHorizontal } from 'lucide-react';
import { useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';

const clamp = (n: number) => Math.min(100, Math.max(0, n));

/**
 * Two drawings of the same thing in the same place. `scan` is how much of the width,
 * from the left, still shows the ordinary view.
 */
export function ScanStage({ plain, xray, scan, onScan, anywhere, label }: {
  plain: ReactNode; xray: ReactNode; scan: number; onScan: (n: number) => void; anywhere?: boolean; label: string;
}) {
  const stage = useRef<HTMLDivElement>(null);
  const [dragging, setDragging] = useState(false);
  const place = (e: PointerEvent) => {
    const box = stage.current!.getBoundingClientRect();
    onScan(clamp(((e.clientX - box.left) / box.width) * 100));
  };
  const drag = {
    onPointerDown: (e: PointerEvent<HTMLElement>) => { if (e.button) return; e.currentTarget.setPointerCapture(e.pointerId); setDragging(true); place(e); },
    onPointerMove: (e: PointerEvent) => { if (dragging) place(e); },
    onPointerUp: () => setDragging(false),
    onPointerCancel: () => setDragging(false),
  };
  const keys = (e: KeyboardEvent) => {
    const next = { ArrowLeft: scan - 5, ArrowRight: scan + 5, ArrowDown: scan - 5, ArrowUp: scan + 5, Home: 0, End: 100 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    onScan(clamp(next));
  };
  return (
    <div ref={stage} className={`scan-stage${dragging ? ' dragging' : ''}${anywhere ? ' anywhere' : ''}`} style={{ '--scan': scan } as React.CSSProperties} {...(anywhere ? drag : {})}>
      <div className="layer xray">{xray}</div>
      <div className="layer plain" inert aria-hidden="true">{plain}</div>
      <div className="scan-bar" {...(anywhere ? {} : drag)}>
        <span className="scan-handle" role="slider" tabIndex={0} aria-label={label} aria-orientation="horizontal"
          aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(scan)} aria-valuetext={`${Math.round(100 - scan)}% X-rayed`} onKeyDown={keys}>
          <MoveHorizontal size={22} aria-hidden />
        </span>
      </div>
    </div>
  );
}
