import { Check, Copy } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { toneIcon, type Tone } from './lib';

export function ToneIcon({ tone, label, size = 20 }: { tone: Tone; label?: string; size?: number }) {
  const Icon = toneIcon[tone];
  return <Icon className={`tone-icon tone-${tone}`} size={size} aria-hidden={!label} aria-label={label} role={label ? 'img' : undefined} />;
}

export function CopyButton({ text, label, children }: { text: string; label?: string; children?: ReactNode }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setState('done'); } catch { setState('failed'); }
    setTimeout(() => setState('idle'), 1600);
  };
  const word = state === 'done' ? 'Copied' : state === 'failed' ? 'Couldn’t copy' : children;
  return (
    <button type="button" className={children ? 'button' : 'icon-button'} onClick={copy} aria-label={children ? undefined : state === 'done' ? 'Copied' : label}>
      {state === 'done' ? <Check size={18} aria-hidden /> : <Copy size={18} aria-hidden />}{word}
    </button>
  );
}

export const Empty = ({ children }: { children: ReactNode }) => <p className="empty">{children}</p>;
