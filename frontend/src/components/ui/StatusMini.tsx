import type { StatusMiniProps } from '../../types';

export default function StatusMini({ label, value, tone }: StatusMiniProps) {
  const classes = {
    success: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    warning: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
    danger: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
    info: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  }[tone];

  return (
    <div className={`rounded-xl border p-3 ${classes} ${tone === 'warning' ? 'status-mini-warning' : ''}`}>
      <div className="text-[11px] uppercase tracking-[0.2em] opacity-80">{label}</div>
      <div className="mt-2 text-sm font-medium">
        {value.charAt(0).toUpperCase()}{value.slice(1)}
      </div>
    </div>
  );
}
