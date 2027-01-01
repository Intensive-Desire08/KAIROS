import type { MetricCardProps } from '../../types';

export default function MetricCard({ label, value, detail, tone }: MetricCardProps) {
  const border = {
    normal: 'border-emerald-500/30 bg-emerald-500/5',
    elevated: 'border-amber-500/30 bg-amber-500/5',
    critical: 'border-rose-500/30 bg-rose-500/5',
  }[tone];

  return (
    <div className={`rounded-2xl border p-4 shadow-panel ${border}`}>
      <div className="mb-3 text-[11px] uppercase tracking-[0.22em] text-slate-400">{label}</div>
      <div className="text-3xl font-semibold text-slate-50">{value}</div>
      <div className="mt-2 text-sm text-slate-400">{detail}</div>
    </div>
  );
}
