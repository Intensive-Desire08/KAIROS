import type { MetricCardProps } from '../../types';

export default function MetricCard({ label, value, detail, tone }: MetricCardProps) {
  const border = {
    cyan: 'border-cyan-500/20 bg-cyan-500/5',
    amber: 'border-amber-500/20 bg-amber-500/5',
    emerald: 'border-emerald-500/20 bg-emerald-500/5',
    purple: 'border-violet-500/20 bg-violet-500/5',
  }[tone];

  return (
    <div className={`rounded-2xl border p-4 shadow-panel ${border}`}>
      <div className="mb-3 text-[11px] uppercase tracking-[0.22em] text-slate-400">{label}</div>
      <div className="text-3xl font-semibold text-slate-50">{value}</div>
      <div className="mt-2 text-sm text-slate-400">{detail}</div>
    </div>
  );
}
