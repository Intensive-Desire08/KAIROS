import type { MetricCardProps } from '../../types';

export default function MetricCard({ label, value, detail }: MetricCardProps) {
  return (
    <div className="summary-metric min-w-0">
      <div className="mb-1 text-sm text-slate-400">{label}</div>
      <div className="aviation-number font-semibold text-slate-50">{value}</div>
      <div className="mt-1 text-sm text-slate-400">{detail}</div>
    </div>
  );
}
