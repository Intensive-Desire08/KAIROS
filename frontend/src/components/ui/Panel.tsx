import type { PanelProps } from '../../types';

export default function Panel({ title, subtitle, children }: PanelProps) {
  return (
    <div className="rounded-3xl border border-slate-800 bg-slate-900/60 p-4 shadow-panel">
      <div className="mb-4 flex items-end justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">{title}</h2>
          <p className="text-xs text-slate-400">{subtitle}</p>
        </div>
        <div className="h-2 w-12 rounded-full bg-gradient-to-r from-cyan-400 to-violet-500" />
      </div>
      {children}
    </div>
  );
}
