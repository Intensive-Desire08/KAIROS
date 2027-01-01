import type { ActionsPanelProps } from '../types';
import Panel from './ui/Panel';

const severityColors = {
  low: 'text-sky-300',
  medium: 'text-amber-300',
  high: 'text-orange-300',
  critical: 'text-rose-300',
};

export default function ActionsPanel({ actions }: ActionsPanelProps) {
  return (
    <Panel title="Security actions" subtitle="Policy engine queue">
      <div className="space-y-3">
        {actions.map((action) => (
          <div key={action.id} className="rounded-2xl border border-slate-800 bg-slate-900/80 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-sm font-medium text-slate-100">{action.type}</span>
              <span className={`text-[10px] ${severityColors[action.severity]}`}>
                {action.severity.charAt(0).toUpperCase()}{action.severity.slice(1)}
              </span>
            </div>
            <p className="text-sm text-slate-300">{action.summary}</p>
            <div className="mt-3 flex items-center justify-between text-[11px] text-slate-400">
              <span>{action.target}</span>
              <span className="rounded-full border border-slate-700 px-2 py-0.5">
                {action.status.charAt(0).toUpperCase()}{action.status.slice(1)}
              </span>
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}
