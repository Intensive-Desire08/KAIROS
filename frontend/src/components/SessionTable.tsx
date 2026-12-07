import type { SessionTableProps, ThreatLevel } from '../types';
import Panel from './ui/Panel';

const healthColors: Record<ThreatLevel, string> = {
  green: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25',
  yellow: 'bg-amber-500/15 text-amber-300 border-amber-500/25',
  orange: 'bg-orange-500/15 text-orange-300 border-orange-500/25',
  red: 'bg-rose-500/15 text-rose-300 border-rose-500/25',
};

export default function SessionTable({ sessions }: SessionTableProps) {
  return (
    <Panel title="Session matrix" subtitle="Protected channels">
      <div className="overflow-hidden rounded-2xl border border-slate-800">
        <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
          <thead className="bg-slate-950/80 text-slate-300">
            <tr>
              <th className="px-3 py-3 font-medium">Session</th>
              <th className="px-3 py-3 font-medium">Source → Target</th>
              <th className="px-3 py-3 font-medium">Status</th>
              <th className="px-3 py-3 font-medium">Key lifetime</th>
              <th className="px-3 py-3 font-medium">Risk</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 bg-slate-900/60">
            {sessions.map((session) => (
              <tr key={session.sessionId} className="hover:bg-slate-800/60">
                <td className="px-3 py-3 text-slate-200">{session.sessionId}</td>
                <td className="px-3 py-3 text-slate-300">{session.source} → {session.target}</td>
                <td className="px-3 py-3">
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase ${healthColors[session.threatScore >= 0.85 ? 'red' : session.threatScore >= 0.7 ? 'orange' : session.threatScore >= 0.45 ? 'yellow' : 'green']}`}>
                    {session.status}
                  </span>
                </td>
                <td className="px-3 py-3 text-slate-300">{session.keyLifetimeRemaining}s</td>
                <td className="px-3 py-3 text-slate-300">{session.threatScore.toFixed(2)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
