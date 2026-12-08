import type { ThreatPostureProps } from '../types';
import Panel from './ui/Panel';
import StatusMini from './ui/StatusMini';

export default function ThreatPosture({ snapshot, threatLevel }: ThreatPostureProps) {
  return (
    <Panel title="Threat posture" subtitle="Current assessment">
      <div className="space-y-5">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-sm text-slate-400">Risk trend</span>
            <span className="text-sm font-medium text-cyan-300">{threatLevel.toUpperCase()}</span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-gradient-to-r from-emerald-400 via-amber-400 to-rose-500"
              style={{ width: `${Math.min(snapshot.summary.max_threat_score * 100, 100)}%` }}
            />
          </div>
          <div className="mt-3 flex justify-between text-[11px] text-slate-400">
            <span>0.00</span>
            <span>0.50</span>
            <span>1.00</span>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <StatusMini label="Gateway" value={snapshot.status.gatewayOnline ? 'online' : 'offline'} tone={snapshot.status.gatewayOnline ? 'success' : 'danger'} />
          <StatusMini
            label="ML model"
            value={snapshot.status.gatewayOnline ? snapshot.status.mlStatus : 'unavailable'}
            tone={snapshot.status.gatewayOnline && snapshot.status.mlStatus === 'operational' ? 'success' : 'warning'}
          />
          <StatusMini
            label="Entropy source"
            value={snapshot.status.gatewayOnline ? snapshot.status.entropyStatus : 'unavailable'}
            tone={snapshot.status.gatewayOnline ? 'info' : 'warning'}
          />
          <StatusMini label="Threat events" value={`${snapshot.events.length}`} tone="warning" />
        </div>
      </div>
    </Panel>
  );
}
