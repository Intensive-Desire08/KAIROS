import type { DeviceHealthPanelProps } from '../types';
import Panel from './ui/Panel';

export default function DeviceHealth({ devices }: DeviceHealthPanelProps) {
  return (
    <Panel title="Device health" subtitle="Cryptographic endpoints">
      <div className="space-y-3">
        {devices.map((device) => (
          <div key={device.id} className="rounded-2xl border border-slate-800 bg-slate-900/80 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-medium text-slate-100">{device.name}</span>
              <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase ${device.status === 'online' ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : device.status === 'warning' ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-300'}`}>
                {device.status}
              </span>
            </div>
            <div className="grid grid-cols-3 gap-2 text-[11px] text-slate-400">
              <div>
                <span className="block text-slate-500">entropy</span>
                <strong className="text-slate-200">{device.entropy}%</strong>
              </div>
              <div>
                <span className="block text-slate-500">latency</span>
                <strong className="text-slate-200">{device.latency} ms</strong>
              </div>
              <div>
                <span className="block text-slate-500">risk</span>
                <strong className="text-slate-200">{device.risk.toFixed(2)}</strong>
              </div>
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}
