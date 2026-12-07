import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { ThreatChartProps } from '../types';
import Panel from './ui/Panel';

export default function ThreatChart({ threatHistory }: ThreatChartProps) {
  return (
    <Panel title="Threat telemetry" subtitle="Score over time">
      <div className="h-72">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={threatHistory} margin={{ top: 18, right: 16, bottom: 0, left: -10 }}>
            <defs>
              <linearGradient id="threatGradient" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.75} />
                <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.05} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#1e293b" strokeDasharray="4 4" vertical={false} />
            <XAxis dataKey="time" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
            <YAxis tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} domain={[0, 1]} />
            <Tooltip
              contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 12 }}
              labelStyle={{ color: '#e2e8f0' }}
            />
            <Area type="monotone" dataKey="score" stroke="#38bdf8" fill="url(#threatGradient)" strokeWidth={3} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Panel>
  );
}
