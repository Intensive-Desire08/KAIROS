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
              <linearGradient id="threatScoreStroke" x1="0" y1="258" x2="0" y2="18" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="rgb(var(--kairos-green))" />
                <stop offset="24.9%" stopColor="rgb(var(--kairos-green))" />
                <stop offset="25.1%" stopColor="rgb(var(--kairos-yellow))" />
                <stop offset="49.9%" stopColor="rgb(var(--kairos-yellow))" />
                <stop offset="50.1%" stopColor="rgb(var(--kairos-orange))" />
                <stop offset="74.9%" stopColor="rgb(var(--kairos-orange))" />
                <stop offset="75.1%" stopColor="rgb(var(--kairos-red))" />
                <stop offset="100%" stopColor="rgb(var(--kairos-red))" />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="rgb(var(--kairos-border))" strokeDasharray="4 4" vertical={false} />
            <XAxis dataKey="time" tick={{ fill: 'rgb(var(--kairos-muted))', fontSize: 13, fontFamily: 'Source Sans 3, sans-serif' }} axisLine={false} tickLine={false} />
            <YAxis dataKey="score" tick={{ fill: 'rgb(var(--kairos-muted))', fontSize: 13, fontFamily: 'Source Sans 3, sans-serif' }} axisLine={false} tickLine={false} domain={[0, 1]} />
            <Tooltip
              contentStyle={{ background: 'rgb(var(--kairos-panel))', border: '1px solid rgb(var(--kairos-border))', borderRadius: 2, fontFamily: 'Source Sans 3, sans-serif', boxShadow: 'none' }}
              labelStyle={{ color: 'rgb(var(--kairos-text))', fontFamily: 'Source Sans 3, sans-serif' }}
            />
            <Area
              type="linear"
              dataKey="score"
              stroke="url(#threatScoreStroke)"
              strokeWidth={3}
              fill="rgb(var(--kairos-primary))"
              fillOpacity={0.1}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Panel>
  );
}
