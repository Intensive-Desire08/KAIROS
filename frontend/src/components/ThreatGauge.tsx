import { motion } from 'framer-motion';
import type { ThreatLevel } from '../types';
import Panel from './ui/Panel';

interface ThreatGaugeProps {
  score: number;
  level: ThreatLevel;
}

const zones = [
  { start: 0, end: 0.25, color: '#22c55e' },
  { start: 0.25, end: 0.5, color: '#facc15' },
  { start: 0.5, end: 0.75, color: '#fb923c' },
  { start: 0.75, end: 1, color: '#f43f5e' },
];

function gaugePoint(score: number): { x: number; y: number } {
  const angle = Math.PI * (1 + Math.max(0, Math.min(score, 1)));
  return {
    x: 100 + 70 * Math.cos(angle),
    y: 100 + 70 * Math.sin(angle),
  };
}

function arcPath(start: number, end: number): string {
  const from = gaugePoint(start);
  const to = gaugePoint(end);
  return `M ${from.x} ${from.y} A 70 70 0 0 1 ${to.x} ${to.y}`;
}

export default function ThreatGauge({ score, level }: ThreatGaugeProps) {
  const safeScore = Math.max(0, Math.min(score, 1));
  const needle = gaugePoint(safeScore);

  return (
    <Panel title="Threat gauge" subtitle="Current maximum threat score">
      <div className="flex flex-col items-center">
        <svg
          viewBox="0 0 200 130"
          role="img"
          aria-label={`Threat score ${safeScore.toFixed(2)}, ${level} security level`}
          className="w-full max-w-xs"
        >
          {zones.map((zone) => (
            <path
              key={zone.start}
              d={arcPath(zone.start, zone.end)}
              fill="none"
              stroke={zone.color}
              strokeWidth="12"
              strokeLinecap="round"
            />
          ))}
          <motion.line
            x1="100"
            y1="100"
            x2={needle.x}
            y2={needle.y}
            stroke="#e2e8f0"
            strokeWidth="3"
            strokeLinecap="round"
            initial={{ x2: 100, y2: 100 }}
            animate={{ x2: needle.x, y2: needle.y }}
            transition={{ duration: 0.45, ease: 'easeOut' }}
          />
          <circle cx="100" cy="100" r="6" fill="#22d3ee" />
          <text x="24" y="122" fill="#94a3b8" fontSize="10">0.00</text>
          <text x="157" y="122" fill="#94a3b8" fontSize="10">1.00</text>
        </svg>
        <div className="-mt-2 text-center">
          <div className="text-3xl font-semibold tabular-nums text-slate-50">{safeScore.toFixed(2)}</div>
          <div className="text-xs font-medium uppercase tracking-[0.18em] text-cyan-300">
            {level} security level
          </div>
        </div>
      </div>
    </Panel>
  );
}
