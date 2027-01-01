import { motion } from 'framer-motion';
import type { ThreatLevel } from '../types';
import { getThreatColor } from './topologyGraph';
import Panel from './ui/Panel';

interface ThreatGaugeProps {
  score: number;
  level: ThreatLevel;
}

const zones = [
  { start: 0, end: 0.25, color: 'rgb(var(--kairos-green))' },
  { start: 0.25, end: 0.5, color: 'rgb(var(--kairos-yellow))' },
  { start: 0.5, end: 0.75, color: 'rgb(var(--kairos-orange))' },
  { start: 0.75, end: 1, color: 'rgb(var(--kairos-red))' },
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
  const threatColor = getThreatColor(safeScore);
  const formattedLevel = `${level.charAt(0).toUpperCase()}${level.slice(1)}`;

  return (
    <Panel title="Threat gauge" subtitle="Current maximum threat score">
      <div className="flex flex-col items-center">
        <svg
          viewBox="0 0 200 130"
          role="img"
          aria-label={`Threat score ${safeScore.toFixed(2)}, ${formattedLevel} security level`}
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
            stroke={threatColor}
            strokeWidth="3"
            strokeLinecap="round"
            initial={{ x2: 100, y2: 100 }}
            animate={{ x2: needle.x, y2: needle.y }}
            transition={{ duration: 0.45, ease: 'easeOut' }}
          />
          <circle cx="100" cy="100" r="6" fill={threatColor} />
          <text x="24" y="122" fill="rgb(var(--kairos-muted))" fontSize="13">0.00</text>
          <text x="157" y="122" fill="rgb(var(--kairos-muted))" fontSize="13">1.00</text>
        </svg>
        <div className="-mt-2 text-center">
          <div className="text-3xl font-semibold tabular-nums" style={{ color: threatColor }}>{safeScore.toFixed(2)}</div>
          <div className="text-xs font-medium" style={{ color: threatColor }}>
            {formattedLevel} security level
          </div>
        </div>
      </div>
    </Panel>
  );
}
