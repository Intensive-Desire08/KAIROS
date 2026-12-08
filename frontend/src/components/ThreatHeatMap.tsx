import type { HeatmapPoint } from '../types';
import Panel from './ui/Panel';

interface ThreatHeatMapProps {
  points: HeatmapPoint[];
}

function heatColor(score: number): string {
  if (score >= 0.75) return 'bg-rose-500/90';
  if (score >= 0.5) return 'bg-orange-400/90';
  if (score >= 0.25) return 'bg-amber-300/90';
  return 'bg-cyan-500/70';
}

export default function ThreatHeatMap({ points }: ThreatHeatMapProps) {
  const columns = Math.max(1, ...points.map((point) => Math.round(point.x)));
  const rows = Math.max(1, ...points.map((point) => Math.round(point.y)));

  return (
    <Panel title="Threat heat map" subtitle="Average device threat">
      {points.length === 0 ? (
        <p className="py-8 text-center text-sm text-slate-400">No heat map data available.</p>
      ) : (
        <div
          role="grid"
          aria-label="Device threat heat map"
          className="grid gap-2"
          style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}
        >
          {points.map((point) => (
            <div
              key={point.device_id}
              role="gridcell"
              aria-label={`${point.device_id}: threat ${point.avg_threat.toFixed(2)}`}
              title={`${point.device_id}: ${point.avg_threat.toFixed(2)}`}
              className={`flex aspect-square min-h-8 items-center justify-center rounded-lg text-[10px] font-medium text-slate-950 ${heatColor(point.avg_threat)}`}
              style={{
                gridColumnStart: Math.max(1, Math.round(point.x)),
                gridRowStart: Math.max(1, Math.round(point.y)),
              }}
            >
              {point.device_id}
            </div>
          ))}
        </div>
      )}
      <div className="mt-4 flex justify-end gap-3 text-[10px] text-slate-400">
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-cyan-500" />low</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-amber-300" />elevated</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-orange-400" />high</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-rose-500" />critical</span>
      </div>
    </Panel>
  );
}
