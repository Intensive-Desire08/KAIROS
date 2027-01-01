import type { HeatmapPoint } from '../types';
import Panel from './ui/Panel';

interface ThreatHeatMapProps {
  points: HeatmapPoint[];
}

function heatColor(score: number): string {
  if (score >= 0.75) return 'bg-rose-500/90';
  if (score >= 0.5) return 'bg-orange-400/90';
  if (score >= 0.25) return 'bg-amber-300/90';
  return 'bg-terminal-blue/70';
}

export default function ThreatHeatMap({ points }: ThreatHeatMapProps) {
  return (
    <Panel title="Threat heat map" subtitle="Average device threat">
      {points.length === 0 ? (
        <p className="py-8 text-center text-sm text-slate-400">No heat map data available.</p>
      ) : (
        <div role="grid" aria-label="Device threat heat map" className="grid grid-cols-2 gap-3 sm:grid-cols-3">
          {points.map((point) => (
            <div key={point.device_id} role="gridcell" className="min-w-0 text-center">
              <div
                aria-label={`${point.device_id}: threat ${point.avg_threat.toFixed(2)}`}
                title={`${point.device_id}: ${point.avg_threat.toFixed(2)}`}
                className={`h-10 rounded-lg ${heatColor(point.avg_threat)}`}
              />
              <span className="mt-1 block break-all text-[10px] text-slate-300" title={point.device_id}>
                {point.device_id}
              </span>
            </div>
          ))}
        </div>
      )}
      <div className="mt-4 flex justify-end gap-3 text-[10px] text-slate-400">
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-terminal-blue" />low</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-amber-300" />Elevated</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-orange-400" />High</span>
        <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-rose-500" />Critical</span>
      </div>
    </Panel>
  );
}
