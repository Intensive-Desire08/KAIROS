import type { TopologyPanelProps } from '../types';
import Panel from './ui/Panel';

export default function TopologyPanel({ topology, connections }: TopologyPanelProps) {
  return (
    <Panel title="Topology" subtitle="Distribution map">
      <div className="relative h-72 overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/80">
        <svg viewBox="0 0 100 100" className="h-full w-full">
          <defs>
            <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3.5" orient="auto">
              <path d="M0,0 L0,7 L7,3.5 z" fill="#38bdf8" opacity="0.7" />
            </marker>
          </defs>
          {connections.map((connection) => {
            const from = topology.find((node) => node.id === connection.from);
            const to = topology.find((node) => node.id === connection.to);
            if (!from || !to) return null;
            return (
              <line
                key={`${connection.from}-${connection.to}`}
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke="#38bdf8"
                opacity={0.35 + connection.strength * 0.65}
                strokeWidth={1 + connection.strength}
                markerEnd="url(#arrow)"
              />
            );
          })}
          {topology.map((node) => (
            <g key={node.id} transform={`translate(${node.x}, ${node.y})`}>
              <circle r={8 + (node.type === 'gateway' ? 4 : 0)} fill={node.type === 'gateway' ? '#22d3ee' : node.type === 'policy' ? '#60a5fa' : node.type === 'ml' ? '#f59e0b' : node.type === 'sensor' ? '#34d399' : '#a78bfa'} opacity={0.9} />
              <text y={16} textAnchor="middle" fill="#e2e8f0" fontSize="4">{node.label}</text>
            </g>
          ))}
        </svg>
      </div>
    </Panel>
  );
}
