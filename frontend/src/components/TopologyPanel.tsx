import { Component, lazy, Suspense, useEffect, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import type { TopologyPanelProps } from '../types';
import Panel from './ui/Panel';
import {
  getNodeRadius,
  getNodeStatusColor,
  getThreatColor,
  getThreatWidth,
  hasWebGL,
  limitTopologyData,
  updateLowFpsState,
} from './topologyGraph';

const ForceGraph3D = lazy(() => import('./ForceGraph3D'));

interface GraphErrorBoundaryProps {
  children: ReactNode;
  onError: () => void;
}

interface GraphErrorBoundaryState {
  failed: boolean;
}

class GraphErrorBoundary extends Component<GraphErrorBoundaryProps, GraphErrorBoundaryState> {
  state: GraphErrorBoundaryState = { failed: false };

  static getDerivedStateFromError(): GraphErrorBoundaryState {
    return { failed: true };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    this.props.onError();
  }

  render() {
    return this.state.failed ? null : this.props.children;
  }
}

export default function TopologyPanel({ topology, connections }: TopologyPanelProps) {
  const [view, setView] = useState<'3d' | '2d'>('2d');
  const [webglAvailable, setWebglAvailable] = useState(false);
  const [graphFailed, setGraphFailed] = useState(false);
  const [fallbackReason, setFallbackReason] = useState('');
  const { nodes, edges } = limitTopologyData(topology, connections);

  useEffect(() => {
    const available = hasWebGL();
    setWebglAvailable(available);
    setView(available ? '3d' : '2d');
    if (!available) setFallbackReason('WebGL unavailable · showing 2D topology');
  }, []);

  useEffect(() => {
    if (view !== '3d' || !webglAvailable || graphFailed) return undefined;

    let frameCount = 0;
    let intervalStart = performance.now();
    let lowFpsSince: number | null = null;
    let animationFrame = 0;
    const measureFrame = (timestamp: number) => {
      frameCount += 1;
      const elapsed = timestamp - intervalStart;
      if (elapsed >= 1000) {
        const sampleStart = intervalStart;
        const fps = (frameCount * 1000) / elapsed;
        const result = updateLowFpsState(lowFpsSince ?? sampleStart, fps, timestamp);
        lowFpsSince = result.lowFpsSince;
        frameCount = 0;
        intervalStart = timestamp;

        if (result.shouldFallback) {
          setFallbackReason('Frame rate below 20 fps · showing 2D topology');
          setView('2d');
          return;
        }
      }
      animationFrame = requestAnimationFrame(measureFrame);
    };

    animationFrame = requestAnimationFrame(measureFrame);
    return () => cancelAnimationFrame(animationFrame);
  }, [graphFailed, view, webglAvailable]);

  const switchTo2D = (reason: string) => {
    setGraphFailed(true);
    setFallbackReason(reason);
    setView('2d');
  };

  return (
    <Panel title="Topology" subtitle="3D force graph · device session distribution">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex gap-2" role="group" aria-label="Topology view">
          <button
            type="button"
            className={`rounded-lg border px-3 py-1 text-xs ${view === '3d' ? 'border-cyan-400 bg-cyan-400/10 text-cyan-200' : 'border-slate-700 text-slate-300'}`}
            aria-pressed={view === '3d'}
            disabled={!webglAvailable || graphFailed}
            onClick={() => {
              setFallbackReason('');
              setView('3d');
            }}
          >
            3D
          </button>
          <button
            type="button"
            className={`rounded-lg border px-3 py-1 text-xs ${view === '2d' ? 'border-cyan-400 bg-cyan-400/10 text-cyan-200' : 'border-slate-700 text-slate-300'}`}
            aria-pressed={view === '2d'}
            onClick={() => setView('2d')}
          >
            2D
          </button>
        </div>
        {fallbackReason ? (
          <span className="text-xs text-amber-200" role="status">{fallbackReason}</span>
        ) : null}
      </div>

      {view === '3d' && webglAvailable && !graphFailed ? (
        <GraphErrorBoundary onError={() => switchTo2D('3D graph unavailable · showing 2D topology')}>
          <Suspense fallback={<div className="h-72 animate-pulse rounded-2xl border border-slate-800 bg-slate-950/80" />}>
            <ForceGraph3D topology={nodes} connections={edges} />
          </Suspense>
        </GraphErrorBoundary>
      ) : (
        <div className="h-72 overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/80">
          <svg viewBox="0 0 100 100" className="h-full w-full" aria-label="2D topology graph" role="img">
            {edges.map((edge) => {
              const fromIndex = nodes.findIndex((node) => node.id === edge.source);
              const toIndex = nodes.findIndex((node) => node.id === edge.target);
              if (fromIndex < 0 || toIndex < 0) return null;
              const fromAngle = (2 * Math.PI * fromIndex) / Math.max(nodes.length, 1);
              const toAngle = (2 * Math.PI * toIndex) / Math.max(nodes.length, 1);
              return (
                <line
                  key={`${edge.source}-${edge.target}-${edge.session_id}`}
                  x1={50 + 36 * Math.cos(fromAngle)}
                  y1={50 + 36 * Math.sin(fromAngle)}
                  x2={50 + 36 * Math.cos(toAngle)}
                  y2={50 + 36 * Math.sin(toAngle)}
                  stroke={getThreatColor(edge.threat_score)}
                  strokeWidth={getThreatWidth(edge.threat_score)}
                  opacity="0.75"
                />
              );
            })}
            {nodes.map((node, index) => {
              const angle = (2 * Math.PI * index) / Math.max(nodes.length, 1);
              const x = 50 + 36 * Math.cos(angle);
              const y = 50 + 36 * Math.sin(angle);
              return (
                <g key={node.id} transform={`translate(${x}, ${y})`}>
                  <circle
                    r={getNodeRadius(node.sessions)}
                    fill={getNodeStatusColor(node.status)}
                    opacity="0.9"
                  />
                  <text y={getNodeRadius(node.sessions) + 5} textAnchor="middle" fill="#e2e8f0" fontSize="4">
                    {node.id}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </Panel>
  );
}
