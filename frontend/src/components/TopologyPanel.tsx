import { Component, lazy, Suspense, useEffect, useRef, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import type { TopologyPanelProps } from '../types';
import { getDeviceRegistryStatus } from '../utils/deviceRegistryStatus';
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
const nodeTypes = ['drone', 'base_station', 'laptop'] as const;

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

function TopologyIcon({ type }: { type: string }) {
  return (
    <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 48 48" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      {type === 'drone' ? (
        <>
          <path d="M12 12 36 36M36 12 12 36M18 18l12 12" />
          <circle cx="12" cy="12" r="5" />
          <circle cx="36" cy="12" r="5" />
          <circle cx="12" cy="36" r="5" />
          <circle cx="36" cy="36" r="5" />
          <circle cx="24" cy="24" r="3" fill="currentColor" />
        </>
      ) : type === 'base_station' ? (
        <>
          <path d="M24 39V13M14 39h20M16 20a11 11 0 0 1 16 0M10 14a19 19 0 0 1 28 0" />
        </>
      ) : (
        <>
          <rect x="10" y="9" width="28" height="22" rx="1" />
          <path d="M6 38h36l-4-7H10z" />
        </>
      )}
    </svg>
  );
}

function TopologyNodeGlyph({
  type,
  color,
  radius,
}: {
  type: string;
  color: string;
  radius: number;
}) {
  const normalizedType = type.toLowerCase();
  return (
    <g>
      <circle r={radius} fill={color} stroke={color} strokeWidth="0.75" />
      <g
        transform="scale(0.5)"
        fill="none"
        stroke="rgb(var(--kairos-panel))"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        {normalizedType === 'drone' ? (
          <>
            <path d="M-5 -5 5 5M5 -5-5 5" />
            <circle cx="-5" cy="-5" r="2" />
            <circle cx="5" cy="-5" r="2" />
            <circle cx="-5" cy="5" r="2" />
            <circle cx="5" cy="5" r="2" />
            <circle r="1.5" fill="rgb(var(--kairos-panel))" />
          </>
        ) : normalizedType === 'base_station' ? (
          <>
            <path d="M0 5V-6M-5 5H5M-4-1a5 5 0 0 1 8 0M-6-4a8 8 0 0 1 12 0" />
          </>
        ) : normalizedType === 'laptop' ? (
          <>
            <rect x="-5" y="-5" width="10" height="7" />
            <path d="M-7 5H7L5 2H-5Z" />
          </>
        ) : (
          <circle r="4" />
        )}
      </g>
    </g>
  );
}

export default function TopologyPanel({ topology, connections, devices }: TopologyPanelProps) {
  const plotRef = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<'3d' | '2d'>('2d');
  const [webglAvailable, setWebglAvailable] = useState(false);
  const [graphFailed, setGraphFailed] = useState(false);
  const [fallbackReason, setFallbackReason] = useState('');
  const [svgLabelSize, setSvgLabelSize] = useState(4.8);
  const [now, setNow] = useState(Date.now);
  const { nodes, edges } = limitTopologyData(topology, connections);
  const devicesById = new Map(devices.map((device) => [device.id, device]));
  const registryNodes = nodes.map((node) => {
    const device = devicesById.get(node.id);
    return device
      ? { ...node, status: getDeviceRegistryStatus(device, now) }
      : node;
  });

  useEffect(() => {
    const available = hasWebGL();
    setWebglAvailable(available);
    if (!available) setFallbackReason('WebGL unavailable · showing 2D topology');
  }, []);

  useEffect(() => {
    if (devices.length === 0) return undefined;
    const interval = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(interval);
  }, [devices.length]);

  useEffect(() => {
    const plot = plotRef.current;
    if (view !== '2d' || !plot) return undefined;

    const updateLabelSize = () => {
      const scale = Math.min(plot.clientWidth, plot.clientHeight) / 100;
      if (scale > 0) setSvgLabelSize(13 / scale);
    };
    updateLabelSize();

    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', updateLabelSize);
      return () => window.removeEventListener('resize', updateLabelSize);
    }

    const observer = new ResizeObserver(updateLabelSize);
    observer.observe(plot);
    return () => observer.disconnect();
  }, [view]);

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
    <Panel title="Topology" subtitle="2D network topology · device session distribution">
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

      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-2 text-sm text-slate-500" aria-label="Topology node types">
        {nodeTypes.map((type) => (
          <span key={type} className="inline-flex items-center gap-2">
            <TopologyIcon type={type} />
            {type === 'base_station' ? 'Base station' : type === 'drone' ? 'Drone' : 'Laptop'}
          </span>
        ))}
      </div>

      {view === '3d' && webglAvailable && !graphFailed ? (
        <GraphErrorBoundary onError={() => switchTo2D('3D graph unavailable · showing 2D topology')}>
          <Suspense fallback={<div className="topology-plot h-[420px] rounded-2xl border border-slate-800 sm:h-[480px]" />}>
            <ForceGraph3D topology={registryNodes} connections={edges} />
          </Suspense>
        </GraphErrorBoundary>
      ) : (
        <div ref={plotRef} className="topology-plot h-[420px] overflow-hidden rounded-2xl border border-slate-800 sm:h-[480px]">
          <svg viewBox="0 0 100 100" className="h-full w-full" aria-label="2D topology graph" role="img">
            {edges.map((edge) => {
              const fromIndex = registryNodes.findIndex((node) => node.id === edge.source);
              const toIndex = registryNodes.findIndex((node) => node.id === edge.target);
              if (fromIndex < 0 || toIndex < 0) return null;
              const fromAngle = (2 * Math.PI * fromIndex) / Math.max(registryNodes.length, 1);
              const toAngle = (2 * Math.PI * toIndex) / Math.max(registryNodes.length, 1);
              const radius = registryNodes.length === 1 ? 0 : 30;
              const x1 = 50 + radius * Math.cos(fromAngle);
              const y1 = 50 + radius * Math.sin(fromAngle);
              const x2 = 50 + radius * Math.cos(toAngle);
              const y2 = 50 + radius * Math.sin(toAngle);
              const threatColor = getThreatColor(edge.threat_score);
              return (
                <g key={`${edge.source}-${edge.target}-${edge.session_id}`}>
                  <line
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={threatColor}
                    strokeWidth={getThreatWidth(edge.threat_score)}
                    opacity="0.9"
                  />
                  <text
                    x={(x1 + x2) / 2}
                    y={(y1 + y2) / 2 - 1.5}
                    textAnchor="middle"
                    fill={threatColor}
                    stroke="rgb(var(--kairos-panel))"
                    strokeWidth="1.5"
                    paintOrder="stroke"
                    fontSize={svgLabelSize}
                    fontWeight="700"
                  >
                    {edge.threat_score.toFixed(2)}
                  </text>
                </g>
              );
            })}
            {registryNodes.map((node, index) => {
              const angle = (2 * Math.PI * index) / Math.max(registryNodes.length, 1);
              const radiusFromCenter = registryNodes.length === 1 ? 0 : 30;
              const x = 50 + radiusFromCenter * Math.cos(angle);
              const y = 50 + radiusFromCenter * Math.sin(angle);
              const color = getNodeStatusColor(node.status);
              const nodeRadius = Math.max(4, Math.min(getNodeRadius(node.sessions) / 2, 5));
              return (
                <g
                  key={node.id}
                  transform={`translate(${x}, ${y})`}
                  aria-label={`${node.id} · ${node.type.replace(/_/g, ' ')} · ${node.status}`}
                >
                  <title>{`${node.id} · ${node.type.replace(/_/g, ' ')} · ${node.status}`}</title>
                  <TopologyNodeGlyph
                    type={node.type}
                    color={color}
                    radius={nodeRadius}
                  />
                  <text
                    y={nodeRadius + 8}
                    textAnchor="middle"
                    fill="rgb(var(--kairos-text))"
                    fontSize={svgLabelSize}
                    fontWeight="600"
                    stroke="rgb(var(--kairos-panel))"
                    strokeWidth="1"
                    paintOrder="stroke"
                  >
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
