import type { TopologyEdge, TopologyNode } from '../types';

export const MAX_TOPOLOGY_NODES = 50;
export const MAX_TOPOLOGY_EDGES = 100;
export const LOW_FPS_THRESHOLD = 20;
export const LOW_FPS_DURATION_MS = 3000;

type ThemeColorToken =
  | '--kairos-background'
  | '--kairos-panel'
  | '--kairos-border'
  | '--kairos-text'
  | '--kairos-green'
  | '--kairos-yellow'
  | '--kairos-orange'
  | '--kairos-red'
  | '--kairos-unknown';

export function getThemeColor(token: ThemeColorToken): string {
  if (typeof document === 'undefined') return `var(${token})`;
  const dashboard = document.querySelector<HTMLElement>('.kairos-dashboard');
  const value = getComputedStyle(dashboard ?? document.documentElement)
    .getPropertyValue(token)
    .trim();
  return value ? `rgb(${value})` : `var(${token})`;
}

export function limitTopologyData(nodes: TopologyNode[], edges: TopologyEdge[]) {
  const limitedNodes = nodes.slice(0, MAX_TOPOLOGY_NODES);
  const nodeIds = new Set(limitedNodes.map((node) => node.id));
  const limitedEdges = edges
    .filter((edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target))
    .slice(0, MAX_TOPOLOGY_EDGES);

  return { nodes: limitedNodes, edges: limitedEdges };
}

export function getNodeStatusColor(status: string): string {
  const normalizedStatus = status.toLowerCase();
  if (normalizedStatus === 'offline') return getThemeColor('--kairos-unknown');
  if (['blocked', 'unhealthy'].includes(normalizedStatus)) return getThemeColor('--kairos-red');
  if (['elevated', 'degraded', 'suspicious', 'warning'].includes(normalizedStatus)) {
    return getThemeColor('--kairos-yellow');
  }
  return getThemeColor('--kairos-green');
}

export function getThreatColor(score: number): string {
  if (score >= 0.75) return getThemeColor('--kairos-red');
  if (score >= 0.5) return getThemeColor('--kairos-orange');
  if (score >= 0.25) return getThemeColor('--kairos-yellow');
  return getThemeColor('--kairos-green');
}

export function getThreatWidth(score: number): number {
  return 1 + Math.max(0, Math.min(score, 1)) * 4;
}

export function getNodeRadius(sessions: number): number {
  return 4 + Math.sqrt(Math.max(0, sessions)) * 2;
}

export function updateLowFpsState(
  lowFpsSince: number | null,
  fps: number,
  now: number,
): { lowFpsSince: number | null; shouldFallback: boolean } {
  if (fps >= LOW_FPS_THRESHOLD) return { lowFpsSince: null, shouldFallback: false };

  const nextLowFpsSince = lowFpsSince ?? now;
  return {
    lowFpsSince: nextLowFpsSince,
    shouldFallback: now - nextLowFpsSince >= LOW_FPS_DURATION_MS,
  };
}

export function hasWebGL(): boolean {
  if (typeof document === 'undefined') return false;
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      canvas.getContext('webgl2')
      || canvas.getContext('webgl')
      || canvas.getContext('experimental-webgl'),
    );
  } catch {
    return false;
  }
}
