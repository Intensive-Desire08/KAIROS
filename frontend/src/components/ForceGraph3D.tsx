import { useEffect, useRef, useState } from 'react';
import ForceGraph from 'react-force-graph-3d';
import type { TopologyEdge, TopologyNode } from '../types';
import { getNodeStatusColor, getThreatColor, limitTopologyData } from './topologyGraph';

interface ForceGraph3DProps {
  topology: TopologyNode[];
  connections: TopologyEdge[];
}

type GraphLink = Omit<TopologyEdge, 'source' | 'target'> & {
  source: string;
  target: string;
};

export default function ForceGraph3DView({ topology, connections }: ForceGraph3DProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [dimensions, setDimensions] = useState({ width: 0, height: 0 });
  const graphData = limitTopologyData(topology, connections);
  const links: GraphLink[] = graphData.edges.map((edge) => ({
    ...edge,
    source: edge.source,
    target: edge.target,
  }));

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return undefined;

    const resize = () => setDimensions({
      width: container.clientWidth,
      height: container.clientHeight,
    });
    resize();

    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', resize);
      return () => window.removeEventListener('resize', resize);
    }

    const observer = new ResizeObserver(resize);
    observer.observe(container);
    return () => observer.disconnect();
  }, []);

  return (
    <div ref={containerRef} className="h-72 w-full overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/80">
      {dimensions.width > 0 && dimensions.height > 0 ? (
        <ForceGraph<TopologyNode, GraphLink>
          width={dimensions.width}
          height={dimensions.height}
          graphData={{ nodes: graphData.nodes, links }}
          backgroundColor="#020617"
          nodeVal={(node) => Math.max(1, node.sessions)}
          nodeColor={(node) => getNodeStatusColor(node.status)}
          nodeLabel={(node) => `${node.id} · ${node.status} · ${node.sessions} sessions`}
          linkColor={(link) => getThreatColor(link.threat_score)}
          linkWidth={(link) => 1 + Math.max(0, Math.min(link.threat_score, 1)) * 4}
          linkLabel={(link) => `Threat score ${link.threat_score.toFixed(2)}`}
          enableNavigationControls
        />
      ) : null}
    </div>
  );
}
