import { useEffect, useRef, useState } from 'react';
import ForceGraph from 'react-force-graph-3d';
import * as THREE from 'three';
import type { ForceGraphMethods } from 'react-force-graph-3d';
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

function drawDeviceIcon(
  context: CanvasRenderingContext2D,
  type: string,
): void {
  context.save();
  context.translate(128, 62);
  context.strokeStyle = '#fff';
  context.fillStyle = '#fff';
  context.lineWidth = 4;
  context.lineCap = 'round';
  context.lineJoin = 'round';

  if (type.toLowerCase() === 'drone') {
    context.beginPath();
    context.moveTo(-20, -20);
    context.lineTo(20, 20);
    context.moveTo(20, -20);
    context.lineTo(-20, 20);
    context.stroke();
    for (const x of [-20, 20]) {
      for (const y of [-20, 20]) {
        context.beginPath();
        context.arc(x, y, 7, 0, Math.PI * 2);
        context.stroke();
      }
    }
    context.beginPath();
    context.arc(0, 0, 4, 0, Math.PI * 2);
    context.fill();
  } else if (type.toLowerCase() === 'base_station') {
    context.beginPath();
    context.moveTo(0, 18);
    context.lineTo(0, -18);
    context.moveTo(-17, 18);
    context.lineTo(17, 18);
    context.stroke();
    context.beginPath();
    context.arc(0, -8, 15, Math.PI * 1.15, Math.PI * 1.85);
    context.stroke();
    context.beginPath();
    context.arc(0, -8, 25, Math.PI * 1.15, Math.PI * 1.85);
    context.stroke();
  } else {
    context.strokeRect(-18, -20, 36, 27);
    context.beginPath();
    context.moveTo(-25, 18);
    context.lineTo(25, 18);
    context.lineTo(19, 8);
    context.lineTo(-19, 8);
    context.closePath();
    context.stroke();
  }

  context.restore();
}

function createNodeSprite(node: TopologyNode): THREE.Sprite {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 192;
  const context = canvas.getContext('2d');
  if (!context) throw new Error('Canvas 2D context is unavailable for topology labels');

  context.fillStyle = getNodeStatusColor(node.status);
  context.beginPath();
  context.arc(128, 62, 42, 0, Math.PI * 2);
  context.fill();
  context.strokeStyle = 'rgba(255, 255, 255, 0.9)';
  context.lineWidth = 3;
  context.stroke();
  drawDeviceIcon(context, node.type);

  context.font = '600 22px Arial, sans-serif';
  context.textAlign = 'center';
  context.textBaseline = 'middle';
  const label = node.id;
  const labelWidth = Math.min(244, context.measureText(label).width + 16);
  context.fillStyle = 'rgba(255, 255, 255, 0.94)';
  context.fillRect(128 - labelWidth / 2, 137, labelWidth, 31);
  context.fillStyle = '#14232F';
  context.fillText(label, 128, 152, labelWidth - 8);

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  const material = new THREE.SpriteMaterial({
    map: texture,
    transparent: true,
    depthWrite: false,
    depthTest: false,
  });
  const sprite = new THREE.Sprite(material);
  sprite.scale.set(20, 15, 1);
  return sprite;
}

export default function ForceGraph3DView({ topology, connections }: ForceGraph3DProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [dimensions, setDimensions] = useState({ width: 0, height: 0 });
  const graphRef = useRef<ForceGraphMethods<TopologyNode, GraphLink> | undefined>(undefined);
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

  useEffect(() => {
    if (dimensions.width === 0 || dimensions.height === 0 || graphData.nodes.length === 0) {
      return undefined;
    }
    const timer = window.setTimeout(() => graphRef.current?.zoomToFit(700, 24), 350);
    return () => window.clearTimeout(timer);
  }, [dimensions.width, dimensions.height, graphData.nodes.length]);

  return (
    <div ref={containerRef} className="topology-plot h-[420px] w-full overflow-hidden rounded-2xl border border-slate-800 sm:h-[480px]">
      {dimensions.width > 0 && dimensions.height > 0 ? (
        <ForceGraph<TopologyNode, GraphLink>
          ref={graphRef}
          width={dimensions.width}
          height={dimensions.height}
          graphData={{ nodes: graphData.nodes, links }}
          backgroundColor="rgba(0, 0, 0, 0)"
          nodeVal={(node) => Math.max(1, node.sessions)}
          nodeColor={(node) => getNodeStatusColor(node.status)}
          nodeThreeObject={createNodeSprite}
          nodeThreeObjectExtend={false}
          nodeLabel={(node) => `${node.id} · ${node.type.replace(/_/g, ' ')} · ${node.status} · ${node.sessions} sessions`}
          cooldownTicks={100}
          cooldownTime={2500}
          linkColor={(link) => getThreatColor(link.threat_score)}
          linkWidth={(link) => 1 + Math.max(0, Math.min(link.threat_score, 1)) * 4}
          linkLabel={(link) => `Threat score ${link.threat_score.toFixed(2)}`}
          enableNavigationControls
          onEngineStop={() => graphRef.current?.zoomToFit(700, 24)}
        />
      ) : null}
    </div>
  );
}
