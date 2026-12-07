import type { MetricCardsProps } from '../types';
import MetricCard from './ui/MetricCard';

function formatTimestamp(value: number) {
  return new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export default function MetricCards({ snapshot }: MetricCardsProps) {
  return (
    <>
      <MetricCard label="Threat score" value={`${((snapshot.threatHistory[snapshot.threatHistory.length - 1]?.score ?? 0)).toFixed(2)}`} detail="latest evaluation" tone="amber" />
      <MetricCard label="Entropy health" value={`${snapshot.status.entropy.available_bytes.toLocaleString()} B`} detail={`${snapshot.status.entropy.source}`} tone="cyan" />
      <MetricCard label="Active sessions" value={`${snapshot.sessions.filter((s) => s.status === 'active').length}`} detail="managed clients" tone="emerald" />
      <MetricCard label="Requests" value={`${snapshot.status.server.total_requests.toLocaleString()}`} detail={`last sync ${formatTimestamp(snapshot.status.timestamp)}`} tone="purple" />
    </>
  );
}
