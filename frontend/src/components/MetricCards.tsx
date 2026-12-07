import type { MetricCardsProps } from '../types';
import MetricCard from './ui/MetricCard';

export default function MetricCards({ snapshot }: MetricCardsProps) {
  return (
    <>
      <MetricCard label="Threat score" value={snapshot.summary.max_threat_score.toFixed(2)} detail="maximum active score" tone="amber" />
      <MetricCard label="Active sessions" value={`${snapshot.summary.active_sessions}`} detail={`${snapshot.summary.total_sessions} total sessions`} tone="emerald" />
      <MetricCard label="Blocked IPs" value={`${snapshot.summary.blocked_ips}`} detail="gateway blocklist" tone="cyan" />
      <MetricCard label="Actions taken" value={`${snapshot.summary.actions_taken}`} detail="gateway action logs" tone="purple" />
    </>
  );
}
