import { useEffect, useState } from 'react';
import type { MetricCardsProps } from '../types';
import MetricCard from './ui/MetricCard';

function AnimatedCount({ value }: { value: number }) {
  const [count, setCount] = useState(0);

  useEffect(() => {
    setCount(0);
    const startedAt = Date.now();
    const duration = 600;
    const interval = window.setInterval(() => {
      const progress = Math.min((Date.now() - startedAt) / duration, 1);
      setCount(Math.round(value * progress));
      if (progress === 1) window.clearInterval(interval);
    }, 25);
    return () => window.clearInterval(interval);
  }, [value]);

  return <span data-target={value}>{count.toLocaleString()}</span>;
}

export default function MetricCards({ snapshot }: MetricCardsProps) {
  const tone = snapshot.summary.system_level === 'red'
    ? 'critical'
    : snapshot.summary.system_level === 'green'
      ? 'normal'
      : 'elevated';

  return (
    <>
      <MetricCard
        label="Active sessions"
        value={<AnimatedCount value={snapshot.summary.active_sessions} />}
        detail={`${snapshot.summary.total_sessions.toLocaleString()} total sessions`}
        tone={tone}
      />
      <MetricCard
        label="Blocked IPs"
        value={<AnimatedCount value={snapshot.summary.blocked_ips} />}
        detail="gateway blocklist"
        tone={tone}
      />
      <MetricCard
        label="Threats detected"
        value={<AnimatedCount value={snapshot.summary.total_threats} />}
        detail="recorded threat events"
        tone={tone}
      />
      <MetricCard
        label="Actions taken"
        value={<AnimatedCount value={snapshot.summary.actions_taken} />}
        detail="gateway action logs"
        tone={tone}
      />
    </>
  );
}
