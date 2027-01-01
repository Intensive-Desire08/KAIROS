import { motion } from 'framer-motion';
import type { ThreatLevel } from '../types';

interface SecurityLevelBadgeProps {
  level: ThreatLevel;
}

const badgeDetails: Record<ThreatLevel, { label: string; color: string; pulse: number | null }> = {
  green: {
    label: 'SECURE',
    color: 'rgb(var(--kairos-green))',
    pulse: null,
  },
  yellow: {
    label: 'MONITORING',
    color: 'rgb(var(--kairos-yellow))',
    pulse: 1,
  },
  orange: {
    label: 'THREAT DETECTED',
    color: 'rgb(var(--kairos-orange))',
    pulse: 0.5,
  },
  red: {
    label: 'CRITICAL',
    color: 'rgb(var(--kairos-red))',
    pulse: 0.25,
  },
};

export default function SecurityLevelBadge({ level }: SecurityLevelBadgeProps) {
  const details = badgeDetails[level];
  const formattedLevel = `${level.charAt(0).toUpperCase()}${level.slice(1)}`;
  const formattedLabel = details.label.toLowerCase().replace(/\b\w/g, (letter) => letter.toUpperCase());

  return (
    <motion.div
      role="status"
      aria-label={`Security level ${formattedLevel}: ${formattedLabel}`}
      className="rounded-full border px-3 py-1 text-xs font-medium"
      style={{
        borderColor: details.color,
        backgroundColor: details.color,
        color: 'rgb(var(--kairos-background))',
      }}
      animate={details.pulse === null
        ? { opacity: 1, scale: 1 }
        : { opacity: [1, 0.72, 1], scale: [1, 1.03, 1] }}
      transition={details.pulse === null
        ? undefined
        : { duration: details.pulse, repeat: Infinity, ease: 'easeInOut' }}
    >
      {formattedLevel} · {formattedLabel}
    </motion.div>
  );
}
