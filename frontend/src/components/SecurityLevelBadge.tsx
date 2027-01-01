import { motion } from 'framer-motion';
import type { ThreatLevel } from '../types';

interface SecurityLevelBadgeProps {
  level: ThreatLevel;
}

const badgeDetails: Record<ThreatLevel, { label: string; color: string; pulse: number | null }> = {
  green: {
    label: 'SECURE',
    color: '#00FF00',
    pulse: null,
  },
  yellow: {
    label: 'MONITORING',
    color: '#FFFF00',
    pulse: 1,
  },
  orange: {
    label: 'THREAT DETECTED',
    color: '#FFA500',
    pulse: 0.5,
  },
  red: {
    label: 'CRITICAL',
    color: '#FF0000',
    pulse: 0.25,
  },
};

export default function SecurityLevelBadge({ level }: SecurityLevelBadgeProps) {
  const details = badgeDetails[level];

  return (
    <motion.div
      role="status"
      aria-label={`Security level ${level}: ${details.label}`}
      className="rounded-full border px-3 py-1 text-xs font-medium"
      style={{
        borderColor: details.color,
        backgroundColor: details.color,
        color: '#020617',
      }}
      animate={details.pulse === null
        ? { opacity: 1, scale: 1 }
        : { opacity: [1, 0.72, 1], scale: [1, 1.03, 1] }}
      transition={details.pulse === null
        ? undefined
        : { duration: details.pulse, repeat: Infinity, ease: 'easeInOut' }}
    >
      {level.toUpperCase()} · {details.label}
    </motion.div>
  );
}
