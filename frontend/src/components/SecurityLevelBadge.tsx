import { motion } from 'framer-motion';
import type { ThreatLevel } from '../types';

interface SecurityLevelBadgeProps {
  level: ThreatLevel;
}

const badgeDetails: Record<ThreatLevel, { label: string; color: string; pulse: number | null }> = {
  green: {
    label: 'SECURE',
    color: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
    pulse: null,
  },
  yellow: {
    label: 'MONITORING',
    color: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    pulse: 1,
  },
  orange: {
    label: 'THREAT DETECTED',
    color: 'border-orange-500/40 bg-orange-500/10 text-orange-200',
    pulse: 0.5,
  },
  red: {
    label: 'CRITICAL',
    color: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    pulse: 0.25,
  },
};

export default function SecurityLevelBadge({ level }: SecurityLevelBadgeProps) {
  const details = badgeDetails[level];

  return (
    <motion.div
      role="status"
      aria-label={`Security level ${level}: ${details.label}`}
      className={`rounded-full border px-3 py-1 text-xs font-medium ${details.color}`}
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
