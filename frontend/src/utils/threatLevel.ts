import type { ThreatLevel } from '../types';

export function getThreatLevelFromScore(score: number): ThreatLevel {
  if (score >= 0.75) return 'red';
  if (score >= 0.5) return 'orange';
  if (score >= 0.25) return 'yellow';
  return 'green';
}
