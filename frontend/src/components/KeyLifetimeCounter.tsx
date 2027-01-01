import { useMemo } from 'react';
import type { SessionEntry } from '../types';
import Panel from './ui/Panel';

interface KeyLifetimeCounterProps {
  sessions: SessionEntry[];
}

export default function KeyLifetimeCounter({ sessions }: KeyLifetimeCounterProps) {
  const activeSession = useMemo(
    () => sessions
      .filter((session) => session.status.toLowerCase() === 'active')
      .sort((left, right) => right.duration - left.duration)[0],
    [sessions],
  );
  const remaining = activeSession?.keyLifetimeRemaining ?? 0;
  const total = activeSession?.keyLifetimeTotal || remaining;
  const progress = total > 0 ? Math.min(1, remaining / total) : 0;
  const circumference = 2 * Math.PI * 42;

  return (
    <Panel title="Key lifetime" subtitle={activeSession ? activeSession.sessionId : 'No active session'}>
      <div className="flex flex-col items-center">
        <svg
          viewBox="0 0 100 100"
          role="img"
          aria-label={`Key lifetime remaining ${remaining} seconds`}
          className="h-36 w-36"
        >
          <circle cx="50" cy="50" r="42" fill="none" stroke="rgb(var(--kairos-border))" strokeWidth="8" />
          <circle
            cx="50"
            cy="50"
            r="42"
            fill="none"
            stroke="rgb(var(--kairos-green))"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - progress)}
            transform="rotate(-90 50 50)"
          />
          <text x="50" y="55" textAnchor="middle" fill="rgb(var(--kairos-green))" fontSize="19" fontWeight="600">
            {remaining}s
          </text>
        </svg>
        <p className="text-xs text-slate-400">
          {activeSession ? `${Math.round(progress * 100)}% lifetime remaining` : 'No key lifetime data'}
        </p>
      </div>
    </Panel>
  );
}
