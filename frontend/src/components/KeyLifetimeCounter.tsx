import { useEffect, useMemo, useState } from 'react';
import type { SessionEntry } from '../types';
import Panel from './ui/Panel';

interface KeyLifetimeCounterProps {
  sessions: SessionEntry[];
}

export default function KeyLifetimeCounter({ sessions }: KeyLifetimeCounterProps) {
  const activeSession = useMemo(
    () => sessions
      .filter((session) => session.status.toLowerCase() === 'active' && session.keyLifetimeTotal > 0)
      .sort((left, right) => right.duration - left.duration)[0],
    [sessions],
  );
  const [remaining, setRemaining] = useState(activeSession?.keyLifetimeRemaining ?? 0);

  useEffect(() => {
    const initialRemaining = activeSession?.keyLifetimeRemaining ?? 0;
    setRemaining(initialRemaining);
    if (!activeSession || initialRemaining <= 0) return undefined;

    const interval = window.setInterval(() => {
      setRemaining((current) => Math.max(0, current - 1));
    }, 1000);
    return () => window.clearInterval(interval);
  }, [activeSession?.sessionId, activeSession?.keyLifetimeRemaining]);

  const total = activeSession?.keyLifetimeTotal ?? 0;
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
          <circle cx="50" cy="50" r="42" fill="none" stroke="#1e293b" strokeWidth="8" />
          <circle
            cx="50"
            cy="50"
            r="42"
            fill="none"
            stroke="#22d3ee"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - progress)}
            transform="rotate(-90 50 50)"
          />
          <text x="50" y="55" textAnchor="middle" fill="#f8fafc" fontSize="19" fontWeight="600">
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
