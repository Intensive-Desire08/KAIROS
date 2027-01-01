import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import type {
  DeviceHealth,
  SessionEntry,
  SessionTableProps,
  ThreatLevel,
} from '../types';
import Panel from './ui/Panel';

const levelOrder: Record<ThreatLevel, number> = {
  green: 0,
  yellow: 1,
  orange: 2,
  red: 3,
};

const levelColors: Record<ThreatLevel, string> = {
  green: 'bg-emerald-500/10',
  yellow: 'border-l-4 border-amber-500/70 bg-white',
  orange: 'border-l-4 border-orange-500/70 bg-white',
  red: 'bg-rose-500/10',
};

const levelBadgeColors: Record<ThreatLevel, string> = {
  green: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  yellow: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  orange: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
  red: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
};

const columns = [
  { key: 'sessionId', label: 'Session ID' },
  { key: 'route', label: 'Source → Target' },
  { key: 'threatScore', label: 'Threat score' },
  { key: 'level', label: 'Level' },
  { key: 'attackLabel', label: 'Attack label' },
  { key: 'rotationCount', label: 'Key rotations' },
  { key: 'keyLifetimeRemaining', label: 'Key lifetime' },
  { key: 'duration', label: 'Duration' },
  { key: 'status', label: 'Status' },
] as const;

type SessionSortKey = (typeof columns)[number]['key'];
type SortDirection = 'ascending' | 'descending';

function formatDuration(seconds: number): string {
  const safeSeconds = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(safeSeconds / 3600);
  const minutes = Math.floor((safeSeconds % 3600) / 60);
  const remainder = safeSeconds % 60;
  if (hours > 0) return `${hours}h ${minutes}m ${remainder}s`;
  if (minutes > 0) return `${minutes}m ${remainder}s`;
  return `${remainder}s`;
}

function formatDate(value: string): string {
  const timestamp = Date.parse(value);
  return Number.isNaN(timestamp) ? 'Unavailable' : new Date(timestamp).toLocaleString();
}

function sessionStatus(session: SessionEntry): string {
  if (session.status.toLowerCase() !== 'active') return session.status;
  if (session.keyLifetimeTotal > 0 && session.keyLifetimeRemaining <= 0) return 'Expired';
  if (session.keyLifetimeTotal > 0 && session.keyLifetimeRemaining <= 30) {
    return `Expiring in ${session.keyLifetimeRemaining}s`;
  }
  return 'Active';
}

function sortValue(session: SessionEntry, key: SessionSortKey): number | string {
  switch (key) {
    case 'sessionId':
      return session.sessionId;
    case 'route':
      return `${session.source} ${session.target}`;
    case 'threatScore':
      return session.threatScore;
    case 'level':
      return levelOrder[session.level];
    case 'attackLabel':
      return session.attackLabel ?? '';
    case 'rotationCount':
      return session.rotationCount;
    case 'keyLifetimeRemaining':
      return session.keyLifetimeRemaining;
    case 'duration':
      return session.duration;
    case 'status':
      return sessionStatus(session);
  }
}

function deviceDescription(device: DeviceHealth | undefined, id: string): string {
  if (!device) return `${id} (details unavailable)`;
  return `${id} (${device.type}, ${device.isBlocked ? 'blocked' : device.status})`;
}

function SessionDetails({
  session,
  devices,
  onClose,
}: {
  session: SessionEntry;
  devices: DeviceHealth[];
  onClose: () => void;
}) {
  const progress = session.keyLifetimeTotal > 0
    ? Math.max(0, Math.min(100, (session.keyLifetimeRemaining / session.keyLifetimeTotal) * 100))
    : 0;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby="session-details-title"
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
      >
        <div className="mb-5 flex items-start justify-between gap-4">
          <div>
            <h2 id="session-details-title" className="text-lg font-semibold text-slate-100">
              Session: {session.sessionId}
            </h2>
            <p className="mt-1 text-sm text-slate-400">Session details and threat history</p>
          </div>
          <button
            type="button"
            className="rounded border border-slate-700 px-3 py-1 text-sm text-slate-200 hover:bg-slate-800"
            onClick={onClose}
          >
            Close
          </button>
        </div>
        <dl className="grid gap-4 sm:grid-cols-2">
          <div>
            <dt className="text-xs uppercase text-slate-500">Source</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {deviceDescription(devices.find((device) => device.id === session.source), session.source)}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Target</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {deviceDescription(devices.find((device) => device.id === session.target), session.target)}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Created</dt>
            <dd className="mt-1 text-sm text-slate-200">{formatDate(session.createdAt)}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Expires</dt>
            <dd className="mt-1 text-sm text-slate-200">{formatDate(session.expiresAt)}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Status · rotations</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {sessionStatus(session)} · {session.rotationCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Threat · attack label</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {session.threatScore.toFixed(2)} · {session.attackLabel ?? '—'}
            </dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-xs uppercase text-slate-500">
              Key lifetime · {formatDuration(session.keyLifetimeRemaining)} remaining
            </dt>
            <dd
              role="progressbar"
              aria-label="Key lifetime remaining"
              aria-valuemin={0}
              aria-valuemax={session.keyLifetimeTotal}
              aria-valuenow={session.keyLifetimeRemaining}
              className="mt-2 h-2 overflow-hidden rounded-full bg-slate-700"
            >
              <div className="h-full rounded-full bg-cyan-400" style={{ width: `${progress}%` }} />
            </dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-xs uppercase text-slate-500">Threat history</dt>
            <dd className="mt-1 break-words text-sm text-slate-200">
              {session.threatHistory.length > 0
                ? session.threatHistory.map((score) => score.toFixed(2)).join(' → ')
                : 'No threat history available'}
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}

export default function SessionTable({ sessions, devices }: SessionTableProps) {
  const [sortKey, setSortKey] = useState<SessionSortKey>('sessionId');
  const [sortDirection, setSortDirection] = useState<SortDirection>('ascending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [newSessionIds, setNewSessionIds] = useState<Set<string>>(() => new Set());
  const previousSessionIds = useRef(new Set(sessions.map((session) => session.sessionId)));

  useEffect(() => {
    const currentIds = new Set(sessions.map((session) => session.sessionId));
    const addedIds = [...currentIds].filter((id) => !previousSessionIds.current.has(id));
    previousSessionIds.current = currentIds;
    if (addedIds.length === 0) return undefined;

    setNewSessionIds((current) => new Set([...current, ...addedIds]));
    const timeout = window.setTimeout(() => setNewSessionIds(new Set()), 2000);
    return () => window.clearTimeout(timeout);
  }, [sessions]);

  const sortedSessions = [...sessions].sort((left, right) => {
    const leftValue = sortValue(left, sortKey);
    const rightValue = sortValue(right, sortKey);
    const comparison = typeof leftValue === 'number' && typeof rightValue === 'number'
      ? leftValue - rightValue
      : String(leftValue).localeCompare(String(rightValue));
    return sortDirection === 'ascending' ? comparison : -comparison;
  });
  const selectedSession = sessions.find((session) => session.sessionId === selectedId);

  function setSort(key: SessionSortKey): void {
    if (sortKey === key) {
      setSortDirection((current) => current === 'ascending' ? 'descending' : 'ascending');
      return;
    }
    setSortKey(key);
    setSortDirection('ascending');
  }

  function openOnKeyboard(event: KeyboardEvent<HTMLTableRowElement>, sessionId: string): void {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setSelectedId(sessionId);
    }
  }

  return (
    <Panel title="Session matrix" subtitle="Protected channels">
      <div className="w-full overflow-x-auto rounded-2xl border border-slate-800">
        <table className="w-full min-w-[1100px] divide-y divide-slate-800 text-left text-sm">
          <thead className="bg-slate-950/80 text-slate-300">
            <tr>
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  aria-sort={sortKey === column.key ? sortDirection : 'none'}
                  className="px-3 py-3 font-medium"
                >
                  <button
                    type="button"
                    aria-label={`Sort by ${column.label}`}
                    className="whitespace-nowrap hover:text-white"
                    onClick={() => setSort(column.key)}
                  >
                    {column.label}{sortKey === column.key
                      ? sortDirection === 'ascending' ? ' ↑' : ' ↓'
                      : ''}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 bg-slate-900/60">
            {sortedSessions.map((session) => {
              const expiring = session.status.toLowerCase() === 'active'
                && session.keyLifetimeTotal > 0
                && session.keyLifetimeRemaining > 0
                && session.keyLifetimeRemaining <= 30;
              const progress = session.keyLifetimeTotal > 0
                ? Math.max(0, Math.min(
                  100,
                  (session.keyLifetimeRemaining / session.keyLifetimeTotal) * 100,
                ))
                : 0;

              return (
                <tr
                  key={session.sessionId}
                  tabIndex={0}
                  aria-expanded={selectedId === session.sessionId}
                  className={`cursor-pointer ${levelColors[session.level]} ${
                    expiring ? 'ring-1 ring-inset ring-amber-400/40' : ''
                  } ${newSessionIds.has(session.sessionId) ? 'animate-pulse' : ''} hover:bg-slate-800/70`}
                  onClick={() => setSelectedId(session.sessionId)}
                  onKeyDown={(event) => openOnKeyboard(event, session.sessionId)}
                >
                  <td className="px-3 py-3 text-slate-200">{session.sessionId}</td>
                  <td className="px-3 py-3 text-slate-300">{session.source} → {session.target}</td>
                  <td className="px-3 py-3 tabular-nums text-slate-200">{session.threatScore.toFixed(2)}</td>
                  <td className="px-3 py-3">
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase ${levelBadgeColors[session.level]}`}>
                      {session.level.charAt(0).toUpperCase()}{session.level.slice(1)}
                    </span>
                  </td>
                  <td className="px-3 py-3 text-slate-300">{session.attackLabel ?? '—'}</td>
                  <td className="px-3 py-3 tabular-nums text-slate-300">{session.rotationCount}</td>
                  <td className="min-w-36 px-3 py-3">
                    <div className="flex items-center gap-2">
                      <span className="tabular-nums text-slate-300">
                        {formatDuration(session.keyLifetimeRemaining)}
                      </span>
                      <span
                        role="progressbar"
                        aria-label={`Key lifetime for ${session.sessionId}`}
                        aria-valuemin={0}
                        aria-valuemax={session.keyLifetimeTotal}
                        aria-valuenow={session.keyLifetimeRemaining}
                        className="h-1.5 min-w-12 flex-1 overflow-hidden rounded-full bg-slate-700"
                      >
                        <span
                          className={`block h-full rounded-full ${expiring ? 'bg-amber-400' : 'bg-cyan-400'}`}
                          style={{ width: `${progress}%` }}
                        />
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-3 tabular-nums text-slate-300">{formatDuration(session.duration)}</td>
                  <td className="px-3 py-3">
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] ${
                      expiring
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                        : sessionStatus(session) === 'Active'
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                          : sessionStatus(session) === 'Expired'
                            ? 'border-terminal-unknown/40 bg-terminal-unknown/10 text-terminal-unknown'
                            : 'border-slate-600 bg-slate-800 text-slate-300'
                    }`}>
                      {sessionStatus(session)}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {selectedSession ? (
        <SessionDetails
          session={selectedSession}
          devices={devices}
          onClose={() => setSelectedId(null)}
        />
      ) : null}
    </Panel>
  );
}
