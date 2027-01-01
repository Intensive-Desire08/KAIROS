import { useEffect, useState, type KeyboardEvent } from 'react';
import type {
  DeviceHealth as DeviceHealthEntry,
  DeviceHealthPanelProps,
  SessionEntry,
} from '../types';
import Panel from './ui/Panel';

const columns = [
  { key: 'id', label: 'Device ID' },
  { key: 'type', label: 'Type' },
  { key: 'lastSeen', label: 'Last seen' },
  { key: 'activeSessions', label: 'Active sessions' },
  { key: 'status', label: 'Status' },
  { key: 'rateLimit', label: 'Rate limit' },
] as const;

type DeviceSortKey = (typeof columns)[number]['key'];
type SortDirection = 'ascending' | 'descending';

function lastSeenTimestamp(value: string): number | null {
  const timestamp = Date.parse(value);
  return Number.isNaN(timestamp) ? null : timestamp;
}

function isStale(device: DeviceHealthEntry, now: number): boolean {
  const timestamp = lastSeenTimestamp(device.lastSeen);
  return timestamp !== null && now - timestamp > 60_000;
}

function relativeLastSeen(value: string, now: number): string {
  const timestamp = lastSeenTimestamp(value);
  if (timestamp === null) return 'Unknown';
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function deviceStatus(device: DeviceHealthEntry, now: number): string {
  const status = device.status.toLowerCase();
  if (device.isBlocked || status === 'blocked') return 'Blocked';
  if (status === 'offline' || isStale(device, now)) return 'Offline';
  if (status === 'online') return 'Online';
  return device.status;
}

function sortValue(device: DeviceHealthEntry, key: DeviceSortKey, now: number): number | string {
  switch (key) {
    case 'id':
      return device.id;
    case 'type':
      return device.type;
    case 'lastSeen':
      return lastSeenTimestamp(device.lastSeen) ?? 0;
    case 'activeSessions':
      return device.activeSessions;
    case 'status':
      return deviceStatus(device, now);
    case 'rateLimit':
      return device.rateLimit;
  }
}

function formatExactLastSeen(value: string): string {
  const timestamp = lastSeenTimestamp(value);
  return timestamp === null ? 'Unavailable' : new Date(timestamp).toLocaleString();
}

function DeviceDetails({
  device,
  sessions,
  now,
  onClose,
}: {
  device: DeviceHealthEntry;
  sessions: SessionEntry[];
  now: number;
  onClose: () => void;
}) {
  const relatedSessions = sessions.filter(
    (session) => session.source === device.id || session.target === device.id,
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby="device-details-title"
        className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
      >
        <div className="mb-5 flex items-start justify-between gap-4">
          <div>
            <h2 id="device-details-title" className="text-lg font-semibold text-slate-100">
              Device: {device.id}
            </h2>
            <p className="mt-1 text-sm text-slate-400">Registered device details</p>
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
            <dt className="text-xs uppercase text-slate-500">Type</dt>
            <dd className="mt-1 text-sm text-slate-200">{device.type}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Status</dt>
            <dd className="mt-1 text-sm text-slate-200">{deviceStatus(device, now)}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Last seen</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {relativeLastSeen(device.lastSeen, now)} · {formatExactLastSeen(device.lastSeen)}
            </dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Active sessions</dt>
            <dd className="mt-1 text-sm text-slate-200">{device.activeSessions}</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Rate limit</dt>
            <dd className="mt-1 text-sm text-slate-200">{device.rateLimit} packets/s</dd>
          </div>
          <div>
            <dt className="text-xs uppercase text-slate-500">Public-key fingerprint</dt>
            <dd className="mt-1 break-all font-mono text-sm text-slate-200">
              {device.publicKeyFingerprint ?? 'Unavailable'}
            </dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-xs uppercase text-slate-500">Sessions</dt>
            <dd className="mt-1 text-sm text-slate-200">
              {relatedSessions.length === 0
                ? 'No active sessions'
                : relatedSessions.map((session) =>
                  `${session.sessionId} (${session.source} → ${session.target}, ${session.threatScore.toFixed(2)})`,
                ).join('; ')}
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}

export default function DeviceHealth({ devices, sessions }: DeviceHealthPanelProps) {
  const [sortKey, setSortKey] = useState<DeviceSortKey>('id');
  const [sortDirection, setSortDirection] = useState<SortDirection>('ascending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    const interval = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(interval);
  }, []);

  const sortedDevices = [...devices].sort((left, right) => {
    const leftValue = sortValue(left, sortKey, now);
    const rightValue = sortValue(right, sortKey, now);
    const comparison = typeof leftValue === 'number' && typeof rightValue === 'number'
      ? leftValue - rightValue
      : String(leftValue).localeCompare(String(rightValue));
    return sortDirection === 'ascending' ? comparison : -comparison;
  });
  const selectedDevice = devices.find((device) => device.id === selectedId);

  function setSort(key: DeviceSortKey): void {
    if (sortKey === key) {
      setSortDirection((current) => current === 'ascending' ? 'descending' : 'ascending');
      return;
    }
    setSortKey(key);
    setSortDirection('ascending');
  }

  function openOnKeyboard(event: KeyboardEvent<HTMLTableRowElement>, deviceId: string): void {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      setSelectedId(deviceId);
    }
  }

  return (
    <Panel title="Device registry" subtitle="Cryptographic endpoints">
      <div className="overflow-x-auto rounded-2xl border border-slate-800">
        <table className="min-w-[850px] divide-y divide-slate-800 text-left text-sm">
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
            {sortedDevices.map((device) => {
              const status = deviceStatus(device, now);
              const rowTone = status === 'Blocked'
                ? 'bg-rose-500/10 hover:bg-rose-500/15'
                : status === 'Offline'
                  ? 'bg-slate-800/70 text-slate-400 hover:bg-slate-800'
                  : 'hover:bg-slate-800/60';
              const statusTone = status === 'Blocked'
                ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                : status === 'Offline'
                  ? 'border-slate-600 bg-slate-700 text-slate-300'
                  : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300';

              return (
                <tr
                  key={device.id}
                  tabIndex={0}
                  aria-expanded={selectedId === device.id}
                  className={`cursor-pointer ${rowTone}`}
                  onClick={() => setSelectedId(device.id)}
                  onKeyDown={(event) => openOnKeyboard(event, device.id)}
                >
                  <td className="px-3 py-3 font-medium text-slate-100">{device.id}</td>
                  <td className="px-3 py-3">{device.type}</td>
                  <td className="px-3 py-3" title={formatExactLastSeen(device.lastSeen)}>
                    {relativeLastSeen(device.lastSeen, now)}
                  </td>
                  <td className="px-3 py-3 tabular-nums">{device.activeSessions}</td>
                  <td className="px-3 py-3">
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase ${statusTone}`}>
                      {status}
                    </span>
                  </td>
                  <td className="px-3 py-3 tabular-nums">{device.rateLimit} pkt/s</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {selectedDevice ? (
        <DeviceDetails
          device={selectedDevice}
          sessions={sessions}
          now={now}
          onClose={() => setSelectedId(null)}
        />
      ) : null}
    </Panel>
  );
}
