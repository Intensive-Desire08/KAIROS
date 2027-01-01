import { useEffect, useRef, useState } from 'react';
import { Terminal } from 'xterm';
import { redactSensitiveText } from '../chatbot';
import type {
  BlocklistEntry,
  DataMode,
  DeviceKeysResponse,
  DevicesResponse,
  GatewaySession,
  ReportRequest,
  ReportType,
} from '../types';
import {
  fetchBlocklist,
  fetchDashboardSummary,
  fetchDeviceKeys,
  fetchDevices,
  fetchLogs,
  fetchSessions,
  generateReport,
  isMockMode,
  rotateKeys,
  toggleMonitoring,
  unblockIp,
  type GatewayResult,
} from '../services/api';
import {
  buildReport,
  type ReportTimeRange,
  type ReportingData,
} from '../reporting';
import { getThemeColor } from './topologyGraph';
import Panel from './ui/Panel';

type Confirmation =
  | { type: 'rotate' }
  | { type: 'unblock'; entries: BlocklistEntry[] };

const buttonClass = 'border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-sm text-cyan-100 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50';

function isReportType(value: string): value is ReportType {
  return value === 'session' || value === 'incident' || value === 'daily';
}

function timestamp(): string {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

function safeTerminalText(value: string): string {
  return value
    .replace(/\u001b/g, '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '');
}

function safeReportJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(safeReportJson);
  if (typeof value === 'string') return redactSensitiveText(value);
  if (typeof value !== 'object' || value === null) return value;
  const safeEntries = Object.entries(value).filter(([name]) => {
    if (/(secret|token|password|credential|authorization|entropy)/i.test(name)) return false;
    return !/key/i.test(name) || /(fingerprint|lifetime|age|rotation|count)/i.test(name);
  }).map(([name, item]) => [name, safeReportJson(item)]);
  return Object.fromEntries(safeEntries);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Unknown error';
}

function formatDevices(payload: DevicesResponse): string[] {
  if (payload.data.length === 0) return ['No devices registered.'];
  return payload.data.map((device) =>
    `${device.device_id} | ${device.status} | sessions: ${device.active_sessions} | blocked: ${device.is_blocked}`,
  );
}

function formatDeviceKeys(payload: DeviceKeysResponse): string[] {
  if (payload.data.length === 0) return ['No device keys registered.'];
  return payload.data.map((device) =>
    `${device.device_id} | fingerprint: ${device.fingerprint ?? 'unavailable'}`
    + ` | registered: ${device.registered_at} | last seen: ${device.last_seen}`
    + ` | status: ${device.status} | sessions: ${device.active_sessions}`,
  );
}

interface DownloadableReport {
  type: ReportType;
  text: string;
  json: unknown;
}

export default function TerminalConsole() {
  const terminalElement = useRef<HTMLDivElement | null>(null);
  const terminal = useRef<Terminal | null>(null);
  const [output, setOutput] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const [selectedIp, setSelectedIp] = useState('');
  const [monitoringEnabled, setMonitoringEnabled] = useState<boolean | null>(null);
  const [reportType, setReportType] = useState<ReportType>('daily');
  const [reportSessionId, setReportSessionId] = useState('');
  const [reportTimeRange, setReportTimeRange] = useState<ReportTimeRange>('24h');
  const [report, setReport] = useState<DownloadableReport | null>(null);
  const [reportSessions, setReportSessions] = useState<GatewaySession[]>([]);
  const [reportSessionsLoading, setReportSessionsLoading] = useState(true);
  const activeReportSessionId = reportSessions.find(
    (session) => session.session_id === reportSessionId,
  )?.session_id ?? reportSessions[0]?.session_id ?? '';

  useEffect(() => {
    const instance = new Terminal({
      cursorBlink: false,
      disableStdin: true,
      fontFamily: '"Fira Code", monospace',
      fontSize: 14,
      rows: 14,
      scrollback: 1000,
      theme: {
        foreground: getThemeColor('--kairos-green'),
        background: getThemeColor('--kairos-background'),
        cursor: getThemeColor('--kairos-green'),
      },
    });
    terminal.current = instance;
    if (terminalElement.current) instance.open(terminalElement.current);
    return () => {
      instance.dispose();
      terminal.current = null;
    };
  }, []);

  useEffect(() => {
    let active = true;
    void fetchSessions()
      .then((result) => {
        if (active) setReportSessions(result.payload.data);
      })
      .catch((error: unknown) => {
        if (!active) return;
        const source: DataMode = isMockMode ? 'mock' : 'live';
        appendOutput(source, '> LOAD_REPORT_SESSIONS');
        appendOutput(source, `ERROR: Could not load sessions for reports. ${errorMessage(error)}`);
      })
      .finally(() => {
        if (active) setReportSessionsLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  function appendOutput(source: DataMode, message: string): void {
    const lines = message.split(/\r?\n/).map((line) => (
      `${timestamp()} [${source.toUpperCase()}] ${safeTerminalText(redactSensitiveText(line))}`
    ));
    lines.forEach((line) => terminal.current?.writeln(line));
    setOutput((previous) => [...previous, ...lines].slice(-1000));
  }

  async function execute<T>(
    command: string,
    request: () => Promise<GatewayResult<T>>,
    format: (payload: T) => string[],
  ): Promise<GatewayResult<T> | null> {
    setBusy(true);
    try {
      const result = await request();
      appendOutput(result.source, `> ${command}`);
      if (result.offline) {
        appendOutput(result.source, 'Gateway unavailable; displaying mock data.');
      }
      format(result.payload).forEach((line) => appendOutput(result.source, line));
      return result;
    } catch (error) {
      const source: DataMode = isMockMode ? 'mock' : 'live';
      appendOutput(source, `> ${command}`);
      appendOutput(source, `ERROR: ${command} failed. ${errorMessage(error)}`);
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function showBlocklist(): Promise<void> {
    await execute('VIEW_BLOCKLIST', fetchBlocklist, (payload) => (
      payload.data.length === 0
        ? ['Blocklist is empty.']
        : payload.data.map((entry) =>
          `${entry.ip} | ${entry.reason} | expires: ${entry.expires_at}`,
        )
    ));
  }

  async function beginUnblock(): Promise<void> {
    const result = await execute('LOAD_BLOCKLIST_FOR_UNBLOCK', fetchBlocklist, (payload) => (
      payload.data.length === 0
        ? ['Blocklist is empty.']
        : payload.data.map((entry) =>
          `${entry.ip} | ${entry.reason} | expires: ${entry.expires_at}`,
        )
    ));
    if (result) {
      setSelectedIp('');
      setConfirmation({ type: 'unblock', entries: result.payload.data });
    }
  }

  async function viewDevices(): Promise<void> {
    await execute('VIEW_DEVICES', fetchDevices, formatDevices);
  }

  async function viewKeys(): Promise<void> {
    await execute('VIEW_KEYS', fetchDeviceKeys, formatDeviceKeys);
  }

  async function confirmAction(): Promise<void> {
    if (!confirmation) return;
    if (confirmation.type === 'rotate') {
      const result = await execute('ROTATE_ALL_KEYS', rotateKeys, (payload) => [
        payload.message,
        `Sessions affected: ${payload.rotated.length}`,
      ]);
      if (result) setConfirmation(null);
      return;
    }

    if (!selectedIp) return;
    const ip = selectedIp;
    const result = await execute(`UNBLOCK_IP ${ip}`, () => unblockIp(ip), (payload) => [
      payload.message,
    ]);
    if (result) {
      setConfirmation(null);
      setSelectedIp('');
    }
  }

  async function toggleMonitoringState(): Promise<void> {
    const enabled = monitoringEnabled !== true;
    const result = await execute(
      'TOGGLE_MONITORING',
      () => toggleMonitoring({ enabled }),
      (payload) => [payload.message, `Monitoring status: ${payload.enabled ? 'enabled' : 'disabled'}`],
    );
    if (result) setMonitoringEnabled(result.payload.enabled);
  }

  async function createReport(): Promise<void> {
    setReport(null);
    const selectedSession = activeReportSessionId;
    const command = reportType === 'daily'
      ? 'GENERATE_REPORT DAILY'
      : `GENERATE_REPORT ${reportType.toUpperCase()} ${selectedSession}`;
    let source: DataMode = isMockMode ? 'mock' : 'live';
    const reportRequest: ReportRequest = reportType === 'daily'
      ? { type: 'daily' }
      : reportType === 'incident'
        ? { type: 'incident', session_id: selectedSession, time_range: reportTimeRange }
        : { type: 'session', session_id: selectedSession };
    setBusy(true);
    try {
      if (!isMockMode) {
        try {
          const generated = await generateReport(reportRequest);
          if (generated.source === 'live' && !generated.offline) {
            appendOutput('live', `> ${command}`);
            appendOutput('live', 'Report source: LIVE gateway report service.');
            appendOutput('live', redactSensitiveText(generated.payload.data.text));
            setReport({
              type: generated.payload.data.type,
              text: redactSensitiveText(generated.payload.data.text),
              json: safeReportJson(generated.payload.data.json),
            });
            return;
          }
          appendOutput('mock', 'Gateway report service unavailable; using the local report generator.');
        } catch {
          appendOutput('live', 'Gateway report request failed; using the local report generator.');
        }
      }

      const [summary, sessions, devices, blocklist, logs] = await Promise.all([
        fetchDashboardSummary(),
        fetchSessions(),
        fetchDevices(),
        fetchBlocklist(),
        fetchLogs(),
      ]);
      const responses = [summary, sessions, devices, blocklist, logs];
      source = responses.some((result) => result.source === 'mock') ? 'mock' : 'live';
      const data: ReportingData = {
        summary: summary.payload.data,
        sessions: sessions.payload.data,
        devices: devices.payload.data,
        blocklist: blocklist.payload.data,
        logs: logs.payload.data,
        source,
      };
      const request = reportType === 'daily'
        ? { type: 'daily' as const }
        : reportType === 'incident'
          ? {
            type: 'incident' as const,
            sessionId: selectedSession,
            timeRange: reportTimeRange,
          }
          : { type: 'session' as const, sessionId: selectedSession };
      const artifact = buildReport(data, request, new Date().toISOString());
      appendOutput(source, `> ${command}`);
      appendOutput(source, `Report source: LOCAL ${source.toUpperCase()} report generator.`);
      if (responses.some((result) => result.offline)) {
        appendOutput(source, 'Gateway unavailable; report uses mock data.');
      }
      appendOutput(source, artifact.text);
      setReport({
        type: artifact.type,
        text: redactSensitiveText(artifact.text),
        json: safeReportJson(artifact.json),
      });
    } catch (error) {
      appendOutput(source, `> ${command}`);
      appendOutput(source, `ERROR: ${command} failed. ${errorMessage(error)}`);
    } finally {
      setBusy(false);
    }
  }

  function clearTerminal(): void {
    terminal.current?.clear();
    setOutput([]);
  }

  function downloadReport(format: 'json' | 'txt'): void {
    if (!report) return;
    const content = format === 'txt' ? report.text : JSON.stringify(report.json, null, 2);
    const blob = new Blob([content], {
      type: format === 'json' ? 'application/json' : 'text/plain',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `kairos-${report.type}-report.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Panel title="Admin terminal" subtitle="Button-driven controls · output only">
      <div
        aria-label="Admin terminal output"
        className="h-[290px] overflow-hidden border border-slate-700 bg-terminal-background p-2"
        ref={terminalElement}
      />
      <div aria-live="polite" className="sr-only" role="log">
        {output.join('\n')}
      </div>

      <div aria-label="Terminal controls" className="mt-4 flex flex-wrap gap-2">
        <button className={buttonClass} disabled={busy} onClick={() => void showBlocklist()} type="button">
          View Blocklist
        </button>
        <button className={buttonClass} disabled={busy} onClick={() => void beginUnblock()} type="button">
          Unblock IP
        </button>
        <button
          className={buttonClass}
          disabled={busy}
          onClick={() => setConfirmation({ type: 'rotate' })}
          type="button"
        >
          Rotate All Keys
        </button>
        <button className={buttonClass} disabled={busy} onClick={() => void viewDevices()} type="button">
          View Devices
        </button>
        <button className={buttonClass} disabled={busy} onClick={() => void viewKeys()} type="button">
          View Keys
        </button>
        <button className={buttonClass} disabled={busy} onClick={() => void toggleMonitoringState()} type="button">
          Toggle Monitoring
        </button>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <span>Report type</span>
          <select
            aria-label="Report type"
            className="border border-slate-700 bg-slate-950 px-2 py-2 text-slate-100"
            disabled={busy}
            onChange={(event) => {
              if (isReportType(event.target.value)) setReportType(event.target.value);
            }}
            value={reportType}
          >
            <option value="session">Session</option>
            <option value="incident">Incident</option>
            <option value="daily">Daily</option>
          </select>
        </label>
        {reportType !== 'daily' ? (
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <span>Session</span>
            <select
              aria-label="Report session"
              className="max-w-56 border border-slate-700 bg-slate-950 px-2 py-2 text-slate-100"
              disabled={busy || reportSessionsLoading || reportSessions.length === 0}
              onChange={(event) => setReportSessionId(event.target.value)}
              value={activeReportSessionId}
            >
              {reportSessions.length === 0 ? (
                <option value="">No sessions available</option>
              ) : reportSessions.map((session) => (
                <option key={session.session_id} value={session.session_id}>{session.session_id}</option>
              ))}
            </select>
          </label>
        ) : null}
        {reportType === 'incident' ? (
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <span>Time range</span>
            <select
              aria-label="Incident time range"
              className="border border-slate-700 bg-slate-950 px-2 py-2 text-slate-100"
              disabled={busy}
              onChange={(event) => {
                if (event.target.value === '1h' || event.target.value === '24h' || event.target.value === '7d') {
                  setReportTimeRange(event.target.value);
                }
              }}
              value={reportTimeRange}
            >
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
            </select>
          </label>
        ) : null}
        <button
          className={buttonClass}
          disabled={
            busy
            || (reportType !== 'daily' && (reportSessionsLoading || reportSessions.length === 0))
          }
          onClick={() => void createReport()}
          type="button"
        >
          Generate Report
        </button>
        {report ? (
          <>
            <button className={buttonClass} onClick={() => downloadReport('json')} type="button">
              Download JSON
            </button>
            <button className={buttonClass} onClick={() => downloadReport('txt')} type="button">
              Download TXT
            </button>
          </>
        ) : null}
        <button className={buttonClass} disabled={busy} onClick={clearTerminal} type="button">
          Clear Terminal
        </button>
      </div>

      {confirmation ? (
        <div
          aria-labelledby="terminal-confirmation-title"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-6"
          role="dialog"
        >
          <section className="w-full max-w-md space-y-4 border border-slate-700 bg-slate-900 p-6">
            <h2 className="text-lg font-semibold" id="terminal-confirmation-title">
              {confirmation.type === 'rotate' ? 'Confirm key rotation' : 'Confirm IP unblock'}
            </h2>
            {confirmation.type === 'rotate' ? (
              <p className="text-sm text-slate-300">Rotate keys for all active sessions?</p>
            ) : confirmation.entries.length > 0 ? (
              <label className="block space-y-2 text-sm text-slate-300">
                <span>Choose an IP from the blocklist</span>
                <select
                  aria-label="IP to unblock"
                  className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  onChange={(event) => setSelectedIp(event.target.value)}
                  value={selectedIp}
                >
                  <option value="">Select an IP</option>
                  {confirmation.entries.map((entry) => (
                    <option key={entry.ip} value={entry.ip}>{entry.ip}</option>
                  ))}
                </select>
              </label>
            ) : (
              <p className="text-sm text-slate-300">There are no blocked IPs to unblock.</p>
            )}
            {confirmation.type === 'unblock' && selectedIp ? (
              <p className="text-sm text-amber-200">Unblock {selectedIp}?</p>
            ) : null}
            <div className="flex justify-end gap-2">
              <button
                className={buttonClass}
                onClick={() => {
                  setConfirmation(null);
                  setSelectedIp('');
                }}
                type="button"
              >
                Cancel
              </button>
              <button
                className={buttonClass}
                disabled={
                  busy
                  || (confirmation.type === 'unblock'
                    ? !selectedIp
                    : false)
                }
                onClick={() => void confirmAction()}
                type="button"
              >
                Confirm
              </button>
            </div>
          </section>
        </div>
      ) : null}
    </Panel>
  );
}
