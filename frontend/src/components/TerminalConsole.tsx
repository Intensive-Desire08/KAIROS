import { useEffect, useRef, useState } from 'react';
import { Terminal } from 'xterm';
import type {
  BlocklistEntry,
  DataMode,
  DevicesResponse,
  ReportResponse,
  ReportType,
} from '../types';
import {
  fetchBlocklist,
  fetchDevices,
  generateReport,
  isMockMode,
  rotateKeys,
  toggleMonitoring,
  unblockIp,
  type GatewayResult,
} from '../services/api';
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

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Unknown error';
}

function formatDevices(payload: DevicesResponse): string[] {
  if (payload.data.length === 0) return ['No devices registered.'];
  return payload.data.map((device) =>
    `${device.device_id} | ${device.status} | sessions: ${device.active_sessions} | blocked: ${device.is_blocked}`,
  );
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
  const [report, setReport] = useState<ReportResponse['data'] | null>(null);

  useEffect(() => {
    const instance = new Terminal({
      cursorBlink: false,
      disableStdin: true,
      fontFamily: '"Fira Code", monospace',
      fontSize: 14,
      rows: 14,
      scrollback: 1000,
      theme: {
        foreground: '#00ff00',
        background: '#0c0c0c',
        cursor: '#00ff00',
      },
    });
    terminal.current = instance;
    if (terminalElement.current) instance.open(terminalElement.current);
    return () => {
      instance.dispose();
      terminal.current = null;
    };
  }, []);

  function appendOutput(source: DataMode, message: string): void {
    const lines = message.split(/\r?\n/).map((line) => (
      `${timestamp()} [${source.toUpperCase()}] ${safeTerminalText(line)}`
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
    const result = await execute(
      `GENERATE_REPORT ${reportType.toUpperCase()}`,
      () => generateReport({ type: reportType }),
      (payload) => [payload.data.text],
    );
    if (result) setReport(result.payload.data);
  }

  function clearTerminal(): void {
    terminal.current?.clear();
    setOutput([]);
  }

  function downloadReport(format: 'json' | 'txt'): void {
    if (!report) return;
    const content = format === 'json' ? JSON.stringify(report.json, null, 2) : report.text;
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
        className="h-[290px] overflow-hidden border border-slate-700 bg-[#0c0c0c] p-2"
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
        <button className={buttonClass} disabled={busy} onClick={() => void createReport()} type="button">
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
