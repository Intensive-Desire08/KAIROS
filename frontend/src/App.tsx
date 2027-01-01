import { useEffect } from 'react';
import { useDashboardStore } from './store/dashboardStore';
import { useWebSocket } from './hooks/useWebSocket';
import AttackLabelPie from './components/AttackLabelPie';
import ActionsPanel from './components/ActionsPanel';
import DeviceHealth from './components/DeviceHealth';
import EventFeed from './components/EventFeed';
import KeyLifetimeCounter from './components/KeyLifetimeCounter';
import MetricCards from './components/MetricCards';
import SecurityLevelBadge from './components/SecurityLevelBadge';
import SessionTable from './components/SessionTable';
import ThreatGauge from './components/ThreatGauge';
import ThreatChart from './components/ThreatChart';
import ThreatHeatMap from './components/ThreatHeatMap';
import ThreatPosture from './components/ThreatPosture';
import TopologyPanel from './components/TopologyPanel';
import DashboardEffects from './components/DashboardEffects';

interface AppProps {
  dashboardEffects?: boolean;
}

type HealthTone = 'green' | 'yellow' | 'red';

function HealthIndicator({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: HealthTone;
}) {
  const colors = {
    green: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200',
    yellow: 'border-amber-500/30 bg-amber-500/10 text-amber-200',
    red: 'border-rose-500/30 bg-rose-500/10 text-rose-200',
  }[tone];

  return (
    <span
      role="status"
      aria-label={`${label}: ${value}`}
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-1 text-[10px] ${colors}`}
    >
      <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-current" />
      {label}: {value}
    </span>
  );
}

function App({ dashboardEffects = false }: AppProps) {
  const { snapshot, error, dataMode, offline } = useDashboardStore();
  const tickKeyLifetimes = useDashboardStore((state) => state.tickKeyLifetimes);
  const websocket = useWebSocket();
  const gatewayTone: HealthTone = offline
    ? 'red'
    : dataMode === 'mock'
      ? 'yellow'
      : snapshot.status.gatewayOnline
        ? 'green'
        : 'red';
  const mlStatus = snapshot.status.mlStatus.toLowerCase();
  const mlTone: HealthTone = offline
    ? 'red'
    : dataMode === 'mock'
      ? 'yellow'
      : ['operational', 'connected', 'healthy'].includes(mlStatus)
        ? 'green'
        : ['unavailable', 'offline', 'unhealthy', 'down', 'error'].some((state) =>
          mlStatus.includes(state))
          ? 'red'
          : 'yellow';
  const gatewayLabel = offline
    ? 'Offline · mock'
    : dataMode === 'mock'
      ? 'Mock'
      : snapshot.status.gatewayOnline
        ? 'Online'
        : 'Offline';
  const mlLabel = offline || dataMode === 'mock' ? 'Mock' : snapshot.status.mlStatus;
  const websocketLabel = websocket.state === 'mock'
    ? 'Mock'
    : websocket.state === 'connected'
      ? 'Connected'
      : websocket.reconnecting
        ? 'Reconnecting…'
        : websocket.state === 'disconnected'
          ? 'Disconnected'
          : 'Connecting…';
  const websocketTone: HealthTone = websocket.state === 'connected' ? 'green' : 'yellow';

  useEffect(() => {
    const interval = window.setInterval(tickKeyLifetimes, 1000);
    return () => window.clearInterval(interval);
  }, [tickKeyLifetimes]);

  return (
    <div className="kairos-dashboard min-h-screen bg-slate-950 text-slate-100">
      {dashboardEffects ? <DashboardEffects /> : null}
      <header className="border-b border-slate-800 bg-slate-950">
        <div className="mx-auto flex max-w-screen-2xl items-center justify-between gap-4 px-6 py-4">
          <div>
            <p className="text-[0.68rem] uppercase tracking-[0.32em] text-cyan-300">KAIROS</p>
            <h1 className="text-xl font-semibold text-slate-50">Security Operations Center</h1>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <SecurityLevelBadge level={snapshot.summary.system_level} />
            <div className={`rounded-full border px-3 py-1 text-xs ${dataMode === 'mock' ? 'border-amber-500/40 bg-amber-500/10 text-amber-200' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'}`}>
              {dataMode === 'live' ? 'Gateway online · live data' : offline ? 'Gateway offline · mock data' : 'Mock data'}
            </div>
            <HealthIndicator label="Gateway" value={gatewayLabel} tone={gatewayTone} />
            <HealthIndicator label="ML" value={mlLabel} tone={mlTone} />
            <HealthIndicator label="WebSocket" value={websocketLabel} tone={websocketTone} />
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-screen-2xl space-y-6 px-6 py-6">
        {websocket.reconnecting ? (
          <div
            role="status"
            className="warning-banner border border-amber-500/40 px-4 py-3 text-sm text-amber-200"
          >
            Reconnecting…
          </div>
        ) : null}

        {error ? (
          <div className="warning-banner border border-amber-500/30 px-4 py-3 text-sm text-amber-200">
            {error}
          </div>
        ) : null}

        <section className="w-full">
          <TopologyPanel
            topology={snapshot.topology}
            connections={snapshot.connections}
            devices={snapshot.devices}
          />
        </section>

        <section className="summary-strip grid grid-cols-2 md:grid-cols-4">
          <MetricCards snapshot={snapshot} />
        </section>

        <section className="grid gap-6 xl:grid-cols-[1.7fr_1fr]">
          <ThreatChart threatHistory={snapshot.threatHistory} />
          <ThreatGauge score={snapshot.summary.max_threat_score} level={snapshot.summary.system_level} />
        </section>

        <section className="grid gap-6 md:grid-cols-2 xl:grid-cols-4">
          <ThreatPosture snapshot={snapshot} threatLevel={snapshot.summary.system_level} />
          <AttackLabelPie
            threatsByLabel={snapshot.summary.threats_by_label}
            totalThreats={snapshot.summary.total_threats}
          />
          <ThreatHeatMap points={snapshot.heatmap} />
          <KeyLifetimeCounter sessions={snapshot.sessions} />
        </section>

        <section className="grid gap-6 xl:grid-cols-[1.2fr_0.8fr]">
          <EventFeed
            events={snapshot.events}
            mock={dataMode === 'mock' || offline || !snapshot.status.gatewayOnline}
          />
          <ActionsPanel actions={snapshot.actions} />
        </section>

        <section className="space-y-6">
          <SessionTable sessions={snapshot.sessions} devices={snapshot.devices} />
          <DeviceHealth devices={snapshot.devices} sessions={snapshot.sessions} />
        </section>
      </main>
    </div>
  );
}

export default App;
