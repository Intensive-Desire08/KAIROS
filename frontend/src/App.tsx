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
import TerminalConsole from './components/TerminalConsole';
import ThreatGauge from './components/ThreatGauge';
import ThreatChart from './components/ThreatChart';
import ThreatHeatMap from './components/ThreatHeatMap';
import ThreatPosture from './components/ThreatPosture';
import TopologyPanel from './components/TopologyPanel';

function App() {
  const { snapshot, error, dataMode, offline } = useDashboardStore();
  const tickKeyLifetimes = useDashboardStore((state) => state.tickKeyLifetimes);
  useWebSocket();

  useEffect(() => {
    const interval = window.setInterval(tickKeyLifetimes, 1000);
    return () => window.clearInterval(interval);
  }, [tickKeyLifetimes]);

  return (
    <div className="min-h-screen bg-slate-950 bg-[radial-gradient(circle_at_top,_rgba(14,116,144,0.18),transparent_42%)] text-slate-100">
      <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur supports-[backdrop-filter]:bg-slate-950/60">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-6 py-4">
          <div>
            <p className="text-[0.68rem] uppercase tracking-[0.32em] text-cyan-300">KAIROS</p>
            <h1 className="text-xl font-semibold text-slate-50">Security Operations Center</h1>
          </div>

          <div className="flex items-center gap-3">
            <SecurityLevelBadge level={snapshot.summary.system_level} />
            <div className={`rounded-full border px-3 py-1 text-xs ${dataMode === 'mock' ? 'border-amber-500/40 bg-amber-500/10 text-amber-200' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'}`}>
              {dataMode === 'live' ? 'Gateway online · live data' : offline ? 'Gateway offline · mock data' : 'Mock data'}
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <MetricCards snapshot={snapshot} />
        </section>

        {error ? (
          <div className="border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
            {error}
          </div>
        ) : null}

        <section className="grid gap-6 xl:grid-cols-[1.7fr_1fr]">
          <ThreatChart threatHistory={snapshot.threatHistory} />
          <ThreatPosture snapshot={snapshot} threatLevel={snapshot.summary.system_level} />
        </section>

        <section className="grid gap-6 md:grid-cols-2 xl:grid-cols-4">
          <ThreatGauge score={snapshot.summary.max_threat_score} level={snapshot.summary.system_level} />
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

        <section className="grid gap-6 xl:grid-cols-[1.2fr_0.8fr]">
          <SessionTable sessions={snapshot.sessions} />
          <TopologyPanel topology={snapshot.topology} connections={snapshot.connections} />
        </section>

        <section className="grid gap-6 xl:grid-cols-[0.9fr_1.1fr]">
          <DeviceHealth devices={snapshot.devices} />
          <TerminalConsole />
        </section>
      </main>
    </div>
  );
}

export default App;
