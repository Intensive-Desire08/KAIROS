import { Cell, Pie, PieChart, Tooltip } from 'recharts';
import type { DashboardSummaryData } from '../types';
import Panel from './ui/Panel';

interface AttackLabelPieProps {
  threatsByLabel: DashboardSummaryData['threats_by_label'];
  totalThreats: number;
}

const attackColors: Record<string, string> = {
  DOS: 'rgb(var(--kairos-attack-dos))',
  BRUTE_FORCE: 'rgb(var(--kairos-attack-brute-force))',
  PORT_SCAN: 'rgb(var(--kairos-attack-port-scan))',
  none: 'rgb(var(--kairos-unknown))',
};

export default function AttackLabelPie({ threatsByLabel, totalThreats }: AttackLabelPieProps) {
  const categorizedTotal = ['DOS', 'BRUTE_FORCE', 'PORT_SCAN']
    .reduce((total, label) => total + Math.max(0, threatsByLabel[label] ?? 0), 0);
  const chartData = [
    { name: 'DOS', value: Math.max(0, threatsByLabel.DOS ?? 0) },
    { name: 'BRUTE_FORCE', value: Math.max(0, threatsByLabel.BRUTE_FORCE ?? 0) },
    { name: 'PORT_SCAN', value: Math.max(0, threatsByLabel.PORT_SCAN ?? 0) },
    { name: 'none', value: Math.max(0, totalThreats - categorizedTotal) },
  ];

  return (
    <Panel title="Attack labels" subtitle="Threat distribution">
      <div className="flex flex-col items-center">
        <PieChart width={240} height={180} aria-label="Attack label distribution">
          <Pie
            data={chartData}
            dataKey="value"
            nameKey="name"
            cx="50%"
            cy="50%"
            innerRadius={42}
            outerRadius={72}
            paddingAngle={2}
          >
            {chartData.map((entry) => (
              <Cell key={entry.name} fill={attackColors[entry.name]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: 'rgb(var(--kairos-panel))',
              border: '1px solid rgb(var(--kairos-border))',
              borderRadius: 2,
              fontFamily: 'Source Sans 3, sans-serif',
            }}
            labelStyle={{ color: 'rgb(var(--kairos-text))', fontFamily: 'Source Sans 3, sans-serif' }}
          />
        </PieChart>
        <ul className="grid w-full grid-cols-2 gap-2 text-[11px] text-slate-300">
          {chartData.map((entry) => (
            <li key={entry.name} className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: attackColors[entry.name] }} />
                {entry.name}
              </span>
              <span className="tabular-nums">{entry.value}</span>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}
