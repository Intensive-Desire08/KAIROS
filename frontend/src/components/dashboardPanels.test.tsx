import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import AttackLabelPie from './AttackLabelPie';
import KeyLifetimeCounter from './KeyLifetimeCounter';
import MetricCards from './MetricCards';
import SecurityLevelBadge from './SecurityLevelBadge';
import ThreatGauge from './ThreatGauge';
import ThreatHeatMap from './ThreatHeatMap';
import { mockDashboardSnapshot } from '../mockData';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

afterEach(() => {
  vi.useRealTimers();
});

describe('dashboard panels', () => {
  it('renders the threat gauge score and shared security level', () => {
    const markup = renderToStaticMarkup(
      <ThreatGauge score={mockDashboardSnapshot.summary.max_threat_score} level="red" />,
    );

    expect(markup).toContain('Threat score 0.89, red security level');
    expect(markup).toContain('0.89');
    expect(mockDashboardSnapshot.summary.system_level).toBe('red');
  });

  it('renders an animated security badge for the supplied threat level', () => {
    const markup = renderToStaticMarkup(<SecurityLevelBadge level="orange" />);

    expect(markup).toContain('Security level orange: THREAT DETECTED');
    expect(markup).toContain('ORANGE · THREAT DETECTED');
  });

  it('renders all attack-label categories in the pie panel', () => {
    const markup = renderToStaticMarkup(
      <AttackLabelPie
        threatsByLabel={mockDashboardSnapshot.summary.threats_by_label}
        totalThreats={mockDashboardSnapshot.summary.total_threats}
      />,
    );

    expect(markup).toContain('DOS');
    expect(markup).toContain('BRUTE_FORCE');
    expect(markup).toContain('PORT_SCAN');
    expect(markup).toContain('none');
  });

  it('counts summary metrics up to the store values', async () => {
    vi.useFakeTimers();
    const container = document.createElement('div');
    const root = createRoot(container);
    await act(async () => {
      root.render(<MetricCards snapshot={mockDashboardSnapshot} />);
    });

    expect(container.querySelector('[data-target="12"]')?.textContent).toBe('0');
    act(() => {
      vi.advanceTimersByTime(600);
    });
    expect(container.querySelector('[data-target="12"]')?.textContent).toBe('12');
    expect(container.textContent).toContain('Threats detected');

    act(() => root.unmount());
  });

  it('places device threat points in the grid', () => {
    const markup = renderToStaticMarkup(
      <ThreatHeatMap points={mockDashboardSnapshot.heatmap} />,
    );

    expect(markup).toContain('Device threat heat map');
    expect(markup).toContain('drone_001');
    expect(markup).toContain('grid-column-start:2');
  });

  it('shows the remaining key lifetime for the most active session', () => {
    const markup = renderToStaticMarkup(
      <KeyLifetimeCounter sessions={mockDashboardSnapshot.sessions} />,
    );

    expect(markup).toContain('Key lifetime remaining 45 seconds');
    expect(markup).toContain('45s');
  });
});
