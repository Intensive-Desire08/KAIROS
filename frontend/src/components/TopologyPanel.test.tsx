import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { DeviceHealth, TopologyEdge, TopologyNode } from '../types';
import TopologyPanel from './TopologyPanel';

const topology: TopologyNode[] = [
  { id: 'drone_001', type: 'drone', status: 'blocked', sessions: 1 },
  { id: 'bs_002', type: 'base_station', status: 'online', sessions: 2 },
  { id: 'laptop_003', type: 'laptop', status: 'online', sessions: 1 },
];

const connections: TopologyEdge[] = [
  {
    source: 'drone_001',
    target: 'laptop_003',
    session_id: 'session_001',
    threat_score: 0.89,
    level: 'red',
    attack_label: null,
  },
];

const devices: DeviceHealth[] = [
  {
    id: 'drone_001',
    name: 'Drone 001',
    type: 'drone',
    status: 'online',
    activeSessions: 1,
    lastSeen: new Date().toISOString(),
    publicKeyFingerprint: null,
    isBlocked: false,
    rateLimit: 100,
  },
  {
    id: 'bs_002',
    name: 'Base station 002',
    type: 'base_station',
    status: 'offline',
    activeSessions: 2,
    lastSeen: new Date().toISOString(),
    publicKeyFingerprint: null,
    isBlocked: false,
    rateLimit: 100,
  },
  {
    id: 'laptop_003',
    name: 'Laptop 003',
    type: 'laptop',
    status: 'online',
    activeSessions: 1,
    lastSeen: new Date().toISOString(),
    publicKeyFingerprint: null,
    isBlocked: true,
    rateLimit: 100,
  },
];

describe('topology panel', () => {
  it('starts in 2D and renders registry statuses, device IDs, and threat scores', () => {
    const markup = renderToStaticMarkup(
      <TopologyPanel topology={topology} connections={connections} devices={devices} />,
    );

    expect(markup).toContain('aria-label="2D topology graph"');
    expect(markup).toContain('aria-pressed="true">2D</button>');
    expect(markup).toContain('drone_001');
    expect(markup).toContain('bs_002 · base station · Offline');
    expect(markup).toContain('laptop_003 · laptop · Blocked');
    expect(markup).toContain('0.89');
  });
});
