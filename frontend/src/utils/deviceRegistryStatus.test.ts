import { describe, expect, it } from 'vitest';
import type { DeviceHealth } from '../types';
import { getDeviceRegistryStatus } from './deviceRegistryStatus';

const now = Date.parse('2027-01-01T12:00:00.000Z');
const device: DeviceHealth = {
  id: 'drone_001',
  name: 'Drone 001',
  type: 'drone',
  status: 'online',
  activeSessions: 1,
  lastSeen: new Date(now).toISOString(),
  publicKeyFingerprint: null,
  isBlocked: false,
  rateLimit: 100,
};

describe('device registry status', () => {
  it('prioritizes blocked status over online or stale states', () => {
    expect(getDeviceRegistryStatus({ ...device, isBlocked: true }, now)).toBe('Blocked');
  });

  it('uses the registry offline state and marks devices stale after 60 seconds', () => {
    expect(getDeviceRegistryStatus({ ...device, status: 'offline' }, now)).toBe('Offline');
    expect(getDeviceRegistryStatus({
      ...device,
      lastSeen: new Date(now - 60_001).toISOString(),
    }, now)).toBe('Offline');
  });

  it('keeps fresh online devices online', () => {
    expect(getDeviceRegistryStatus(device, now)).toBe('Online');
  });
});
