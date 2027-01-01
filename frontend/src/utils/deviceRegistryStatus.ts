import type { DeviceHealth } from '../types';

export function getDeviceRegistryStatus(device: DeviceHealth, now: number): string {
  const status = device.status.toLowerCase();
  if (device.isBlocked || status === 'blocked') return 'Blocked';

  const lastSeen = Date.parse(device.lastSeen);
  const stale = !Number.isNaN(lastSeen) && now - lastSeen > 60_000;
  if (status === 'offline' || stale) return 'Offline';
  if (status === 'online') return 'Online';
  return device.status;
}
