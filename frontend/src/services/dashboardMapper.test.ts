import { describe, expect, it } from 'vitest';
import { ACTION_LOG_BUFFER_SIZE, mapGatewayLogsToActions } from './dashboardMapper';
import type { GatewayLogEntry } from '../types';

describe('gateway action log mapping', () => {
  it('keeps a fixed 100-entry buffer and does not render raw log messages', () => {
    const logs: GatewayLogEntry[] = Array.from({ length: 103 }, (_, index) => ({
      id: `log-${index}`,
      timestamp: '2026-09-05T14:30:10Z',
      level: index === 0 ? 'error' : 'warning',
      message: 'private_key=must-not-be-shown',
      session_id: `session-${index}`,
      action_type: 'key_rotated',
    }));

    const actions = mapGatewayLogsToActions(logs);

    expect(ACTION_LOG_BUFFER_SIZE).toBe(100);
    expect(actions).toHaveLength(100);
    expect(actions[0]).toMatchObject({
      id: 'log-0',
      type: 'key rotated',
      target: 'session-0',
      severity: 'critical',
      status: 'failed',
    });
    expect(JSON.stringify(actions)).not.toContain('must-not-be-shown');
  });
});
