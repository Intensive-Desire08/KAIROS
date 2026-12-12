import { describe, expect, it } from 'vitest';
import {
  buildDailyDigest,
  buildIncidentReport,
  buildReport,
  buildSessionSummary,
  generateRecommendations,
  serializeReport,
  type ReportMetrics,
  type ReportingData,
} from './index';
import {
  mockBlocklist,
  mockDashboardSummary,
  mockDevices,
  mockLogs,
  mockSessions,
} from '../services/mock';

const generatedAt = '2026-09-05T15:00:00.000Z';

function reportingData(): ReportingData {
  return {
    summary: mockDashboardSummary.data,
    sessions: mockSessions.data,
    devices: mockDevices.data,
    blocklist: mockBlocklist.data,
    logs: [{
      ...mockLogs.data[0],
      timestamp: '2026-09-05T14:30:10Z',
      message: 'token=do-not-export raw payload credential=do-not-export',
    }],
    source: 'mock',
  };
}

describe('pure reporting templates', () => {
  it('renders all three templates from typed data and replaces every placeholder', () => {
    const data = reportingData();
    const sessionId = data.sessions[0].session_id;
    const sessionReport = buildSessionSummary(data, sessionId, generatedAt);
    const incidentReport = buildIncidentReport(data, sessionId, '24h', generatedAt);
    const dailyReport = buildDailyDigest(data, generatedAt);
    const combined = [
      sessionReport.text,
      incidentReport.text,
      dailyReport.text,
    ].join('\n');

    expect(sessionReport.text).toContain('SESSION SUMMARY');
    expect(sessionReport.text).toContain('drone_001');
    expect(incidentReport.text).toContain('INCIDENT REPORT');
    expect(incidentReport.text).toContain('Last 24 hours');
    expect(dailyReport.text).toContain('DAILY SECURITY DIGEST');
    expect(combined).not.toMatch(/\{\{[^}]+\}\}/);
    expect(sessionReport.source).toBe('MOCK');
    expect(sessionReport.text).toContain('Data source: MOCK');
  });

  it('applies each recommendation only when its strict threshold is exceeded', () => {
    const atThreshold: ReportMetrics = {
      dosCount: 10,
      bruteForceCount: 5,
      averageThreatScore: 0.3,
      blockedIpCount: 10,
    };
    expect(generateRecommendations(atThreshold)).toEqual([
      'No additional actions are recommended.',
    ]);

    const aboveThreshold: ReportMetrics = {
      dosCount: 11,
      bruteForceCount: 6,
      averageThreatScore: 0.31,
      blockedIpCount: 11,
    };
    expect(generateRecommendations(aboveThreshold)).toEqual([
      'DOS activity is high; consider rate limiting affected traffic.',
      'Use stricter authentication or account lockout for brute-force activity.',
      'Increase monitoring while the average threat score is elevated.',
      'Review the blocklist for expired entries and legitimate devices.',
    ]);
  });

  it('keeps sensitive log payloads out of text and JSON exports', () => {
    const data = reportingData();
    const sessionWithUnexpectedSecrets = {
      ...data.sessions[0],
      session_key: 'key-do-not-export',
      token: 'token-do-not-export',
      credential: 'credential-do-not-export',
    };
    data.sessions = [sessionWithUnexpectedSecrets, ...data.sessions.slice(1)];
    const report = buildSessionSummary(data, data.sessions[0].session_id, generatedAt);
    const json = serializeReport(report, 'json');
    const text = serializeReport(report, 'txt');

    expect(json).toContain('"source": "MOCK"');
    expect(json).not.toContain('do-not-export');
    expect(text).not.toContain('do-not-export');
    expect(text).not.toContain('raw payload');
    expect(JSON.parse(json)).not.toHaveProperty('token');
  });

  it('filters incident timeline entries to the selected time range', () => {
    const data = reportingData();
    data.logs = [
      ...data.logs,
      {
        ...data.logs[0],
        id: 'outside-range',
        timestamp: '2026-09-04T14:00:00Z',
        action_type: 'ip_blocked',
      },
    ];

    const report = buildReport(data, {
      type: 'incident',
      sessionId: data.sessions[0].session_id,
      timeRange: '1h',
    }, generatedAt);

    expect(report.json.type).toBe('incident');
    if (report.json.type !== 'incident') throw new Error('Expected incident report');
    expect(report.json.timeline).toHaveLength(1);
    expect(report.json.timeline[0].event).toBe('Threat detected');
  });

  it('serializes the text and JSON formats separately', () => {
    const report = buildDailyDigest(reportingData(), generatedAt);

    expect(serializeReport(report, 'txt')).toBe(report.text);
    expect(serializeReport(report, 'json')).toContain('"title": "Daily Security Digest"');
  });
});
