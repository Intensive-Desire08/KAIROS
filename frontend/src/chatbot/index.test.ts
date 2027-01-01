import { describe, expect, it } from 'vitest';
import { answerQuery, formatChatbotAnswer, isConfirmationReply, matchIntent } from './index';
import type { ChatbotData } from './index';
import { mockDashboardSnapshot } from '../mockData';
import { mockBlocklist, mockLogs } from '../services/mock';

const data: ChatbotData = {
  snapshot: mockDashboardSnapshot,
  blocklist: mockBlocklist.data,
  logs: mockLogs.data,
  dataMode: 'mock',
  offline: false,
};

describe('chatbot intent matcher', () => {
  it.each([
    ["What's the threat level?", 'THREAT_LEVEL'],
    ['How risky is the network?', 'THREAT_LEVEL'],
    ['Is this dangerous?', 'THREAT_LEVEL'],
    ['How many attacks?', 'THREAT_LEVEL'],
    ['Which device has the highest threat score?', 'THREAT_HIGHEST'],
    ['Show me the most threatening device', 'THREAT_HIGHEST'],
    ['Who has the maximum threat?', 'THREAT_HIGHEST'],
    ['Which endpoint has the greatest threat?', 'THREAT_HIGHEST'],
    ['Show active sessions', 'SHOW_SESSIONS'],
    ['List every connection', 'SHOW_SESSIONS'],
    ['How many channels are open?', 'SHOW_SESSIONS'],
    ['Count connections', 'SHOW_SESSIONS'],
    ['Show devices', 'SHOW_DEVICES'],
    ['List registered devices', 'SHOW_DEVICES'],
    ['Status of device drone_001', 'DEVICE_STATUS'],
    ['Which endpoint is offline?', 'DEVICE_STATUS'],
    ['How many devices are online?', 'DEVICE_STATUS'],
    ['How many laptops?', 'DEVICE_STATUS'],
    ['How many IPs are blocked?', 'BLOCKLIST_COUNT'],
    ['Count banned addresses', 'BLOCKLIST_COUNT'],
    ['Number of blocked addresses', 'BLOCKLIST_COUNT'],
    ['How many blocked IP addresses?', 'BLOCKLIST_COUNT'],
    ['Show blocked IPs', 'BLOCKLIST_SHOW'],
    ['Show me the block list', 'BLOCKLIST_SHOW'],
    ['List banned IPs', 'BLOCKLIST_SHOW'],
    ['Which IPs are blocked?', 'BLOCKLIST_SHOW'],
    ['Show recent actions', 'SHOW_ACTIONS'],
    ['List mitigations', 'SHOW_ACTIONS'],
    ['Which responses were taken?', 'SHOW_ACTIONS'],
    ['Show logs for session sess_1', 'LOGS_SESSION'],
    ['Session event history for sess_1', 'LOGS_SESSION'],
    ['Find events for session sess_1', 'LOGS_SESSION'],
    ['What happened at 14:30?', 'LOGS_TIME'],
    ['Show logs around 2:30 pm', 'LOGS_TIME'],
    ['Events near 14:30', 'LOGS_TIME'],
    ['How is the system doing?', 'SYSTEM_STATUS'],
    ['How is gateway health?', 'SYSTEM_STATUS'],
    ['Is the gateway operational?', 'SYSTEM_STATUS'],
    ['System status please', 'SYSTEM_STATUS'],
    ['Unblock IP 192.168.1.100', 'UNBLOCK_IP'],
    ['Please unblock 192.168.1.100', 'UNBLOCK_IP'],
    ['Can you unblock IP 192.168.1.100?', 'UNBLOCK_IP'],
    ['Rotate keys for session sess_1', 'ROTATE_KEY'],
    ['Please rotate key for session sess_1', 'ROTATE_KEY'],
    ['Rotate all keys', 'ROTATE_KEY'],
    ['What can I ask?', 'HELP'],
    ['Help', 'HELP'],
    ['Show examples', 'HELP'],
    ['Hello there', 'FALLBACK'],
    ['Tell me a joke', 'FALLBACK'],
    ['What is the weather today?', 'FALLBACK'],
    ['Open settings', 'FALLBACK'],
    ['How are you?', 'FALLBACK'],
    ['Explain quantum physics', 'FALLBACK'],
    ['What should I eat?', 'FALLBACK'],
    ['device session', 'FALLBACK'],
  ] as const)('matches %s as %s', (query, intent) => {
    expect(matchIntent(query).intent).toBe(intent);
  });

  it('returns counts for natural how-many questions', () => {
    expect(answerQuery('how many devices', data).text)
      .toBe(`${data.snapshot.devices.length} registered devices.`);
    expect(answerQuery('how many sessions', data).text)
      .toBe(`${data.snapshot.summary.active_sessions} active sessions.`);
    expect(answerQuery('how many blocked IPs', data).text)
      .toContain(`${data.blocklist.length} IP`);
    expect(answerQuery('how many threats', data).text)
      .toBe(`${data.snapshot.summary.total_threats} recorded threats.`);
  });

  it.each([
    'I need to know about key rotation',
    'When should I rotate keys?',
    'Please unblock',
    'Should we unblock 192.168.1.100?',
    'Rotate keys for all sessions',
  ])('does not classify ambiguous action request %s as an API action', (query) => {
    expect(['UNBLOCK_IP', 'ROTATE_KEY']).not.toContain(matchIntent(query).intent);
    expect(answerQuery(query, data).action).toBeUndefined();
  });

  it('suggests a likely query when scoring is tied or too weak', () => {
    expect(matchIntent('device session')).toEqual({
      intent: 'FALLBACK',
      suggestions: ['active sessions', 'device status', 'session logs'],
    });
    expect(answerQuery('status', data).text).toContain('Did you mean:');
  });

  it('uses typed store data for responses and labels mock answers', () => {
    expect(answerQuery("What's the threat level?", data).text)
      .toContain('Current threat level: RED');
    expect(formatChatbotAnswer(answerQuery('Show active sessions', data).text, 'mock'))
      .toMatch(/^\[MOCK\]/);
  });

  it('lists devices separately from specific device status queries', () => {
    const listing = answerQuery('Show devices', data);
    expect(listing.intent).toBe('SHOW_DEVICES');
    expect(listing.text).toContain(data.snapshot.devices[0]?.id ?? '');
    expect(matchIntent('Status of device drone_001').intent).toBe('DEVICE_STATUS');
  });

  it('requires a current blocklist entry to start an unblock confirmation', () => {
    const answer = answerQuery('Unblock IP 192.168.1.100', data);
    expect(answer.action).toEqual({ type: 'unblock', ip: '192.168.1.100' });
    expect(answer.text).toContain('Reply CONFIRM');
    expect(answerQuery('Unblock IP 192.0.2.1', data).action).toBeUndefined();
  });

  it('requires an explicit confirmation reply and redacts sensitive values', () => {
    expect(isConfirmationReply('confirm')).toBe('confirm');
    expect(isConfirmationReply('yes')).toBe('confirm');
    expect(isConfirmationReply('sure, do it')).toBeNull();
    expect(isConfirmationReply('cancel')).toBe('cancel');
    expect(formatChatbotAnswer('token=abc123 password is hunter2', 'live'))
      .not.toMatch(/abc123|hunter2/);
    expect(formatChatbotAnswer('Bearer abc.def.ghi', 'live')).toBe('Bearer [REDACTED]');
    expect(formatChatbotAnswer('{"access_token":"abc123","private_key":"xyz"}', 'live'))
      .not.toMatch(/abc123|xyz/);
  });

  it('does not disclose secrets embedded in gateway logs', () => {
    const secretData: ChatbotData = {
      ...data,
      logs: [{
        id: 'secret-log',
        timestamp: '2026-09-05T14:30:10Z',
        level: 'warning',
        message: 'request token=do-not-show',
        session_id: 'sess_1',
      }],
    };
    expect(answerQuery('Show logs for session sess_1', secretData).text)
      .not.toContain('do-not-show');
  });
});
