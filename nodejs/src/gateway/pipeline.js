'use strict';

const {
  DynamicThreatResponseEngine,
  ActionExecutor,
  Blocklist,
  RateLimiter,
  executeAction,
} = require('../policy');
const { AuditLedger } = require('../policy/auditLedger');

class GatewayPipeline {
  constructor(deps = {}) {
    this.logger = deps.logger || null;
    this.eventBus = deps.eventBus || null;
    this.sessionManager = deps.sessionManager || null;
    this.deviceRegistry = deps.deviceRegistry || null;
    this.cryptoEngine = deps.cryptoEngine || null;
    this.entropyClient = deps.entropyClient || null;
    this.webSocketServer = deps.webSocketServer || null;
    this.featureExtractor = deps.featureExtractor || null;
    this.mlClient = deps.mlClient || null;

    this.blocklist = deps.blocklist || new Blocklist();
    this.rateLimiter = deps.rateLimiter || new RateLimiter();
    this.auditLedger = deps.auditLedger || new AuditLedger();

    this.policyEngine = deps.policyEngine || new DynamicThreatResponseEngine();
    this.actionExecutor = deps.actionExecutor || new ActionExecutor({
      sessionManager: this.sessionManager,
      cryptoEngine: this.cryptoEngine,
      entropyPool: this.entropyClient,
      webSocketServer: this.webSocketServer,
      deviceRegistry: this.deviceRegistry,
      blocklist: this.blocklist,
      rateLimiter: this.rateLimiter,
      logger: this.logger,
      auditLedger: this.auditLedger,
    });
  }

  async processTraffic({
    sessionId,
    source = 'unknown',
    target = 'unknown',
    sourceIP = null,
    byteLength = 0,
    direction = 'outbound',
    protocol = 'websocket',
    port = null,
    failedLogin = false,
    timestamp = Date.now(),
    featureOverrides = {},
  } = {}) {
    if (!sessionId) {
      throw new Error('sessionId is required');
    }

    if (sourceIP && this.blocklist.isBlocked(sourceIP)) {
      this.auditLedger.append('traffic_blocked', sessionId, { reason: 'ip_blocked', sourceIP });
      return {
        allowed: false,
        reason: 'ip_blocked',
        sessionId,
        threat: null,
        actions: [],
        results: [],
      };
    }

    if (source && !this.rateLimiter.checkLimit(source)) {
      this.auditLedger.append('traffic_rate_limited', sessionId, { reason: 'rate_limit', source });
      return {
        allowed: false,
        reason: 'rate_limit',
        sessionId,
        threat: null,
        actions: [],
        results: [],
      };
    }

    let features = {};
    if (this.featureExtractor) {
      this.featureExtractor.recordPacket({
        sessionId,
        byteLength,
        direction,
        destination: target,
        port,
        failedLogin,
        timestamp,
      });
      features = this.featureExtractor.extract({
        sessionId,
        dataLength: byteLength,
        protocol,
        timestamp,
        overrides: featureOverrides,
      });
    }

    const mlFeatures = {
      ...features,
      protocol,
    };

    const threat = this.mlClient
      ? await this.mlClient.analyze({
        session_id: sessionId,
        source,
        target,
        plaintext: '',
        features: {
          ...features,
          protocol: String(protocol || 'websocket').toLowerCase(),
        },
      })
      : { threat_score: 0.02, level: 'green', confidence: 0, attack_label: null, fallback: true };

    const sessionContext = {
      sessionId,
      sourceDevice: source,
      targetDevice: target,
      sourceIP,
    };

    const actions = this.policyEngine.evaluate(threat, sessionContext);
    const results = [];
    for (const action of actions) {
      const outcome = await executeAction(this.actionExecutor, action);
      results.push({ type: action.type, ...outcome });
      if (this.eventBus) {
        this.eventBus.emitEvent({
          level: outcome && outcome.success === false ? 'WARN' : 'INFO',
          category: 'SECURITY',
          event: 'DTRE_ACTION_EXECUTED',
          direction: 'internal',
          deviceId: source,
          sessionId,
          details: {
            action: action.type,
            threat_score: threat.threat_score,
            threat_level: threat.level,
            success: outcome ? outcome.success : undefined,
            error: outcome && outcome.error ? outcome.error : undefined,
          },
        });
      }
    }

    const blocked = actions.some((a) => a.type === 'block_ip' || a.type === 'full_session_reset');
    return {
      allowed: !blocked,
      sessionId,
      threat,
      actions,
      results,
    };
  }

  getMetrics() {
    return {
      rotation: this.actionExecutor.getRotationMetrics(),
      ml: this.mlClient ? this.mlClient.getStatus() : null,
      auditEntries: Array.isArray(this.auditLedger.entries) ? this.auditLedger.entries.length : 0,
    };
  }
}

module.exports = {
  GatewayPipeline,
};
