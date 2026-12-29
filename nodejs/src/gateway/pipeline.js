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
    this.mlFailurePolicy = deps.mlFailurePolicy || 'fail_open_flagged';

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

    if (this.sessionManager && typeof this.sessionManager.isRotating === 'function' && this.sessionManager.isRotating(sessionId)) {
      this.auditLedger.append('traffic_blocked_rotating', sessionId, {
        reason: 'session_rotating',
        source,
        target,
      });
      if (this.eventBus) {
        this.eventBus.emitEvent({
          level: 'INFO',
          category: 'SECURITY',
          event: 'TRAFFIC_BLOCKED_ROTATING',
          direction: 'internal',
          deviceId: source,
          sessionId,
          details: { target, reason: 'session_rotating' },
        });
      }
      return {
        allowed: false,
        reason: 'session_rotating',
        sessionId,
        threat: null,
        actions: [],
        results: [],
      };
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

    if (source && !this.rateLimiter.checkLimit(source).allowed) {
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
    let warmup = false;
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
      warmup = typeof this.featureExtractor.isWarmup === 'function'
        ? this.featureExtractor.isWarmup(sessionId)
        : false;
      features = this.featureExtractor.extract({
        sessionId,
        dataLength: byteLength,
        protocol,
        timestamp,
        overrides: featureOverrides,
      });
    }

    if (warmup) {
      this.auditLedger.append('feature_warmup', sessionId, {
        source,
        target,
        total_packets: features.total_packets,
        reason: 'insufficient_observations',
      });
      if (this.eventBus) {
        this.eventBus.emitEvent({
          level: 'INFO',
          category: 'SECURITY',
          event: 'FEATURE_WARMUP',
          direction: 'internal',
          deviceId: source,
          sessionId,
          details: {
            total_packets: features.total_packets,
            reason: 'insufficient_observations',
          },
        });
      }
      return {
        allowed: true,
        warmup: true,
        sessionId,
        threat: {
          threat_score: null,
          level: 'warmup',
          confidence: null,
          attack_label: null,
          warmup: true,
          fallback: false,
          degraded: false,
        },
        actions: [],
        results: [],
      };
    }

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
      : { threat_score: 0.02, level: 'unavailable', confidence: 0, attack_label: null, fallback: true, degraded: false };

    if (threat && threat.fallback === true) {
      const annotatedThreat = {
        ...threat,
        ml_unavailable: true,
        failure_policy: this.mlFailurePolicy,
      };
      this.auditLedger.append('ml_unavailable_fallback', sessionId, {
        source,
        target,
        failure_policy: this.mlFailurePolicy,
        degraded: Boolean(threat.degraded),
        fallback: true,
      });
      if (this.eventBus) {
        this.eventBus.emitEvent({
          level: 'WARN',
          category: 'SECURITY',
          event: 'ML_UNAVAILABLE_FALLBACK',
          direction: 'internal',
          deviceId: source,
          sessionId,
          details: {
            failure_policy: this.mlFailurePolicy,
            degraded: Boolean(threat.degraded),
            ml_fallback: true,
          },
        });
      }

      if (this.mlFailurePolicy === 'fail_closed') {
        const quarantineAction = {
          type: 'quarantine_ml_unavailable',
          sessionId,
          severity: 'high',
          reason: 'ml_unavailable',
        };
        return {
          allowed: false,
          reason: 'ml_unavailable',
          mlUnavailable: true,
          sessionId,
          threat: annotatedThreat,
          actions: [quarantineAction],
          results: [{ type: quarantineAction.type, success: true }],
        };
      }

      const fallbackAction = {
        type: 'verbose_logging',
        sessionId,
        severity: 'low',
        reason: 'ml_unavailable_fail_open',
      };
      const outcome = await executeAction(this.actionExecutor, fallbackAction);
      return {
        allowed: true,
        reason: 'ml_unavailable_fail_open',
        mlUnavailable: true,
        sessionId,
        threat: annotatedThreat,
        actions: [fallbackAction],
        results: [{ type: fallbackAction.type, ...outcome }],
      };
    }

    const sessionContext = {
      sessionId,
      sourceDevice: source,
      targetDevice: target,
      sourceIP,
    };

    const actions = this.policyEngine.evaluate(threat, sessionContext);
    // Snapshot session details BEFORE running actions so follow-up actions
    // (e.g. block_ip after force_re_auth terminates the session) still execute.
    const existingSession =
      this.sessionManager && typeof this.sessionManager.getSession === 'function'
        ? this.sessionManager.getSession(sessionId)
        : null;
    const actionContext = {
      sourceIP: (existingSession && existingSession.sourceIP) || sourceIP,
      sourceDevice: (existingSession && existingSession.sourceDevice) || source,
      targetDevice: (existingSession && existingSession.targetDevice) || target,
    };
    const results = [];
    for (const action of actions) {
      const outcome = await executeAction(this.actionExecutor, action, actionContext);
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
