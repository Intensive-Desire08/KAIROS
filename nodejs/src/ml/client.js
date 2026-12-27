'use strict';

class MLClient {
  constructor(options = {}) {
    this.baseUrl = (options.url || 'http://127.0.0.1:5000').replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs || 1000;
    this.fallbackScore = options.fallbackScore !== undefined ? options.fallbackScore : 0.02;
    this.degradationThreshold = options.degradationThreshold || 3;
    this.logger = options.logger || null;

    this.consecutiveFailures = 0;
    this.degraded = false;
    this.lastError = null;
  }

  _recordSuccess() {
    if (this.degraded && this.logger) {
      this.logger.info('ML service recovered; exiting degraded mode');
    }
    this.consecutiveFailures = 0;
    this.degraded = false;
    this.lastError = null;
  }

  _recordFailure(err) {
    this.consecutiveFailures += 1;
    this.lastError = err ? err.message : 'Unknown ML error';
    if (!this.degraded && this.consecutiveFailures >= this.degradationThreshold) {
      this.degraded = true;
      if (this.logger) {
        this.logger.warn('ML service entered degraded mode', {
          consecutiveFailures: this.consecutiveFailures,
          threshold: this.degradationThreshold,
          lastError: this.lastError,
        });
      }
    }
  }

  _fallbackResponse() {
    return {
      threat_score: this.fallbackScore,
      level: 'unavailable',
      confidence: 0,
      attack_label: null,
      fallback: true,
      degraded: this.degraded,
    };
  }

  async _fetchJson(path, { method = 'GET', body } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers = { Accept: 'application/json' };
      const init = {
        method,
        headers,
        signal: controller.signal,
      };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }

      const response = await fetch(`${this.baseUrl}${path}`, init);
      const text = await response.text();
      const json = text ? JSON.parse(text) : {};

      if (!response.ok) {
        throw new Error(json.message || json.detail || json.error || `ML service HTTP ${response.status}`);
      }
      return json;
    } finally {
      clearTimeout(timer);
    }
  }

  async getHealth() {
    return this._fetchJson('/health');
  }

  async analyze(payload = {}) {
    try {
      const result = await this._fetchJson('/api/threat/analyze', {
        method: 'POST',
        body: payload,
      });
      const validLevels = new Set(['green', 'yellow', 'orange', 'red']);
      const validAttackLabels = new Set(['DOS', 'BRUTE_FORCE', 'PORT_SCAN']);
      const score = result && typeof result.threat_score === 'number' ? result.threat_score : NaN;
      const level = result && typeof result.level === 'string' ? result.level.toLowerCase() : '';
      const confidence = result && typeof result.confidence === 'number' ? result.confidence : NaN;
      const attackLabel = result ? result.attack_label : undefined;
      const validLabel =
        attackLabel === null ||
        attackLabel === undefined ||
        (typeof attackLabel === 'string' && validAttackLabels.has(attackLabel));
      if (
        !Number.isFinite(score) ||
        score < 0 ||
        score > 1 ||
        !validLevels.has(level) ||
        !Number.isFinite(confidence) ||
        confidence < 0 ||
        confidence > 1 ||
        !validLabel
      ) {
        throw new Error('ML service returned malformed threat response');
      }
      this._recordSuccess();
      return {
        ...result,
        level,
        fallback: false,
        degraded: false,
      };
    } catch (err) {
      this._recordFailure(err);
      if (this.logger) {
        this.logger.warn('ML analyze failed; returning fallback score', {
          error: err.message,
          fallbackScore: this.fallbackScore,
          consecutiveFailures: this.consecutiveFailures,
          degraded: this.degraded,
        });
      }
      return this._fallbackResponse();
    }
  }

  getStatus() {
    return {
      url: this.baseUrl,
      degraded: this.degraded,
      consecutiveFailures: this.consecutiveFailures,
      degradationThreshold: this.degradationThreshold,
      fallbackScore: this.fallbackScore,
      lastError: this.lastError,
    };
  }
}

module.exports = {
  MLClient,
};
