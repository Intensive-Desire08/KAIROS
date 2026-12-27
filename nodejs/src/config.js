'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_CONFIG_PATH = path.resolve(__dirname, '..', 'config', 'config.json');

const DEFAULTS = {
  gateway: {
    port: 3000,
    host: '0.0.0.0',
    tls: {
      enabled: false,
      cert_path: './certs/server.crt',
      key_path: './certs/server.key',
    },
  },
  session: {
    default_lifetime_seconds: 300,
    max_lifetime_seconds: 3600,
    cleanup_interval_seconds: 60,
  },
  ml: {
    url: 'http://127.0.0.1:5000',
    timeout_ms: 1000,
    fallback_score: 0.02,
    degradation_threshold: 3,
    failure_policy: 'fail_open_flagged',
    shutdown_on_failure: false,
    failure_threshold_seconds: 600,
  },
  entropy: {
    url: 'http://127.0.0.1:8080',
    timeout_ms: 3000,
  },
  data: {
    device_registry_path: './data/devices.json',
    log_path: './logs/gateway.log',
    log_level: 'info',
  },
  websocket: {
    max_message_size_bytes: 1048576,
    idle_timeout_seconds: 60,
    ping_interval_seconds: 30,
  },
};

function mergeDeep(base, override) {
  const result = { ...base };
  for (const [key, value] of Object.entries(override || {})) {
    if (
      value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      base[key] &&
      typeof base[key] === 'object' &&
      !Array.isArray(base[key])
    ) {
      result[key] = mergeDeep(base[key], value);
    } else {
      result[key] = value;
    }
  }
  return result;
}

function loadConfig(configPath = process.env.KAIROS_CONFIG || DEFAULT_CONFIG_PATH) {
  let fileConfig = {};
  if (fs.existsSync(configPath)) {
    fileConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  }

  const config = mergeDeep(DEFAULTS, fileConfig);

  if (process.env.GATEWAY_PORT) {
    config.gateway.port = Number(process.env.GATEWAY_PORT);
  }
  if (process.env.GATEWAY_HOST) {
    config.gateway.host = process.env.GATEWAY_HOST;
  }
  if (process.env.ENTROPY_URL) {
    config.entropy.url = process.env.ENTROPY_URL;
  }
  if (process.env.ML_URL) {
    config.ml.url = process.env.ML_URL;
  }
  if (process.env.LOG_LEVEL) {
    config.data.log_level = process.env.LOG_LEVEL;
  }
  if (process.env.SESSION_DEFAULT_LIFETIME_SECONDS) {
    config.session.default_lifetime_seconds = Number(process.env.SESSION_DEFAULT_LIFETIME_SECONDS);
  }
  if (process.env.SESSION_MAX_LIFETIME_SECONDS) {
    config.session.max_lifetime_seconds = Number(process.env.SESSION_MAX_LIFETIME_SECONDS);
  }

  return config;
}

const config = loadConfig();

module.exports = {
  config,
  loadConfig,
  DEFAULT_CONFIG_PATH,
};
