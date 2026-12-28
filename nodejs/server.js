'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const express = require('express');

const { config } = require('./src/config');
const { createLogger } = require('./src/logger');
const { EntropyClient, CryptoEngine } = require('./src/crypto');
const { DeviceRegistry } = require('./src/devices');
const { SessionManager } = require('./src/sessions');
const { FeatureExtractor } = require('./src/monitoring');
const { MLClient } = require('./src/ml');
const { GatewayPipeline } = require('./src/gateway');
const { GatewayWebSocketServer } = require('./src/websocket');
const { createApiRouter } = require('./src/api');
const { GatewayEventBus } = require('./src/events');

function createApp(deps = {}) {
  const cfg = deps.config || config;
  const logger = deps.logger || createLogger({
    level: cfg.data.log_level,
    logPath: path.resolve(__dirname, cfg.data.log_path),
  });
  const eventBus = deps.eventBus || new GatewayEventBus({
    printToConsole: require.main === module,
  });
  const entropyClient = deps.entropyClient || new EntropyClient({
    url: cfg.entropy.url,
    timeoutMs: cfg.entropy.timeout_ms,
    logger,
  });
  const cryptoEngine = deps.cryptoEngine || new CryptoEngine({ entropyClient });
  const deviceRegistry = deps.deviceRegistry || new DeviceRegistry({
    filePath: path.resolve(__dirname, cfg.data.device_registry_path),
  });
  const sessionManager = deps.sessionManager || new SessionManager({
    defaultLifetimeSeconds: cfg.session.default_lifetime_seconds,
    maxLifetimeSeconds: cfg.session.max_lifetime_seconds,
    cleanupIntervalSeconds: cfg.session.cleanup_interval_seconds,
    logger,
  });
  const featureExtractor = deps.featureExtractor || new FeatureExtractor();
  const mlClient = deps.mlClient || new MLClient({
    url: cfg.ml.url,
    timeoutMs: cfg.ml.timeout_ms,
    fallbackScore: cfg.ml.fallback_score,
    degradationThreshold: cfg.ml.degradation_threshold,
    logger,
  });
  const webSocketServer = deps.webSocketServer || new GatewayWebSocketServer({
    logger,
    eventBus,
    sessionManager,
    deviceRegistry,
    maxMessageSizeBytes: cfg.websocket.max_message_size_bytes,
    pingIntervalSeconds: cfg.websocket.ping_interval_seconds,
    maxConnections: cfg.websocket.max_connections,
    maxConnectionsPerIp: cfg.websocket.max_connections_per_ip,
    maxUpgradesPerMinute: cfg.websocket.max_upgrades_per_minute,
  });
  const pipeline = deps.pipeline || new GatewayPipeline({
    logger,
    eventBus,
    sessionManager,
    deviceRegistry,
    cryptoEngine,
    entropyClient,
    webSocketServer,
    featureExtractor,
    mlClient,
    mlFailurePolicy: cfg.ml.failure_policy,
  });
  webSocketServer.pipeline = pipeline;

  const app = express();
  const startedAt = Date.now();

  app.use(express.json({ limit: '1mb' }));

  app.get('/health', (_req, res) => {
    res.json({
      status: 'healthy',
      service: 'kairos-gateway',
      uptime_seconds: Math.floor((Date.now() - startedAt) / 1000),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/status', async (_req, res) => {
    let entropyStatus = { reachable: false };
    try {
      const health = await entropyClient.getHealth();
      entropyStatus = { reachable: true, health };
    } catch (err) {
      entropyStatus = { reachable: false, error: err.message };
    }

    let mlStatus = { ...mlClient.getStatus(), reachable: false };
    try {
      const health = await mlClient.getHealth();
      mlStatus = { ...mlClient.getStatus(), reachable: true, health };
    } catch (err) {
      mlStatus = { ...mlClient.getStatus(), reachable: false, healthError: err.message };
    }

    res.json({
      service: 'kairos-gateway',
      version: '0.4.0',
      uptime_seconds: Math.floor((Date.now() - startedAt) / 1000),
      gateway: {
        host: cfg.gateway.host,
        port: cfg.gateway.port,
      },
      dependencies: {
        entropy: entropyStatus,
        ml: mlStatus,
      },
      activeSessions: sessionManager.getActiveCount(),
      connectedWebSockets: webSocketServer.getConnectedCount(),
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api', createApiRouter({
    deviceRegistry,
    sessionManager,
    entropyClient,
    pipeline,
    webSocketServer,
    eventBus,
    logger,
  }));

  app.locals.config = cfg;
  app.locals.logger = logger;
  app.locals.eventBus = eventBus;
  app.locals.entropyClient = entropyClient;
  app.locals.cryptoEngine = cryptoEngine;
  app.locals.deviceRegistry = deviceRegistry;
  app.locals.sessionManager = sessionManager;
  app.locals.featureExtractor = featureExtractor;
  app.locals.mlClient = mlClient;
  app.locals.pipeline = pipeline;
  app.locals.webSocketServer = webSocketServer;

  return app;
}

function createGatewayServer(app, cfg) {
  const isProduction = process.env.NODE_ENV === 'production' || Boolean(cfg.gateway && cfg.gateway.production);
  const tls = (cfg.gateway && cfg.gateway.tls) || {};

  if (isProduction && tls.enabled !== true) {
    throw new Error('TLS_REQUIRED_IN_PRODUCTION: gateway.tls.enabled must be true in production; refusing insecure HTTP/WS fallback');
  }

  if (tls.enabled === true) {
    if (!tls.cert_path || !tls.key_path) {
      throw new Error('TLS_CONFIG_INVALID: gateway.tls.cert_path and gateway.tls.key_path are required when TLS is enabled');
    }
    const certFile = path.isAbsolute(tls.cert_path) ? tls.cert_path : path.resolve(__dirname, tls.cert_path);
    const keyFile = path.isAbsolute(tls.key_path) ? tls.key_path : path.resolve(__dirname, tls.key_path);
    if (!fs.existsSync(certFile) || !fs.existsSync(keyFile)) {
      throw new Error(`TLS_CONFIG_INVALID: certificate or key file not found (cert=${certFile}, key=${keyFile})`);
    }
    const cert = fs.readFileSync(certFile);
    const key = fs.readFileSync(keyFile);
    return https.createServer({ cert, key }, app);
  }

  return http.createServer(app);
}

function startServer(deps = {}) {
  const app = createApp(deps);
  const { port, host } = app.locals.config.gateway;
  const server = createGatewayServer(app, app.locals.config);

  app.locals.webSocketServer.attach(server);
  app.locals.sessionManager.startCleanupTimer();

  const scheme = (app.locals.config.gateway.tls && app.locals.config.gateway.tls.enabled) ? 'https/wss' : 'http/ws';
  server.listen(port, host, () => {
    app.locals.eventBus.emitEvent({
      category: 'SYSTEM',
      event: 'GATEWAY_STARTED',
      direction: 'internal',
      details: { host, port, scheme },
    });
    app.locals.logger.info('KAIROS Gateway listening', { host, port, scheme });
  });

  return { app, server };
}

if (require.main === module) {
  const { app } = startServer();
  const logger = app.locals.logger;
  process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled promise rejection', {
      error: reason && reason.message ? reason.message : String(reason),
      stack: reason && reason.stack ? reason.stack : undefined,
    });
  });
  process.on('uncaughtException', (err) => {
    logger.error('Uncaught exception', {
      error: err && err.message ? err.message : String(err),
      stack: err && err.stack ? err.stack : undefined,
    });
  });
}

module.exports = {
  createApp,
  createGatewayServer,
  startServer,
};
