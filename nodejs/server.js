'use strict';

const http = require('http');
const path = require('path');
const express = require('express');

const { config } = require('./src/config');
const { createLogger } = require('./src/logger');
const { EntropyClient, CryptoEngine } = require('./src/crypto');

function createApp(deps = {}) {
  const cfg = deps.config || config;
  const logger = deps.logger || createLogger({
    level: cfg.data.log_level,
    logPath: path.resolve(__dirname, cfg.data.log_path),
  });
  const entropyClient = deps.entropyClient || new EntropyClient({
    url: cfg.entropy.url,
    timeoutMs: cfg.entropy.timeout_ms,
    logger,
  });
  const cryptoEngine = deps.cryptoEngine || new CryptoEngine({ entropyClient });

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
        ml: { url: cfg.ml.url },
      },
      timestamp: new Date().toISOString(),
    });
  });

  app.locals.config = cfg;
  app.locals.logger = logger;
  app.locals.entropyClient = entropyClient;
  app.locals.cryptoEngine = cryptoEngine;

  return app;
}

function startServer(deps = {}) {
  const app = createApp(deps);
  const { port, host } = app.locals.config.gateway;
  const server = http.createServer(app);

  server.listen(port, host, () => {
    app.locals.logger.info('KAIROS Gateway listening', { host, port });
  });

  return { app, server };
}

if (require.main === module) {
  startServer();
}

module.exports = {
  createApp,
  startServer,
};
