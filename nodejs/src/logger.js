'use strict';

const fs = require('fs');
const path = require('path');

const LEVELS = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

const REDACTED_KEYS = new Set(['plaintext', 'password', 'privateKey', 'private_key', 'secret']);

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') {
    return undefined;
  }
  const clean = {};
  for (const [key, value] of Object.entries(meta)) {
    clean[key] = REDACTED_KEYS.has(key) ? '[REDACTED]' : value;
  }
  return clean;
}

class Logger {
  constructor(options = {}) {
    this.level = (options.level || 'info').toLowerCase();
    this.logPath = options.logPath || null;
    this.consoleOutput = options.consoleOutput !== false;

    if (this.logPath) {
      const dir = path.dirname(this.logPath);
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  _shouldLog(level) {
    return (LEVELS[level] || LEVELS.info) >= (LEVELS[this.level] || LEVELS.info);
  }

  _write(level, message, meta) {
    if (!this._shouldLog(level)) {
      return;
    }

    const entry = {
      timestamp: new Date().toISOString(),
      level,
      message: typeof message === 'string' ? message : JSON.stringify(message),
    };

    const cleanMeta = sanitizeMeta(meta);
    if (cleanMeta && Object.keys(cleanMeta).length > 0) {
      entry.meta = cleanMeta;
    }

    const line = JSON.stringify(entry);

    if (this.consoleOutput) {
      if (level === 'error') {
        console.error(line);
      } else if (level === 'warn') {
        console.warn(line);
      } else {
        console.log(line);
      }
    }

    if (this.logPath) {
      try {
        fs.appendFileSync(this.logPath, `${line}\n`, 'utf8');
      } catch (err) {
        if (this.consoleOutput) {
          console.error(JSON.stringify({
            timestamp: new Date().toISOString(),
            level: 'error',
            message: 'Failed to write gateway log file',
            meta: { error: err.message },
          }));
        }
      }
    }
  }

  debug(message, meta) {
    this._write('debug', message, meta);
  }

  info(message, meta) {
    this._write('info', message, meta);
  }

  warn(message, meta) {
    this._write('warn', message, meta);
  }

  error(message, meta) {
    this._write('error', message, meta);
  }
}

function createLogger(options = {}) {
  return new Logger(options);
}

module.exports = {
  Logger,
  createLogger,
  sanitizeMeta,
};
