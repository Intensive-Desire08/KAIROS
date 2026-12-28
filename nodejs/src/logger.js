'use strict';

const fs = require('fs');
const path = require('path');

const LEVELS = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

// Canonicalized (lowercase, underscores/hyphens stripped) sensitive key names (C2-R4)
const REDACTED_KEYS_NORM = new Set([
  'plaintext',
  'password',
  'token',
  'wstoken',
  'resttoken',
  'accesstoken',
  'authorization',
  'nonce',
  'privatekey',
  'secret',
  'sharedsecret',
  'sessionkey',
  'ki2r',
  'kr2i',
  'kci2r',
  'kcr2i',
  'ivbase',
  'credentials',
  'signature',
]);

function _normalizeKey(key) {
  return String(key).toLowerCase().replace(/[_-]/g, '');
}

function _sanitizeValue(value, seen) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Buffer.isBuffer(value)) {
    return `[Buffer:${value.length}B]`;
  }
  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);
  if (value instanceof Error) {
    const cleanErr = {
      name: value.name || 'Error',
      message: '[REDACTED]',
    };
    for (const [k, v] of Object.entries(value)) {
      cleanErr[k] = REDACTED_KEYS_NORM.has(_normalizeKey(k))
        ? '[REDACTED]'
        : _sanitizeValue(v, seen);
    }
    return cleanErr;
  }
  if (Array.isArray(value)) {
    return value.map((item) => _sanitizeValue(item, seen));
  }
  // Never invoke arbitrary user-provided toJSON() during sanitization;
  // copy only own enumerable data properties into a plain null-safe object.
  const clean = {};
  for (const [key, val] of Object.entries(value)) {
    if (key === 'toJSON') continue;
    clean[key] = REDACTED_KEYS_NORM.has(_normalizeKey(key))
      ? '[REDACTED]'
      : _sanitizeValue(val, seen);
  }
  return clean;
}

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') {
    return undefined;
  }
  return _sanitizeValue(meta, new WeakSet());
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
