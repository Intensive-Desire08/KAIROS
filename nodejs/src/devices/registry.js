'use strict';

const fs = require('fs');
const path = require('path');
const { validateDeviceId, extractRawPublicKey } = require('../crypto/classicProtocol');

const RESERVED_DEVICE_IDS = new Set(['__monitor__', '__dashboard__', 'gateway']);
const DEFAULT_REGISTRY_PATH = path.resolve(__dirname, '..', '..', 'data', 'devices.json');

class DeviceRegistry {
  constructor(options = {}) {
    this.filePath = options.filePath || DEFAULT_REGISTRY_PATH;
    this.devices = new Map();
    this._load();
  }

  _load() {
    try {
      if (!fs.existsSync(this.filePath)) {
        this.devices = new Map();
        return;
      }
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = raw ? JSON.parse(raw) : { devices: {} };
      const map = parsed && typeof parsed.devices === 'object' ? parsed.devices : {};
      this.devices = new Map(Object.entries(map));
    } catch (_err) {
      this.devices = new Map();
    }
  }

  _save() {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const payload = {
      devices: Object.fromEntries(this.devices.entries()),
    };
    fs.writeFileSync(this.filePath, JSON.stringify(payload, null, 2), 'utf8');
  }

  registerDevice(deviceId, publicKey, metadata = {}) {
    if (!deviceId || typeof deviceId !== 'string') {
      const err = new Error('deviceId is required');
      err.code = 'INVALID_DEVICE_ID';
      throw err;
    }
    if (RESERVED_DEVICE_IDS.has(deviceId.toLowerCase())) {
      const err = new Error(`Device ID '${deviceId}' is reserved for internal Gateway use`);
      err.code = 'RESERVED_DEVICE_ID';
      throw err;
    }
    try {
      validateDeviceId(deviceId, 'deviceId');
    } catch (e) {
      const err = new Error(e.message);
      err.code = 'INVALID_DEVICE_ID';
      throw err;
    }
    if (!publicKey || typeof publicKey !== 'string') {
      const err = new Error('publicKey is required');
      err.code = 'INVALID_PUBLIC_KEY';
      throw err;
    }
    try {
      extractRawPublicKey(publicKey, 'ed25519');
    } catch (e) {
      const err = new Error(`Invalid Ed25519 public key: ${e.message}`);
      err.code = 'INVALID_PUBLIC_KEY';
      throw err;
    }

    const now = new Date().toISOString();
    const existing = this.devices.get(deviceId);
    if (existing && existing.publicKey !== publicKey) {
      const err = new Error(`Public key conflict for already-registered device '${deviceId}'. Authenticated administrative revocation is required before re-registration.`);
      err.code = 'PUBLIC_KEY_CONFLICT';
      throw err;
    }
    const record = {
      deviceId,
      publicKey,
      metadata: { ...(existing ? existing.metadata : {}), ...metadata },
      registeredAt: existing ? existing.registeredAt : now,
      lastSeen: now,
    };

    this.devices.set(deviceId, record);
    this._save();
    return record;
  }

  getDevice(deviceId) {
    return this.devices.get(deviceId) || null;
  }

  getPublicKey(deviceId) {
    const device = this.devices.get(deviceId);
    return device ? device.publicKey : null;
  }

  hasDevice(deviceId) {
    return this.devices.has(deviceId);
  }

  updateLastSeen(deviceId) {
    const device = this.devices.get(deviceId);
    if (!device) {
      return false;
    }
    device.lastSeen = new Date().toISOString();
    this._save();
    return true;
  }

  clearRegistration(deviceId) {
    const existed = this.devices.delete(deviceId);
    if (existed) {
      this._save();
    }
    return existed;
  }

  removeDevice(deviceId) {
    return this.clearRegistration(deviceId);
  }

  listDevices() {
    return Array.from(this.devices.values());
  }
}

module.exports = {
  DeviceRegistry,
  DEFAULT_REGISTRY_PATH,
};
