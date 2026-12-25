'use strict';

const fs = require('fs');
const path = require('path');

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
      throw new Error('deviceId is required');
    }
    if (!publicKey || typeof publicKey !== 'string') {
      throw new Error('publicKey is required');
    }

    const now = new Date().toISOString();
    const existing = this.devices.get(deviceId);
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
