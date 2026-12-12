import { describe, expect, it } from 'vitest';
import {
  LOW_FPS_DURATION_MS,
  LOW_FPS_THRESHOLD,
  updateLowFpsState,
} from './topologyGraph';

describe('topology performance fallback', () => {
  it('switches to 2D only after fps remains below 20 for three seconds', () => {
    const initial = updateLowFpsState(null, LOW_FPS_THRESHOLD - 1, 1000);
    expect(initial).toEqual({ lowFpsSince: 1000, shouldFallback: false });

    const beforeThreshold = updateLowFpsState(
      initial.lowFpsSince,
      LOW_FPS_THRESHOLD - 1,
      1000 + LOW_FPS_DURATION_MS - 1,
    );
    expect(beforeThreshold.shouldFallback).toBe(false);

    const atThreshold = updateLowFpsState(
      initial.lowFpsSince,
      LOW_FPS_THRESHOLD - 1,
      1000 + LOW_FPS_DURATION_MS,
    );
    expect(atThreshold.shouldFallback).toBe(true);
  });

  it('resets the low-fps timer as soon as the frame rate recovers', () => {
    expect(updateLowFpsState(1000, LOW_FPS_THRESHOLD, 5000)).toEqual({
      lowFpsSince: null,
      shouldFallback: false,
    });
  });
});
