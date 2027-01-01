import { useEffect, useRef } from 'react';

interface Point {
  x: number;
  y: number;
}

interface ClickRing extends Point {
  startedAt: number;
}

const GRID_GAP = 42;
const INFLUENCE_RADIUS = 140;
const CLICK_RING_DURATION = 900;

function isTouchDevice(): boolean {
  return 'ontouchstart' in window
    || navigator.maxTouchPoints > 0
    || window.matchMedia('(pointer: coarse)').matches;
}

export default function DashboardEffects() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const cursorRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const cursor = cursorRef.current;
    const dashboard = canvas?.closest<HTMLElement>('.kairos-dashboard');
    if (!canvas || !cursor || !dashboard || typeof window.matchMedia !== 'function') {
      return undefined;
    }

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const coarsePointer = window.matchMedia('(pointer: coarse)');
    let stopEffects: (() => void) | null = null;

    const startEffects = () => {
      if (reducedMotion.matches || isTouchDevice() || coarsePointer.matches || stopEffects) return;
      const context = canvas.getContext('2d');
      if (!context) return;

      let width = 0;
      let height = 0;
      let pixelRatio = 1;
      let animationFrame: number | null = null;
      let target: Point = { x: 0, y: 0 };
      let position: Point = { x: 0, y: 0 };
      let previous: Point = { x: 0, y: 0 };
      let hasPointer = false;
      let clickRing: ClickRing | null = null;
      let grid: Point[] = [];

      const resize = () => {
        width = window.innerWidth;
        height = window.innerHeight;
        pixelRatio = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.round(width * pixelRatio);
        canvas.height = Math.round(height * pixelRatio);
        grid = [];
        for (let y = GRID_GAP / 2; y < height; y += GRID_GAP) {
          for (let x = GRID_GAP / 2; x < width; x += GRID_GAP) grid.push({ x, y });
        }
        context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
      };

      const onPointerMove = (event: PointerEvent) => {
        if (event.pointerType === 'touch') return;
        target = { x: event.clientX, y: event.clientY };
        hasPointer = true;
        dashboard.classList.add('dashboard-effects-cursor-ready');
        const element = event.target instanceof Element ? event.target : null;
        cursor.classList.toggle(
          'is-targeting',
          Boolean(element?.closest('a, button, [role="button"], [tabindex], input, select, textarea, label')),
        );
      };

      const onPointerDown = (event: PointerEvent) => {
        if (event.pointerType === 'touch') return;
        target = { x: event.clientX, y: event.clientY };
        position = { ...target };
        hasPointer = true;
        dashboard.classList.add('dashboard-effects-cursor-ready');
        clickRing = { ...target, startedAt: performance.now() };
      };

      const onPointerOut = (event: PointerEvent) => {
        if (event.relatedTarget === null) {
          hasPointer = false;
          cursor.classList.remove('is-targeting');
          dashboard.classList.remove('dashboard-effects-cursor-ready');
        }
      };

      const draw = (timestamp: number) => {
        animationFrame = null;
        position.x += (target.x - position.x) * 0.2;
        position.y += (target.y - position.y) * 0.2;
        const movementX = position.x - previous.x;
        const movementY = position.y - previous.y;
        previous = { ...position };

        cursor.style.transform = `translate3d(${target.x}px, ${target.y}px, 0)`;
        cursor.style.opacity = hasPointer ? '1' : '0';
        const drone = cursor.querySelector<SVGSVGElement>('svg');
        if (drone) {
          const trailX = Math.max(-4, Math.min(4, position.x - target.x));
          const trailY = Math.max(-4, Math.min(4, position.y - target.y));
          const angle = Math.atan2(movementY, movementX) * (180 / Math.PI) + 90;
          const tilt = Math.max(-3, Math.min(3, movementY * 0.1));
          drone.style.transform = `translate(-50%, -50%) translate(${-trailX}px, ${-trailY}px) rotate(${angle}deg) skewX(${tilt}deg)`;
        }

        context.clearRect(0, 0, width, height);
        for (const point of grid) {
          const dx = point.x - position.x;
          const dy = point.y - position.y;
          const distance = Math.sqrt(dx * dx + dy * dy);
          const influence = hasPointer ? Math.max(0, 1 - distance / INFLUENCE_RADIUS) ** 2 : 0;
          const offset = influence * 7;
          const offsetX = distance > 0 ? (dx / distance) * offset : 0;
          const offsetY = distance > 0 ? (dy / distance) * offset : 0;
          context.beginPath();
          context.arc(point.x + offsetX, point.y + offsetY, 1.4, 0, Math.PI * 2);
          context.fillStyle = influence > 0
            ? `rgba(31, 79, 216, ${0.18 + influence * 0.42})`
            : 'rgba(20, 35, 47, 0.24)';
          context.fill();
        }

        if (clickRing) {
          const progress = Math.min((timestamp - clickRing.startedAt) / CLICK_RING_DURATION, 1);
          context.beginPath();
          context.arc(clickRing.x, clickRing.y, 4 + progress * 48, 0, Math.PI * 2);
          context.strokeStyle = `rgba(31, 79, 216, ${(1 - progress) * 0.34})`;
          context.lineWidth = 1.5;
          context.stroke();
          if (progress === 1) clickRing = null;
        }

        if (!document.hidden) animationFrame = requestAnimationFrame(draw);
      };

      const scheduleFrame = () => {
        if (animationFrame === null && !document.hidden) {
          animationFrame = requestAnimationFrame(draw);
        }
      };

      const onVisibilityChange = () => {
        if (document.hidden) {
          dashboard.classList.add('dashboard-effects-paused');
          if (animationFrame !== null) cancelAnimationFrame(animationFrame);
          animationFrame = null;
          cursor.style.opacity = '0';
        } else {
          dashboard.classList.remove('dashboard-effects-paused');
          scheduleFrame();
        }
      };

      resize();
      dashboard.classList.add('dashboard-effects-enabled');
      window.addEventListener('resize', resize);
      window.addEventListener('pointermove', onPointerMove, { passive: true });
      window.addEventListener('pointerdown', onPointerDown, { passive: true });
      window.addEventListener('pointerout', onPointerOut);
      document.addEventListener('visibilitychange', onVisibilityChange);
      scheduleFrame();

      stopEffects = () => {
        if (animationFrame !== null) cancelAnimationFrame(animationFrame);
        window.removeEventListener('resize', resize);
        window.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('pointerdown', onPointerDown);
        window.removeEventListener('pointerout', onPointerOut);
        document.removeEventListener('visibilitychange', onVisibilityChange);
        dashboard.classList.remove(
          'dashboard-effects-enabled',
          'dashboard-effects-paused',
          'dashboard-effects-cursor-ready',
        );
        stopEffects = null;
      };
    };

    const updateEffects = () => {
      if (reducedMotion.matches || isTouchDevice() || coarsePointer.matches) {
        stopEffects?.();
        return;
      }
      startEffects();
    };

    reducedMotion.addEventListener('change', updateEffects);
    coarsePointer.addEventListener('change', updateEffects);
    updateEffects();

    return () => {
      reducedMotion.removeEventListener('change', updateEffects);
      coarsePointer.removeEventListener('change', updateEffects);
      stopEffects?.();
    };
  }, []);

  return (
    <>
      <canvas ref={canvasRef} className="dashboard-airspace-canvas" aria-hidden="true" />
      <div ref={cursorRef} className="dashboard-drone-cursor" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="40" height="40" fill="none">
          <path d="M9 9 23 23M23 9 9 23" stroke="#14232F" strokeWidth="2.4" strokeLinecap="round" />
          <g className="drone-rotor">
            <circle cx="7" cy="7" r="4.3" fill="#fff" stroke="#14232F" strokeWidth="1.7" />
            <path d="M4.5 7h5M7 4.5v5" stroke="#14232F" strokeWidth="1" strokeLinecap="round" />
          </g>
          <g className="drone-rotor">
            <circle cx="25" cy="7" r="4.3" fill="#fff" stroke="#14232F" strokeWidth="1.7" />
            <path d="M22.5 7h5M25 4.5v5" stroke="#14232F" strokeWidth="1" strokeLinecap="round" />
          </g>
          <g className="drone-rotor">
            <circle cx="7" cy="25" r="4.3" fill="#fff" stroke="#14232F" strokeWidth="1.7" />
            <path d="M4.5 25h5M7 22.5v5" stroke="#14232F" strokeWidth="1" strokeLinecap="round" />
          </g>
          <g className="drone-rotor">
            <circle cx="25" cy="25" r="4.3" fill="#fff" stroke="#14232F" strokeWidth="1.7" />
            <path d="M22.5 25h5M25 22.5v5" stroke="#14232F" strokeWidth="1" strokeLinecap="round" />
          </g>
          <path d="M16 10l2 3h-4z" fill="#14232F" />
          <path d="M13 13h6v6h-6z" fill="#14232F" />
        </svg>
        <span className="drone-click-point" />
      </div>
    </>
  );
}
