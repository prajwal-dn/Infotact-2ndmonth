import { useEffect, useRef } from 'react';

const GRID_SIZE = 34;
const SAMPLE_STEP = 10;
const BEND_RADIUS = 210;
const BEND_STRENGTH = 36;

export function InteractiveGrid() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const target = { x: -1000, y: -1000, active: 0 };
    const current = { x: -1000, y: -1000, active: 0 };
    let rafId = 0;

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw();
    };

    const displace = (x: number, y: number): [number, number] => {
      if (current.active <= 0.002 || prefersReduced) {
        return [x, y];
      }
      const dx = x - current.x;
      const dy = y - current.y;
      const dist = Math.hypot(dx, dy);
      if (dist >= BEND_RADIUS || dist < 0.001) {
        return [x, y];
      }
      const t = 1 - dist / BEND_RADIUS;
      const falloff = t * t * (3 - 2 * t);
      const push = falloff * BEND_STRENGTH * current.active;
      return [x + (dx / dist) * push, y + (dy / dist) * push];
    };

    const traceGrid = () => {
      ctx.beginPath();
      for (let gx = 0; gx <= width + GRID_SIZE; gx += GRID_SIZE) {
        for (let gy = 0; gy <= height + SAMPLE_STEP; gy += SAMPLE_STEP) {
          const [px, py] = displace(gx, gy);
          if (gy === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
      }
      for (let gy = 0; gy <= height + GRID_SIZE; gy += GRID_SIZE) {
        for (let gx = 0; gx <= width + SAMPLE_STEP; gx += SAMPLE_STEP) {
          const [px, py] = displace(gx, gy);
          if (gx === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
      }
    };

    const draw = () => {
      ctx.clearRect(0, 0, width, height);
      traceGrid();

      ctx.lineWidth = 1;
      ctx.strokeStyle = 'rgba(43, 38, 68, 0.1)';
      ctx.stroke();

      // Highlight the bent lines around the cursor with full-opacity radial stroke
      if (current.active > 0.01 && !prefersReduced) {
        const grad = ctx.createRadialGradient(
          current.x,
          current.y,
          0,
          current.x,
          current.y,
          BEND_RADIUS,
        );
        grad.addColorStop(0, `rgba(165, 138, 90, ${0.62 * current.active})`);
        grad.addColorStop(0.6, `rgba(165, 138, 90, ${0.28 * current.active})`);
        grad.addColorStop(1, 'rgba(165, 138, 90, 0)');

        ctx.lineWidth = 1.35;
        ctx.strokeStyle = grad;
        ctx.stroke();
      }
    };

    const tick = () => {
      current.x += (target.x - current.x) * 0.2;
      current.y += (target.y - current.y) * 0.2;
      current.active += (target.active - current.active) * 0.16;

      draw();

      const settled =
        Math.abs(target.x - current.x) < 0.2 &&
        Math.abs(target.y - current.y) < 0.2 &&
        Math.abs(target.active - current.active) < 0.005;

      if (!settled) {
        rafId = window.requestAnimationFrame(tick);
      } else {
        current.x = target.x;
        current.y = target.y;
        current.active = target.active;
        draw();
        rafId = 0;
      }
    };

    const scheduleTick = () => {
      if (!rafId && !prefersReduced) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const handlePointerMove = (event: PointerEvent) => {
      if (event.pointerType === 'touch') return;
      if (current.active < 0.01) {
        current.x = event.clientX;
        current.y = event.clientY;
      }
      target.x = event.clientX;
      target.y = event.clientY;
      target.active = 1;
      scheduleTick();
    };

    const handlePointerLeave = () => {
      target.active = 0;
      scheduleTick();
    };

    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('blur', handlePointerLeave);

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('blur', handlePointerLeave);
    };
  }, []);

  return <canvas ref={canvasRef} className="interactive-grid-canvas" aria-hidden="true" />;
}
