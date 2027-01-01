import { AnimatePresence, motion } from 'framer-motion';
import type { EventFeedProps, ThreatLevel } from '../types';
import Panel from './ui/Panel';

const healthColors: Record<ThreatLevel, string> = {
  green: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25',
  yellow: 'bg-amber-500/15 text-amber-300 border-amber-500/25',
  orange: 'bg-orange-500/15 text-orange-300 border-orange-500/25',
  red: 'bg-rose-500/15 text-rose-300 border-rose-500/25',
};

interface EventFeedComponentProps extends EventFeedProps {
  mock: boolean;
}

export default function EventFeed({ events, mock }: EventFeedComponentProps) {
  return (
    <Panel title={mock ? 'Event feed (mock)' : 'Live event feed'} subtitle="Latest detections and response actions">
      <div className="space-y-3">
        <AnimatePresence initial={false}>
          {events.map((event) => (
            <motion.div
              key={event.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              className="rounded-2xl border border-slate-800 bg-slate-900/80 p-3"
            >
              <div className="mb-2 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${healthColors[event.level]}`}>
                    {event.level.charAt(0).toUpperCase()}{event.level.slice(1)}
                  </span>
                  <span className="text-sm font-medium text-slate-100">{event.type}</span>
                </div>
                <span className="text-[11px] text-slate-400">{new Date(event.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
              </div>
              <p className="text-sm text-slate-300">{event.description}</p>
              <div className="mt-3 flex flex-wrap gap-3 text-[11px] text-slate-400">
                <span>src: {event.source}</span>
                <span>dst: {event.target}</span>
                <span>score: {event.score.toFixed(2)}</span>
                {event.confidence === undefined ? null : <span>confidence: {event.confidence.toFixed(2)}</span>}
              </div>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </Panel>
  );
}
