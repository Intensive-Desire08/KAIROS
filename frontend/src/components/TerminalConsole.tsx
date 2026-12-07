import { useEffect, useRef } from 'react';
import { Terminal } from 'xterm';
import type { TerminalConsoleProps } from '../types';
import Panel from './ui/Panel';

export default function TerminalConsole(_props: TerminalConsoleProps = {}) {
  const terminalRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const terminal = new Terminal({
      cursorBlink: true,
      rows: 14,
      cols: 90,
      theme: {
        foreground: '#e2e8f0',
        background: '#020817',
        cursor: '#38bdf8',
        brightGreen: '#34d399',
      },
    });

    if (terminalRef.current) {
      terminal.open(terminalRef.current);
      terminal.write('kairo$ gateway status --live\r\n');
      terminal.write('gateway: online\r\n');
      terminal.write('ml-model: healthy\r\n');
      terminal.write('entropy-pool: 18.4KB available\r\n');
      terminal.write('dtre: evaluating policy queue\r\n');
    }

    return () => terminal.dispose();
  }, []);

  return (
    <Panel title="Admin terminal" subtitle="Gateway command shell">
      <div ref={terminalRef} className="h-[290px] overflow-hidden rounded-2xl border border-slate-800 bg-slate-950" />
    </Panel>
  );
}
