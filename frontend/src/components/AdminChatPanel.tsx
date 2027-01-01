import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  answerQuery,
  formatChatbotAnswer,
  isConfirmationReply,
  type ChatbotAction,
} from '../chatbot';
import {
  isMockMode,
  rotateKeys,
  rotateSessionKey,
  sendChatQuery,
  unblockIp,
} from '../services/api';
import { useDashboardStore } from '../store/dashboardStore';

interface ChatMessage {
  id: number;
  role: 'user' | 'assistant';
  text: string;
}

const buttonClass = 'border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-sm text-cyan-100 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50';

export default function AdminChatPanel() {
  const [expanded, setExpanded] = useState(false);
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [pendingAction, setPendingAction] = useState<ChatbotAction | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const nextId = useRef(0);
  const conversation = useRef<HTMLDivElement | null>(null);
  const snapshot = useDashboardStore((state) => state.snapshot);
  const blocklist = useDashboardStore((state) => state.blocklist);
  const logs = useDashboardStore((state) => state.logs);
  const dataMode = useDashboardStore((state) => state.dataMode);
  const offline = useDashboardStore((state) => state.offline);
  const chatbotLoading = useDashboardStore((state) => state.chatbotLoading);
  const chatbotError = useDashboardStore((state) => state.chatbotError);
  const fetchChatbotData = useDashboardStore((state) => state.fetchChatbotData);

  useEffect(() => {
    void fetchChatbotData();
  }, [fetchChatbotData]);

  useEffect(() => {
    if (conversation.current) {
      conversation.current.scrollTop = conversation.current.scrollHeight;
    }
  }, [messages]);

  function appendMessage(role: ChatMessage['role'], text: string): void {
    nextId.current += 1;
    const message = { id: nextId.current, role, text };
    setMessages((current) => [...current, message]);
  }

  async function runConfirmedAction(action: ChatbotAction): Promise<void> {
    setActionBusy(true);
    try {
      const result = action.type === 'unblock'
        ? await unblockIp(action.ip)
        : action.sessionId
          ? await rotateSessionKey(action.sessionId)
          : await rotateKeys();
      const text = result.offline
        ? 'Gateway unavailable; no live action was performed.'
        : result.payload.message;
      appendMessage('assistant', formatChatbotAnswer(text, result.source));
    } catch {
      appendMessage(
        'assistant',
        formatChatbotAnswer('The confirmed action could not be completed. Check the admin terminal for details.', dataMode),
      );
    } finally {
      setActionBusy(false);
    }
  }

  async function submitQuery(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const query = input.trim();
    if (!query || actionBusy || chatbotLoading) return;
    setInput('');
    appendMessage('user', query);

    if (pendingAction) {
      const confirmation = isConfirmationReply(query);
      const action = pendingAction;
      setPendingAction(null);
      if (confirmation === 'confirm') {
        await runConfirmedAction(action);
      } else if (confirmation === 'cancel') {
        appendMessage('assistant', formatChatbotAnswer('No action taken.', dataMode));
      } else {
        appendMessage(
          'assistant',
          formatChatbotAnswer('No action taken; submit the request again if you still want to proceed.', dataMode),
        );
      }
      return;
    }

    const answer = answerQuery(query, {
      snapshot,
      blocklist,
      logs,
      dataMode,
      offline,
    });
    if (answer.action) {
      appendMessage('assistant', formatChatbotAnswer(answer.text, dataMode, 'local'));
      setPendingAction(answer.action);
      return;
    }

    if (isMockMode || dataMode !== 'live' || offline) {
      appendMessage('assistant', formatChatbotAnswer(answer.text, dataMode, 'local'));
      return;
    }

    setActionBusy(true);
    try {
      const result = await sendChatQuery({ query });
      if (result.source === 'live' && !result.offline) {
        appendMessage('assistant', formatChatbotAnswer(result.payload.data.text, 'live', 'gateway'));
      } else {
        const mode = result.source === 'mock' ? 'mock' : dataMode;
        const fallbackText = result.offline
          ? `${answer.text} (gateway chatbot unavailable; local fallback)`
          : answer.text;
        appendMessage('assistant', formatChatbotAnswer(fallbackText, mode, 'local'));
      }
    } catch {
      appendMessage(
        'assistant',
        formatChatbotAnswer(`${answer.text} (gateway chatbot unavailable; local fallback)`, dataMode, 'local'),
      );
    } finally {
      setActionBusy(false);
    }
  }

  return (
    <section className="border border-slate-800 bg-slate-900/80">
      <button
        aria-controls="admin-chatbot-panel"
        aria-expanded={expanded}
        className="flex w-full items-center justify-between px-5 py-4 text-left hover:bg-slate-800/60"
        onClick={() => setExpanded((current) => !current)}
        type="button"
      >
        <span>
          <span className="block text-sm font-semibold text-slate-100">Admin chatbot</span>
          <span className="mt-1 block text-xs text-slate-400">Rule-based assistant · actions require confirmation</span>
        </span>
        <span aria-hidden="true" className="text-cyan-200">{expanded ? '−' : '+'}</span>
      </button>
      {expanded ? (
        <div className="space-y-3 border-t border-slate-800 p-4" id="admin-chatbot-panel">
          {chatbotError ? (
            <div className="flex items-center justify-between gap-3 text-sm text-amber-200" role="alert">
              <span>Unable to load current chatbot data. Please retry.</span>
              <button
                className={buttonClass}
                disabled={chatbotLoading}
                onClick={() => void fetchChatbotData()}
                type="button"
              >
                Retry
              </button>
            </div>
          ) : null}
          {offline ? (
            <p className="text-xs text-amber-200" role="status">Gateway offline · chatbot answers use MOCK data.</p>
          ) : dataMode === 'mock' ? (
            <p className="text-xs text-amber-200" role="status">MOCK data</p>
          ) : null}
          <div
            aria-label="Chat messages"
            className="max-h-72 min-h-24 space-y-3 overflow-y-auto border border-slate-800 bg-slate-950/70 p-3"
            ref={conversation}
            role="log"
          >
            {messages.length === 0 ? (
              <p className="text-sm text-slate-400">Ask about threats, sessions, devices, blocklist, actions, logs, or system health.</p>
            ) : messages.map((message) => (
              <div
                className={message.role === 'user' ? 'ml-8 text-right' : 'mr-8 text-left'}
                key={message.id}
              >
                <p className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">
                  {message.role === 'user' ? 'You' : 'Kairos'}
                </p>
                <p className={`inline-block whitespace-pre-wrap border px-3 py-2 text-sm ${
                  message.role === 'user'
                    ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-100'
                    : 'border-slate-700 bg-slate-900 text-slate-200'
                }`}>
                  {message.text}
                </p>
              </div>
            ))}
          </div>
          {chatbotLoading ? (
            <p className="text-xs text-slate-400" role="status">Loading current gateway data…</p>
          ) : null}
          <form className="flex gap-2" onSubmit={(event) => void submitQuery(event)}>
            <label className="sr-only" htmlFor="admin-chatbot-query">Type your question</label>
            <input
              autoComplete="off"
              className="min-w-0 flex-1 border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500"
              disabled={chatbotLoading || actionBusy || Boolean(chatbotError)}
              id="admin-chatbot-query"
              onChange={(event) => setInput(event.target.value)}
              placeholder={pendingAction ? 'Reply CONFIRM or CANCEL…' : 'Type your question…'}
              type="text"
              value={input}
            />
            <button className={buttonClass} disabled={chatbotLoading || actionBusy || Boolean(chatbotError) || !input.trim()} type="submit">
              {actionBusy ? 'Working…' : 'Send'}
            </button>
          </form>
        </div>
      ) : null}
    </section>
  );
}
