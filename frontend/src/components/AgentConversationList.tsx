import { useSyncExternalStore } from 'react';
import { Archive, Check, Hourglass, LoaderCircle, MessageCircle, Square, Trash2, TriangleAlert, X } from 'lucide-react';
import {
    MAIN_CONVERSATION, clearAgentQueue, clearFinishedConversations, conversationStatus, deleteAgentConversation,
    getAgentConversations, getAgentQueuePaused, removeAgentTask, stopAgentTask, subscribeAgentQueue, type AgentConversation,
    type AgentConversationStatus,
} from '../handlers/agentQueue';
import useAgentQueue from '../hooks/useAgentQueue';
import { agentErrorMessage } from '../handlers/agent';
import { agentIconButtonClass, agentLinkButtonClass, agentWarningClass } from '../helpers/agentStyles';

const rowClass = (current: boolean) => `flex min-w-0 flex-1 items-start gap-3 rounded-[10px] px-3 py-2.5 text-left transition-colors hover:bg-white/[0.05] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light ${current ? 'bg-white/[0.07]' : ''}`;

const sectionTitles: Record<AgentConversationStatus, string> = { failed: 'Needs attention', running: 'Running', queued: 'Waiting', idle: 'Finished' };
const order: AgentConversationStatus[] = ['failed', 'running', 'queued', 'idle'];

const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? '' : 's'}`;
const relativeTime = (time: number) => {
    const minutes = Math.round((Date.now() - time) / 60000);
    return minutes < 1 ? 'just now' : minutes < 60 ? `${minutes} min ago` : `${Math.round(minutes / 60)} h ago`;
};

type Props = {
    activeConversationId: string;
    onOpen: (conversationId: string) => void;
    onError?: (message: string) => void;
};

/** Every conversation of the agent chat, like a chat history: the main one, then each AI action by status. */
export default function AgentConversationList({ activeConversationId, onOpen, onError }: Readonly<Props>) {
    const queue = useAgentQueue();
    const conversations = useSyncExternalStore(subscribeAgentQueue, getAgentConversations);
    const queuePaused = useSyncExternalStore(subscribeAgentQueue, getAgentQueuePaused);
    const main = conversations[MAIN_CONVERSATION];
    const actions = Object.values(conversations).filter(item => item.id !== MAIN_CONVERSATION);
    const statusOf = (item: AgentConversation) => conversationStatus(queue, item.id);
    const waitingPosition = (item: AgentConversation) =>
        queue.find(task => task.conversationId === item.id && task.status === 'queued')?.position ?? 0;
    const sourceOf = (item: AgentConversation) => queue.find(task => task.conversationId === item.id)?.source;
    const failed = queue.some(task => task.status === 'failed');
    const mutate = (change: () => Promise<void>) => {
        change().catch(reason => onError?.(agentErrorMessage(reason)));
    };
    const running = queue.filter(task => task.status === 'running').length;
    const waiting = queue.filter(task => task.status === 'queued').length;
    const finished = actions.filter(item => statusOf(item) === 'idle');

    const statusLine = (item: AgentConversation, status: AgentConversationStatus) => [
        sourceOf(item),
        status === 'failed' ? 'failed' : status === 'running' ? 'running' : status === 'queued' ? `waiting · #${waitingPosition(item)}`
            : item.archived ? 'archived' : plural(Math.floor(item.messageCount / 2), 'request'),
    ].filter(Boolean).join(' · ');

    const icon = (item: AgentConversation, status: AgentConversationStatus) => status === 'failed'
        ? <TriangleAlert aria-hidden="true" size={16} className="text-amber-400" />
        : status === 'running' ? <LoaderCircle aria-hidden="true" size={16} className="animate-spin text-sfl-light" />
        : status === 'queued' ? <Hourglass aria-hidden="true" size={16} className="text-neutral-400" />
        : item.archived ? <Archive aria-hidden="true" size={16} className="text-neutral-400" />
        : <Check aria-hidden="true" size={16} className="text-green-400" />;

    const row = (item: AgentConversation) => {
        const status = statusOf(item);
        const current = item.id === activeConversationId;
        return <li key={item.id} className="group flex items-center gap-1">
            <button type="button" onClick={() => onOpen(item.id)} aria-current={current ? 'true' : undefined}
                aria-label={`Open conversation ${item.title}`}
                className={rowClass(current)}>
                <span className="mt-0.5 flex w-4 shrink-0 justify-center">{icon(item, status)}</span>
                <span className="min-w-0 flex-1">
                    <span className="block truncate text-[14px] font-medium text-neutral-50" title={item.title}>{item.title}</span>
                    <span className="block truncate text-[12px] text-neutral-400">{statusLine(item, status)}</span>
                </span>
                <span className="shrink-0 pt-0.5 text-[12px] text-neutral-400">{relativeTime(item.lastUsed)}</span>
            </button>
            {(status === 'queued' || status === 'failed') && <button type="button" title="Remove from queue" aria-label={`Remove ${item.title} from queue`}
                onClick={() => mutate(async () => {
                    for (const task of queue.filter(task => task.conversationId === item.id && task.status !== 'running')) await removeAgentTask(task.id);
                })}
                className={`${agentIconButtonClass} text-neutral-400 hover:!text-red-300`}><X aria-hidden="true" size={16} /></button>}
            {status === 'running' && <button type="button" title="Stop" aria-label={`Stop ${item.title}`}
                onClick={() => mutate(async () => {
                    const running = queue.find(task => task.conversationId === item.id && task.status === 'running');
                    if (running) await stopAgentTask(running.id);
                })}
                className={`${agentIconButtonClass} text-neutral-400 hover:!text-red-300`}><Square aria-hidden="true" size={12} fill="currentColor" /></button>}
            {status === 'idle' && <button type="button" title="Delete conversation" aria-label={`Delete conversation ${item.title}`} onClick={() => mutate(() => deleteAgentConversation(item.id))}
                className={`${agentIconButtonClass} text-neutral-400 hover:!text-red-300`}><Trash2 aria-hidden="true" size={15} /></button>}
        </li>;
    };

    return <nav aria-label="Conversations" className="flex min-h-0 flex-1 flex-col">
        <div className="flex shrink-0 items-center justify-between gap-3 px-5 pb-2 pt-4 text-[13px] text-neutral-400">
            <p>{running} running · {waiting} waiting</p>
            {queue.some(task => task.status !== 'running') && <button type="button" onClick={() => mutate(clearAgentQueue)} className={`${agentLinkButtonClass} shrink-0`}>Clear waiting</button>}
        </div>
        {(queuePaused || failed) && <p role="status" className={`${agentWarningClass} mx-4 mb-2 flex items-start gap-2 px-3 py-2.5 text-[13px] leading-5`}>
            <TriangleAlert aria-hidden="true" size={16} className="mt-0.5 shrink-0 text-amber-400" />{queuePaused ? `AI queue paused: ${queuePaused.reason}` : 'A request failed. Open its conversation to retry or remove it.'}</p>}
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-2 pb-4 pt-1">
            <ul aria-label="Main conversation">
                <li><button type="button" onClick={() => onOpen(MAIN_CONVERSATION)} aria-current={activeConversationId === MAIN_CONVERSATION ? 'true' : undefined}
                    aria-label="Open main conversation"
                    className={`${rowClass(activeConversationId === MAIN_CONVERSATION)} w-full`}>
                    <span className="mt-0.5 flex w-4 shrink-0 justify-center"><MessageCircle aria-hidden="true" size={16} className="text-sfl-light" /></span>
                    <span className="min-w-0 flex-1">
                        <span className="block text-[14px] font-medium text-neutral-50">Main conversation</span>
                        <span className="block truncate text-[12px] text-neutral-400">{main.messageCount ? plural(Math.floor(main.messageCount / 2), 'message') : 'Ask about the current view'}{conversationStatus(queue, MAIN_CONVERSATION) !== 'idle' && ` · ${conversationStatus(queue, MAIN_CONVERSATION) === 'queued' ? 'waiting' : conversationStatus(queue, MAIN_CONVERSATION)}`}</span>
                    </span>
                </button></li>
            </ul>
            {!actions.length && <p className="px-3 text-[13px] leading-5 text-neutral-400">Assess with AI and Review with AI start their own conversations here.</p>}
            {order.map(status => {
                const items = actions.filter(item => statusOf(item) === status)
                    .sort((a, b) => status === 'queued' ? waitingPosition(a) - waitingPosition(b) : b.lastUsed - a.lastUsed);
                return items.length > 0 && <section key={status} aria-label={sectionTitles[status]}>
                    <div className="flex items-center justify-between px-3 pb-1 text-[11px] font-semibold uppercase tracking-[.07em] text-neutral-400">
                        <h3>{sectionTitles[status]} <span className="tabular-nums">({items.length})</span></h3>
                        {status === 'idle' && finished.length > 0 && <button type="button" onClick={() => mutate(clearFinishedConversations)} className={`${agentLinkButtonClass} normal-case tracking-normal`}>Delete all</button>}
                    </div>
                    <ul>{items.map(row)}</ul>
                </section>;
            })}
        </div>
    </nav>;
}
