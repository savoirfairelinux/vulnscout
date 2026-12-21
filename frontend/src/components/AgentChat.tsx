import { useEffect, useId, useRef, useState, useSyncExternalStore, type FormEvent, type KeyboardEvent } from 'react';
import { ArrowDown, ArrowRight, ArrowUp, Check, ChevronDown, ChevronLeft, ChevronUp, Copy, ExternalLink, Hourglass, LoaderCircle, MapPin, Plug, Plus, RefreshCw, Square, TriangleAlert, X } from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { AGENT_MESSAGE_MAX_LENGTH, type AgentContext } from '../types/agent';
import { providerIcons } from '../assets/providers';
import { agentRequest as request, agentErrorMessage as errorMessage } from '../handlers/agent';
import {
    AGENT_CHAT_SOURCE, MAIN_CONVERSATION, clearAgentChatFocus, enqueueAgentActions, findAgentTask, getActiveConversationId,
    getAgentChatRequest, getAgentConnectionRevision, getAgentConversation, getAgentQueue, getAgentQueuePaused, openAgentChat, removeAgentTask, resetAgentConversation,
    retryAgentTask, setActiveConversation, stopAgentTask, subscribeAgentQueue, type AgentTask,
} from '../handlers/agentQueue';
import AgentConversationList from './AgentConversationList';
import AgentCodeBlock from './AgentCodeBlock';
import { aiContextFormAction } from '../helpers/aiContextFormAction';
import { agentScopeEntries } from '../helpers/agentTaskScope';
import { ActivityLog, QueueFigure, SetupSteps } from './AgentParts';
import { choiceCardClass, dangerOutlineButtonClass, fieldLabelClass, inputClass, outlineButtonClass, primaryButtonClass } from '../helpers/overviewStyles';
import {
    agentChipButtonClass, agentErrorClass, agentIconButtonClass, agentLinkButtonClass, agentOutlineButtonClass, agentPanelBg, agentPrimaryButtonClass,
    agentSelectClass, agentUserBubbleClass, agentWarningClass,
} from '../helpers/agentStyles';
type ConnectionState = { authenticated: boolean; login: string | null; configured: boolean; token_connected: boolean; provider: string | null };
type ModelSelection = { model: string; context_tier: string; reasoning_effort: string | null };
type AgentState = ConnectionState & ModelSelection;
type DeviceCode = { user_code: string; verification_uri: string; interval: number };
type DevicePoll = { status: 'pending' | 'connected'; interval?: number | null; login?: string | null };
type ModelChoice = { id: string; name: string; context_tiers?: string[]; reasoning_efforts?: string[]; default_reasoning_effort?: string };
const pageLabels: Record<string, string> = { metrics: 'Overview', packages: 'SBOM', vulnerabilities: 'Vulnerabilities', scans: 'Scans', review: 'Review', exports: 'Export', settings: 'Settings', ai: 'AI context', unknown: 'Page not found' };
const CLIPBOARD_ERROR = 'Clipboard unavailable. Select the text to copy it manually.';
const skipDiscardKey = 'vulnscout.agent.skipDiscardConfirmation';
const taskAnchor = (taskId: string) => `agent-task-${taskId}`;
const assessPrompt = (id: string) => `Assess ${id} in the current scope. Retrieve its details with VulnScout MCP first.`;
const connectors = [
    { id: 'github', label: 'GitHub Copilot', description: 'Sign in through GitHub on another device.', icon: providerIcons.github },
    { id: 'openai', label: 'OpenAI', description: 'Use an OpenAI API key.', icon: providerIcons.openai },
    { id: 'azure', label: 'Microsoft Foundry', description: 'Connect an Azure endpoint.', icon: providerIcons.azure },
    { id: 'anthropic', label: 'Anthropic', description: 'Use an Anthropic API key.', icon: providerIcons.anthropic },
    { id: 'local', label: 'Local model', description: 'Connect an OpenAI-compatible server, such as Qwen on Ollama.', icon: providerIcons.local },
] as const;
type Connector = (typeof connectors)[number]['id'];

function AgentChat({ onClose, context, active = true }: Readonly<{ onClose: () => void; context: AgentContext; active?: boolean }>) {
    const [state, setState] = useState<ConnectionState | null>(null);
    const [error, setError] = useState('');
    const [draft, setDraft] = useState('');
    const [device, setDevice] = useState<DeviceCode | null>(null);
    const [showConnections, setShowConnections] = useState(false);
    const [setupStep, setSetupStep] = useState<1 | 2 | 3>(1);
    const [checkState, setCheckState] = useState<'idle' | 'checking' | 'success' | 'error'>('idle');
    const [providerChoice, setProviderChoice] = useState<Connector>('github');
    const [providerKey, setProviderKey] = useState('');
    const [providerUrl, setProviderUrl] = useState('');
    const [showEndpoint, setShowEndpoint] = useState(false);
    const [busy, setBusy] = useState(false);
    const [modelBusy, setModelBusy] = useState(false);
    const [models, setModels] = useState<ModelChoice[]>([]);
    const [selectedModel, setSelectedModel] = useState('auto');
    const [contextTier, setContextTier] = useState('default');
    const [reasoningEffort, setReasoningEffort] = useState<string | null>(null);
    const selectedChoice = models.find(model => model.id === selectedModel);
    const unavailableOptions = Boolean(selectedChoice && (
        contextTier !== 'default' && !selectedChoice.context_tiers?.includes(contextTier) ||
        reasoningEffort && !selectedChoice.reasoning_efforts?.includes(reasoningEffort)
    ));
    const [neverAsk, setNeverAsk] = useState(false);
    const [refresh, setRefresh] = useState(0);
    const activeId = useSyncExternalStore(subscribeAgentQueue, getActiveConversationId);
    const conversation = useSyncExternalStore(subscribeAgentQueue, () => getAgentConversation(activeId));
    const sharedQueue = useSyncExternalStore(subscribeAgentQueue, getAgentQueue);
    const chatRequest = useSyncExternalStore(subscribeAgentQueue, getAgentChatRequest);
    const paused = useSyncExternalStore(subscribeAgentQueue, getAgentQueuePaused);
    const connectionRevision = useSyncExternalStore(subscribeAgentQueue, getAgentConnectionRevision);
    const queueActive = sharedQueue.some(item => item.status === 'running') || (!paused && sharedQueue.some(item => item.status === 'queued'));
    const { pendingMessage, liveReply, activity, progress } = conversation;
    const inMain = conversation.id === MAIN_CONVERSATION;
    const scope = inMain ? context : conversation.context ?? context;
    const [view, setView] = useState<'chat' | 'conversations'>('chat');
    const [highlighted, setHighlighted] = useState<string>();
    const composerId = useId();
    const providerFormId = useId();
    const endpointId = useId();
    const discardTitleId = useId();
    const discardDescriptionId = useId();
    const [copied, setCopied] = useState<string | null>(null);
    const [awayFromBottom, setAwayFromBottom] = useState(false);
    const confirmation = useRef<HTMLDialogElement>(null);
    const seenConnectionRevision = useRef<number>();
    const conversationLog = useRef<HTMLDivElement>(null);
    const composer = useRef<HTMLTextAreaElement>(null);
    const followMessages = useRef(true);
    const sending = useRef(false);
    const draftRevision = useRef(0);
    const failedTask = sharedQueue.find(item => item.status === 'failed');
    const failedHere = sharedQueue.filter(item => item.status === 'failed' && item.conversationId === conversation.id);
    const failedElsewhere = sharedQueue.find(item => item.status === 'failed' && item.conversationId !== conversation.id);
    const queueRunning = sharedQueue.some(item => item.status === 'running');
    const mainBusy = sharedQueue.some(item => item.conversationId === MAIN_CONVERSATION && item.status === 'running');
    const waitingWhilePaused = paused && sharedQueue.some(item => item.status === 'queued');
    const ready = Boolean(state?.authenticated && state.configured && models.length && selectedModel && !showConnections);
    const showSetup = Boolean(state && (!state.authenticated || showConnections));
    const pageLabel = pageLabels[context.page] ?? context.page;
    const scopeLabel = scope.view?.openVulnerabilityId ?? (scope.view?.selectedVulnerabilityIds?.length === 1 ? scope.view.selectedVulnerabilityIds[0] : undefined)
        ?? scope.view?.selectedVariantName ?? scope.view?.selectedProjectName;
    const largeVulnerabilityView = context.page === 'vulnerabilities' && !context.view?.openVulnerabilityId &&
        (context.view?.visibleVulnerabilityIds?.length ?? context.view?.visibleCount ?? 0) > 100;
    const formAction = inMain ? aiContextFormAction(context) : null;
    const prompts = context.view?.openVulnerabilityId
        ? [{ label: 'Assess this vulnerability', message: assessPrompt(context.view.openVulnerabilityId) }, { label: 'Review existing assessments', message: 'Review the existing assessments for the open vulnerability in the current scope.' }]
        : [{ label: `Summarize ${pageLabel.toLowerCase()}`, message: `Summarize the current ${pageLabel.toLowerCase()} view and its project scope using VulnScout MCP.` }, { label: 'Prioritize next steps', message: 'Review the current scope and recommend the most important next steps. Do not make changes.' }];


    // The connection or model changed (in any tab, through the AI queue stream): reload them.
    useEffect(() => {
        if (connectionRevision === undefined) return;
        if (seenConnectionRevision.current !== undefined && seenConnectionRevision.current !== connectionRevision) {
            setRefresh(value => value + 1);
        }
        seenConnectionRevision.current = connectionRevision;
    }, [connectionRevision]);

    const connectionChangeBlocked = () => {
        if (!state?.authenticated || !getAgentQueue().some(item => item.status === 'running')) return false;
        setError('Wait for the running AI request to finish, or stop it, before changing the connection.');
        return true;
    };

    useEffect(() => {
        let active = true;
        request<AgentState>('').then(result => {
            if (active) {
                const { model, authenticated, login, configured, token_connected, provider } = result;
                setState({ authenticated, login, configured, token_connected, provider });
                setSelectedModel(model);
                setContextTier(result.context_tier ?? 'default');
                setReasoningEffort(result.reasoning_effort ?? null);
            }
        }).catch(reason => {
            if (active) setError(errorMessage(reason));
        });
        return () => { active = false; };
    }, [refresh]);

    useEffect(() => {
        if (!state?.authenticated) return;
        let active = true;
        request<{ models: ModelChoice[] }>('/models').then(result => {
            if (active) setModels(result.models);
        }).catch(reason => {
            if (active) setError(errorMessage(reason));
        });
        return () => { active = false; };
    }, [state?.authenticated, state?.token_connected, refresh]);

    useEffect(() => {
        if (active && followMessages.current && conversationLog.current) {
            conversationLog.current.scrollTop = conversationLog.current.scrollHeight;
        }
    }, [active, conversation.messages.length, pendingMessage, liveReply, activity]);

    useEffect(() => {
        if (!active || !composer.current) return;
        composer.current.style.height = 'auto';
        composer.current.style.height = `${Math.min(composer.current.scrollHeight, 160)}px`;
    }, [active, draft, ready]);

    useEffect(() => {
        if (!copied) return;
        const timer = window.setTimeout(() => setCopied(null), 2000);
        return () => window.clearTimeout(timer);
    }, [copied]);

    async function copy(text: string, key: string) {
        try {
            await navigator.clipboard.writeText(text);
            setCopied(key);
        } catch {
            setError(CLIPBOARD_ERROR);
        }
    }

    useEffect(() => {
        if (!device) return;
        let active = true;
        let interval = device.interval;
        let timer = 0;
        const poll = async () => {
            try {
                const result = await request<DevicePoll>('/auth/poll', { method: 'POST' });
                if (!active) return;
                if (result.status === 'pending') {
                    interval = result.interval ?? interval;
                    timer = window.setTimeout(() => void poll(), interval * 1000);
                    return;
                }
                setState(previous => previous && { ...previous, authenticated: true, login: result.login ?? null, token_connected: true, provider: null });
                setSelectedModel('auto');
                setDevice(null);
                setCheckState('success');
            } catch (reason) {
                if (!active) return;
                setError(errorMessage(reason));
                setCheckState('error');
                setDevice(null);
            }
        };
        timer = window.setTimeout(() => void poll(), interval * 1000);
        return () => { active = false; window.clearTimeout(timer); };
    }, [device]);

    async function signIn() {
        if (connectionChangeBlocked()) return;
        setBusy(true);
        setError('');
        setShowConnections(true);
        setSetupStep(3);
        setCheckState('checking');
        try {
            setDevice(await request<DeviceCode>('/auth', { method: 'POST' }));
        } catch (reason) {
            setError(errorMessage(reason));
            setCheckState('error');
        } finally {
            setBusy(false);
        }
    }

    async function verifyGitHub() {
        setSetupStep(3);
        setCheckState('checking');
        setError('');
        try {
            const result = await request<AgentState>('');
            if (!result.authenticated) throw new Error('GitHub is not connected. Sign in to continue.');
            await request('/models');
            setCheckState('success');
        } catch (reason) {
            setError(errorMessage(reason));
            setCheckState('error');
        }
    }

    async function connectProvider(event: FormEvent) {
        event.preventDefault();
        if (connectionChangeBlocked()) return;
        if ((providerChoice === 'azure' || providerChoice === 'local') && !providerUrl.trim()) {
            setShowEndpoint(true);
            setError('Enter the endpoint URL for this connector.');
            return;
        }
        setBusy(true);
        setError('');
        setSetupStep(3);
        setCheckState('checking');
        try {
            const result = await request<{ provider: string; model: string }>('/provider', {
                method: 'POST', body: JSON.stringify({ provider: providerChoice, api_key: providerKey, base_url: providerUrl }),
            });
            setProviderKey('');
            setShowConnections(true);
            setModels([]);
            setSelectedModel(result.model);
            setState(previous => previous && { ...previous, provider: result.provider, authenticated: true, login: null });
            setRefresh(value => value + 1);
            setCheckState('success');
        } catch (reason) {
            setError(errorMessage(reason));
            setCheckState('error');
        } finally {
            setBusy(false);
        }
    }

    async function disconnectProvider() {
        if (connectionChangeBlocked()) return;
        setBusy(true);
        setError('');
        try {
            await request('/provider', { method: 'DELETE' });
            setModels([]);
            setDraft('');
            setShowConnections(false);
            setSetupStep(1);
            setProviderChoice('github');
            setShowEndpoint(false);
            setState(previous => previous && { ...previous, provider: null, authenticated: false, login: null });
            setSelectedModel('auto');
            setRefresh(value => value + 1);
        } catch (reason) {
            setError(errorMessage(reason));
        } finally {
            setBusy(false);
        }
    }

    async function signOut() {
        if (connectionChangeBlocked()) return;
        setBusy(true);
        setError('');
        try {
            const result = await request<{ cleanup_error: string | null }>('/auth', { method: 'DELETE' });
            setModels([]);
            setDraft('');
            setShowConnections(false);
            setSetupStep(1);
            setState(previous => previous && { ...previous, authenticated: false, login: null, token_connected: false });
            setSelectedModel('auto');
            if (result.cleanup_error) setError(result.cleanup_error);
        } catch (reason) {
            setError(errorMessage(reason));
        } finally {
            setBusy(false);
        }
    }

    async function reset() {
        if (busy || modelBusy || mainBusy) return;
        setBusy(true);
        setError('');
        try {
            await resetAgentConversation();
            setView('chat');
            setDraft('');
            followMessages.current = true;
            setAwayFromBottom(false);
            composer.current?.focus();
        } catch (reason) {
            setError(errorMessage(reason));
        } finally {
            setBusy(false);
        }
    }

    async function selectModel(model: string, context_tier = 'default', reasoning_effort: string | null = null) {
        setModelBusy(true);
        setError('');
        try {
            const result = await request<ModelSelection>('/model', {
                method: 'POST', body: JSON.stringify({ model, context_tier, reasoning_effort }),
            });
            setSelectedModel(result.model ?? model);
            setContextTier(result.context_tier ?? 'default');
            setReasoningEffort(result.reasoning_effort ?? null);
        } catch (reason) {
            setError(errorMessage(reason));
        } finally {
            setModelBusy(false);
        }
    }

    async function assessInOwnConversation(id: string) {
        if (busy || modelBusy || !ready) return;
        try {
            const { requests, skipped } = await enqueueAgentActions([{ kind: 'assess', vuln_id: id }], {
                conversation: 'per-action', source: `Vulnerability ${id}`,
                context: { ...context, view: { ...context.view, selectedVulnerabilityIds: [id], selectionCount: 1 } },
            });
            setError('');
            const taskId = requests[0]?.id ?? skipped[0]?.request_id;
            if (taskId) openAgentChat(taskId);
        } catch (reason) {
            setError(errorMessage(reason));
        }
    }

    async function send(event?: FormEvent, actionMessage?: string) {
        event?.preventDefault();
        const message = (actionMessage ?? draft).trim();
        if (!message || busy || modelBusy || !ready || conversation.archived || sending.current) return;
        sending.current = true;
        const sent = actionMessage === undefined ? draft : undefined;
        const sentConversationId = conversation.id;
        const sentDraftRevision = draftRevision.current;
        try {
            await enqueueAgentActions([{ kind: 'message', text: message }], {
                conversation: conversation.id, source: inMain ? AGENT_CHAT_SOURCE : conversation.title, context: scope,
            });
            // Keep what was typed while the message was being queued (and the draft under an action's prompt).
            if (getActiveConversationId() === sentConversationId && draftRevision.current === sentDraftRevision) {
                setDraft(current => current === sent ? '' : current);
            }
            setError('');
            followMessages.current = true;
            setAwayFromBottom(false);
        } catch (reason) {
            setError(errorMessage(reason));
        } finally {
            sending.current = false;
        }
    }

    async function mutate(change: () => Promise<void>) {
        try {
            await change();
        } catch (reason) {
            setError(errorMessage(reason));
        }
    }

    function openConversation(id: string) {
        setActiveConversation(id);
        setView('chat');
    }

    function showTask(task: AgentTask) {
        openConversation(task.conversationId);
        followMessages.current = false;
        setHighlighted(task.id);
    }

    useEffect(() => {
        if (chatRequest.nonce) setView(chatRequest.view ?? 'chat');
    }, [chatRequest.nonce, chatRequest.view]);

    // A request queued by another component may reach this tab's mirror after the chat opened on it.
    const focusTask = chatRequest.taskId ? findAgentTask(chatRequest.taskId) : undefined;
    useEffect(() => {
        if (!focusTask) return;
        clearAgentChatFocus();
        setActiveConversation(focusTask.conversationId);
        followMessages.current = false;
        setHighlighted(focusTask.id);
    }, [focusTask]);

    useEffect(() => {
        if (!highlighted) return;
        const frame = window.requestAnimationFrame(() => {
            document.getElementById(taskAnchor(highlighted))?.scrollIntoView?.({ block: 'center' });
        });
        const timer = window.setTimeout(() => setHighlighted(undefined), 2500);
        return () => { window.cancelAnimationFrame(frame); window.clearTimeout(timer); };
    }, [highlighted, activeId]);

    useEffect(() => {
        draftRevision.current += 1;
        followMessages.current = true;
        setAwayFromBottom(false);
    }, [activeId]);

    function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
        if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
            event.preventDefault();
            void send();
        }
    }

    const setupRequired = <div className="space-y-3 border-b border-white/10 pb-5 text-[14px]">
        <h3 className="text-[15px] font-semibold text-neutral-50">Agent setup required</h3>
        <details className="text-neutral-300">
            <summary className="cursor-pointer rounded text-[13px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">Backend configuration</summary>
            <p className="mt-2 break-words text-[13px] leading-relaxed text-neutral-400">The bundled MCP server is missing. Check the backend installation or remove an outdated <code className="font-mono text-[12px] text-neutral-300">VULNSCOUT_MCP_SERVER_PATH</code> override.</p>
        </details>
        <button type="button" onClick={() => { setError(''); setRefresh(value => value + 1); }} className={agentLinkButtonClass}><RefreshCw aria-hidden="true" size={14} /> Check connection</button>
    </div>;

    return <div className={`relative flex h-full min-h-0 min-w-0 flex-col ${agentPanelBg} text-neutral-100`} onKeyDown={event => {
        if (event.key === 'Escape' && view === 'conversations') {
            event.preventDefault();
            event.stopPropagation();
            setView('chat');
        }
    }}>
        <header className="flex min-h-14 shrink-0 items-center gap-1 border-b border-white/10 px-3">
            {view === 'chat' && !inMain && <button type="button" title="All conversations" aria-label="All conversations" onClick={() => setView('conversations')} className={agentIconButtonClass}><ChevronLeft aria-hidden="true" size={18} /></button>}
            {view === 'conversations' && <button type="button" title="Back to conversation" aria-label="Back to conversation" onClick={() => setView('chat')} className={agentIconButtonClass}><ChevronLeft aria-hidden="true" size={18} /></button>}
            <h2 className={`min-w-0 flex-1 truncate pr-2 text-[15px] font-semibold text-neutral-50 ${view === 'chat' && inMain ? 'pl-1' : ''}`} title={view === 'chat' ? conversation.title : undefined}>{view === 'chat' ? conversation.title : 'Conversations'}</h2>
            <button type="button" title={paused ? 'Conversations and AI queue (paused)' : failedTask ? 'Conversations and AI queue (a request failed)' : 'Conversations and AI queue'} aria-label={`AI queue (${sharedQueue.length})${paused ? ', paused' : failedTask ? ', failed' : ''}`} aria-pressed={view === 'conversations'} onClick={() => setView(current => current === 'chat' ? 'conversations' : 'chat')} className={`${agentIconButtonClass} relative !w-auto gap-1 px-2 ${view === 'conversations' ? 'bg-white/10 text-neutral-50' : ''}`}>
                {(failedTask || paused) && <TriangleAlert aria-hidden="true" size={10} strokeWidth={2.5} className="absolute right-0.5 top-0.5 text-amber-400" />}
                <QueueFigure walking={queueActive} />
                <span className="text-[12px] tabular-nums">{sharedQueue.length}</span>
            </button>
            {state?.authenticated && <button type="button" title="Configure model provider" aria-label="Configure model provider" aria-expanded={showConnections} onClick={() => {
                setShowConnections(value => !value);
                setProviderChoice((state.provider as Connector | null) ?? 'github');
                setSetupStep(1);
                setDevice(null);
                setShowEndpoint(false);
                setCheckState('idle');
                setError('');
            }} disabled={busy || modelBusy || queueRunning} className={`${agentIconButtonClass} ${showConnections ? 'bg-white/10 text-neutral-50' : ''}`}><Plug aria-hidden="true" size={16} /></button>}
            <button type="button" title="New conversation" aria-label="New conversation" onClick={() => {
                let skipConfirmation = neverAsk;
                try { skipConfirmation = localStorage.getItem(skipDiscardKey) === 'true'; } catch { skipConfirmation = neverAsk; }
                if (skipConfirmation) {
                    void reset();
                } else {
                    setNeverAsk(false);
                    confirmation.current?.showModal();
                }
            }} disabled={busy || modelBusy || mainBusy || !state || (inMain && !conversation.messages.length && !draft)} className={agentIconButtonClass}><Plus aria-hidden="true" size={18} /></button>
            <button type="button" title="Close agent" aria-label="Close agent" onClick={onClose} className={agentIconButtonClass}><X aria-hidden="true" size={18} /></button>
        </header>
        {state?.authenticated && state.configured && !showConnections && <div className="grid shrink-0 grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 gap-y-2 border-b border-white/10 px-4 py-3 text-[13px] text-neutral-400">
            <label htmlFor={`${composerId}-model`}>Model</label>
            <div className="flex min-w-0 items-center gap-2">
                <select id={`${composerId}-model`} aria-label="Agent model" value={selectedModel} onChange={event => void selectModel(event.target.value)} disabled={busy || modelBusy || queueRunning || !models.length} title={queueRunning ? 'Wait for the running request to finish before changing models' : 'Select the AI model'} className={`${agentSelectClass} flex-1`}>
                    {!selectedModel && <option value="">Select a model</option>}
                    {!models.length && selectedModel && <option value={selectedModel}>{error ? 'Models unavailable' : 'Loading models...'}</option>}
                    {models.map(model => <option key={model.id} value={model.id}>{model.name}</option>)}
                </select>
                {modelBusy && <LoaderCircle role="img" aria-label="Switching model" size={16} className="shrink-0 animate-spin text-neutral-300" />}
            </div>
            {!state.provider && <div className="contents">
                <label htmlFor={`${composerId}-context`}>Context</label>
                <select id={`${composerId}-context`} aria-label="Agent context tier" value={contextTier}
                    disabled={busy || modelBusy || queueRunning || !models.length || !selectedModel}
                    onChange={event => void selectModel(selectedModel, event.target.value, reasoningEffort)}
                    className={agentSelectClass}>
                    <option value="default">Default (≤272K input)</option>
                    {contextTier === 'long_context' && !selectedChoice?.context_tiers?.includes('long_context') &&
                        <option value="long_context" disabled>Unavailable long context</option>}
                    {selectedChoice?.context_tiers?.includes('long_context') && <option value="long_context">Copilot Long context (&gt;272K input)</option>}
                </select>
                {Boolean(selectedChoice?.reasoning_efforts?.length) && <>
                    <label htmlFor={`${composerId}-reasoning`}>Thinking</label>
                    <select id={`${composerId}-reasoning`} aria-label="Agent thinking level" value={reasoningEffort ?? ''}
                        disabled={busy || modelBusy || queueRunning}
                        onChange={event => void selectModel(selectedModel, contextTier, event.target.value || null)}
                        className={agentSelectClass}>
                        <option value="">Model default{selectedChoice?.default_reasoning_effort ? ` (${selectedChoice.default_reasoning_effort})` : ''}</option>
                        {selectedChoice?.reasoning_efforts?.map(effort => <option key={effort} value={effort}>{effort}</option>)}
                    </select>
                </>}
                {contextTier === 'long_context' && <p className="col-span-2 text-neutral-300">Long context may increase Copilot usage charges.</p>}
                {unavailableOptions && <p role="status" className="col-span-2 text-amber-300">
                    Saved context or thinking settings are no longer available. Use model defaults or select another model.
                </p>}
                {(contextTier !== 'default' || reasoningEffort !== null) && <button type="button"
                    disabled={busy || modelBusy || queueRunning}
                    onClick={() => void selectModel(selectedModel)}
                    className={`${agentLinkButtonClass} col-span-2 justify-self-start font-medium`}>Use model defaults</button>}
            </div>}
        </div>}
        <dialog ref={confirmation} aria-labelledby={discardTitleId} aria-describedby={discardDescriptionId} className="w-[calc(100%-2rem)] max-w-sm rounded-[14px] border border-white/10 bg-neutral-900 p-6 text-neutral-100 shadow-[0_24px_48px_-12px_rgba(0,0,0,0.6)] backdrop:bg-black/60" onCancel={() => setNeverAsk(false)} onKeyDown={event => {
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                setNeverAsk(false);
                confirmation.current?.close();
            }
        }}>
            <h2 id={discardTitleId} className="text-[17px] font-semibold text-neutral-50">New conversation?</h2>
            <p id={discardDescriptionId} className="mt-3 text-[14px] leading-relaxed text-neutral-300">This conversation will be discarded forever. This cannot be undone.</p>
            <label className="mt-4 flex items-center gap-2 text-[14px] text-neutral-200">
                <input type="checkbox" checked={neverAsk} onChange={event => setNeverAsk(event.target.checked)} className="h-4 w-4 accent-sfl-light" />
                Never ask again
            </label>
            <div className="mt-6 flex justify-end gap-3">
                <button type="button" autoFocus onClick={() => { setNeverAsk(false); confirmation.current?.close(); }} className={outlineButtonClass}>Cancel</button>
                <button type="button" onClick={() => {
                    try { localStorage.setItem(skipDiscardKey, String(neverAsk)); } catch { setNeverAsk(neverAsk); }
                    confirmation.current?.close();
                    void reset();
                }} className={primaryButtonClass}>Confirm</button>
            </div>
        </dialog>

        {view === 'conversations' ? <AgentConversationList activeConversationId={conversation.id} onOpen={openConversation} onError={setError} /> : <>
        {state && showSetup && <div className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-5 py-5" role="region" aria-label="Agent connection setup">
            {!state.configured && setupRequired}
            <div className="space-y-5 text-[14px]">
                <div className="border-b border-white/10 pb-4">
                    <h3 className="text-[17px] font-semibold text-neutral-50">Connect an agent</h3>
                    {state.authenticated && <div className="mt-3 flex items-center justify-between gap-3">
                        <span className="min-w-0 truncate text-[13px] text-neutral-300">{state.provider
                            ? connectors.find(connector => connector.id === state.provider)?.label
                            : state.login ? `GitHub Copilot · ${state.login}` : 'GitHub Copilot'}</span>
                        {(state.provider || state.token_connected) && <button type="button"
                            disabled={busy || modelBusy || queueRunning}
                            onClick={() => state.provider ? void disconnectProvider() : void signOut()}
                            className={`${dangerOutlineButtonClass} !h-8 !px-3 !text-[13px]`}>
                            {state.provider ? 'Disconnect provider' : 'Sign out'}
                        </button>}
                    </div>}
                    <p className="mt-1 text-[12px] text-neutral-400">Step {setupStep} of 3</p>
                    <SetupSteps step={setupStep} />
                </div>
                {setupStep === 1 ? <>
                    <h4 className="text-[14px] font-semibold text-neutral-100">Select a connector</h4>
                    <div className="grid gap-2">
                        {connectors.map(({ id, label, description, icon }) => <label key={id} className={`${choiceCardClass(providerChoice === id)} !p-3 focus-within:ring-2 focus-within:ring-sfl-light`}>
                            <input type="radio" name={`agent-connector-${composerId}`} value={id} checked={providerChoice === id} onChange={() => {
                                setProviderChoice(id);
                                setProviderKey('');
                                setProviderUrl('');
                                setShowEndpoint(false);
                                setCheckState('idle');
                            }} className="mt-1 h-4 w-4 shrink-0 accent-sfl-light focus-visible:outline-none" />
                            <img src={icon} alt="" aria-hidden="true" className={`mt-0.5 h-5 w-5 shrink-0 ${id === 'azure' || id === 'anthropic' ? '' : 'invert'}`} />
                            <span className="min-w-0"><span className="block text-[14px] font-semibold text-neutral-50">{label}</span><span className="mt-0.5 block text-[13px] text-neutral-300">{description}</span></span>
                        </label>)}
                    </div>
                </> : setupStep === 2 && providerChoice === 'github' ? <>
                    <h4 className="text-[14px] font-semibold text-neutral-100">GitHub Copilot</h4>
                    <p className="text-[13px] text-neutral-300">{state.authenticated && !state.provider ? 'Your GitHub account is already connected.' : 'Sign in with a GitHub account that has Copilot access.'}</p>
                </> : setupStep === 2 ? <>
                    <h4 className="text-[14px] font-semibold text-neutral-100">{connectors.find(connector => connector.id === providerChoice)?.label}</h4>
                    <form id={providerFormId} onSubmit={event => void connectProvider(event)} className="space-y-4">
                        <label className="block"><span className={fieldLabelClass}>API key {providerChoice === 'local' && <span className="font-normal text-neutral-400">(optional)</span>}</span>
                            <input aria-label="Provider API key" type="password" autoComplete="off" required={providerChoice !== 'local'} value={providerKey} onChange={event => setProviderKey(event.target.value)} className={inputClass} />
                        </label>
                        <button type="button" aria-expanded={showEndpoint} aria-controls={endpointId} onClick={() => setShowEndpoint(value => !value)} className={agentLinkButtonClass}>{showEndpoint ? <ChevronUp aria-hidden="true" size={14} /> : <ChevronDown aria-hidden="true" size={14} />}Use custom endpoint URL{(providerChoice === 'azure' || providerChoice === 'local') && ' (required)'}</button>
                        {showEndpoint && <label id={endpointId} className="block"><span className={fieldLabelClass}>API base URL</span>
                            <input aria-label="Provider API base URL" type="url" value={providerUrl} onChange={event => setProviderUrl(event.target.value)} placeholder={providerChoice === 'local' ? 'http://127.0.0.1:11434/v1' : providerChoice === 'azure' ? 'https://your-resource.openai.azure.com/openai/v1/' : 'Default provider endpoint'} className={inputClass} />
                        </label>}
                    </form>
                </> : <div className="flex flex-col items-center gap-3 py-6 text-center">
                    {checkState === 'success' ? <>
                        <Check aria-hidden="true" size={36} strokeWidth={2.5} className="text-green-400" />
                        <h4 className="text-[16px] font-semibold text-neutral-50">Connection verified</h4>
                        <p className="text-[13px] text-neutral-300">{connectors.find(connector => connector.id === providerChoice)?.label} is ready.</p>
                    </> : <>
                        {checkState === 'error'
                            ? <X aria-hidden="true" size={36} className="text-red-400" />
                            : <LoaderCircle aria-hidden="true" size={32} className={`text-sfl-light ${checkState === 'checking' ? 'animate-spin' : ''}`} />}
                        <h4 className="text-[16px] font-semibold text-neutral-50">{checkState === 'error' ? 'Connection failed' : 'Checking connection...'}</h4>
                        {device && <>
                            <p className="text-[13px] text-neutral-300">Enter this code on GitHub to authorize the agent.</p>
                            <div className="flex items-center justify-center gap-2">
                                <code className="select-all rounded-[10px] border border-white/15 bg-zinc-900 px-4 py-3 font-mono text-[20px] tracking-[0.15em] text-neutral-50">{device.user_code}</code>
                                <button type="button" title={copied === 'device' ? 'Copied' : 'Copy code'} aria-label="Copy code" onClick={() => void copy(device.user_code, 'device')} className={agentIconButtonClass}>{copied === 'device' ? <Check aria-hidden="true" size={16} /> : <Copy aria-hidden="true" size={16} />}</button>
                            </div>
                            <a className={primaryButtonClass} href={device.verification_uri} target="_blank" rel="noopener noreferrer">Open GitHub <ExternalLink aria-hidden="true" size={14} /></a>
                            <div role="status" className="text-[13px] text-neutral-400">Waiting for approval...</div>
                        </>}
                    </>}
                </div>}
            </div>
        </div>}
        <div ref={conversationLog} hidden={showSetup} className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-5 py-5" role="log" aria-label="Agent conversation" aria-live="polite" onScroll={event => {
            const log = event.currentTarget;
            followMessages.current = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
            setAwayFromBottom(!followMessages.current);
        }}>
            {!state && !error && <p role="status" className="flex items-center gap-2 text-[13px] text-neutral-300"><LoaderCircle aria-hidden="true" size={14} className="animate-spin" /> Connecting...</p>}
            {state?.authenticated && state.configured && !models.length && !error && <p role="status" className="flex items-center gap-2 text-[13px] text-neutral-300"><LoaderCircle aria-hidden="true" size={14} className="animate-spin" /> Loading models...</p>}
            {state && !state.configured && !showSetup && setupRequired}
            {ready && inMain && conversation.messages.length === 0 && !pendingMessage && <div className="space-y-4 py-4">
                <h3 className="text-[17px] font-semibold leading-snug text-neutral-50">What needs your attention?</h3>
                <div className="space-y-2.5">
                    {prompts.map((prompt, index) => <button key={prompt.label} type="button" disabled={busy || modelBusy || !ready || (largeVulnerabilityView && index === 0)} onClick={() => index === 0 && context.view?.openVulnerabilityId ? void assessInOwnConversation(context.view.openVulnerabilityId) : void send(undefined, prompt.message)} className="group flex w-full items-center justify-between gap-3 rounded-[10px] border border-white/15 px-4 py-3 text-left text-[14px] font-medium text-neutral-100 transition-colors hover:border-sfl-light/60 hover:bg-white/5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:border-white/15 disabled:hover:bg-transparent"><span>{prompt.label}</span><ArrowRight aria-hidden="true" size={14} className="shrink-0 text-neutral-400 group-hover:text-sfl-light" /></button>)}
                    {largeVulnerabilityView && <p className="text-[13px] text-neutral-400">Filter to 100 or fewer vulnerabilities to summarize the displayed rows.</p>}
                </div>
            </div>}
            {conversation.archived && <p role="status" className="rounded-[12px] border border-white/10 bg-white/[0.02] p-3 text-[13px] text-neutral-300">This conversation was archived to free agent resources. Its transcript stays here; continue in the main conversation.</p>}
            {conversation.messages.map((message, index) => <div key={index} id={message.role === 'user' && message.taskId ? taskAnchor(message.taskId) : undefined} className={`min-w-0 scroll-mt-4 ${message.role === 'user' ? 'flex justify-end' : ''}`}>
                <div className={`min-w-0 break-words transition-shadow [overflow-wrap:anywhere] ${message.role === 'user' ? agentUserBubbleClass : 'text-[14px] leading-6 text-neutral-100'} ${message.taskId && message.taskId === highlighted ? 'rounded-[14px] ring-2 ring-sfl-light' : ''}`}>
                    {message.activity && <ActivityLog items={message.activity} />}
                    {message.role === 'assistant' ? <ReactMarkdown remarkPlugins={[remarkGfm]} components={{
                        p: ({ children }) => <p className="mb-3 last:mb-0">{children}</p>,
                        h1: ({ children }) => <h3 className="mb-3 mt-5 text-[15px] font-semibold text-neutral-50">{children}</h3>,
                        h2: ({ children }) => <h3 className="mb-3 mt-5 text-[15px] font-semibold text-neutral-50">{children}</h3>,
                        h3: ({ children }) => <h4 className="mb-2 mt-4 font-semibold text-neutral-50">{children}</h4>,
                        ul: ({ children }) => <ul className="my-3 list-disc space-y-1 pl-5">{children}</ul>,
                        ol: ({ children }) => <ol className="my-3 list-decimal space-y-1 pl-5">{children}</ol>,
                        blockquote: ({ children }) => <blockquote className="my-3 border-l-2 border-white/20 pl-4 text-neutral-400">{children}</blockquote>,
                        a: ({ href, children }) => <a href={href} target="_blank" rel="noopener noreferrer" className="text-sfl-link underline underline-offset-2">{children}</a>,
                        code: ({ children }) => <code className="rounded bg-white/[0.08] px-1 py-0.5 font-mono text-[12px] text-neutral-100">{children}</code>,
                        pre: ({ children }) => <AgentCodeBlock buttonClassName={agentIconButtonClass} onCopyError={() => setError(CLIPBOARD_ERROR)}>{children}</AgentCodeBlock>,
                        table: ({ children }) => <div tabIndex={0} role="region" aria-label="Response table" className="my-3 max-w-full overflow-x-auto rounded-[10px] border border-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"><table className="w-full min-w-[360px] border-collapse text-left text-[13px] leading-5">{children}</table></div>,
                        th: ({ children }) => <th className="border-b border-white/10 bg-white/[0.03] px-3 py-2.5 font-semibold text-neutral-100">{children}</th>,
                        td: ({ children }) => <td className="border-b border-white/[0.06] px-3 py-2.5 align-top">{children}</td>,
                    }}>{message.content}</ReactMarkdown> : message.content}
                    {message.role === 'assistant' && <button type="button" title={copied === String(index) ? 'Copied' : 'Copy response'} aria-label="Copy response" onClick={() => void copy(message.content, String(index))} className={`${agentIconButtonClass} mt-2 text-neutral-400`}>{copied === String(index) ? <Check aria-hidden="true" size={14} /> : <Copy aria-hidden="true" size={14} />}</button>}
                </div>
            </div>)}
            {failedHere.map(task => <div key={task.id} id={taskAnchor(task.id)} className="space-y-3">
                <div className="flex justify-end"><div className={`${agentUserBubbleClass} border border-amber-600/70 ${highlighted === task.id ? 'ring-2 ring-sfl-light' : ''}`}>{task.text}</div></div>
                <div className={`${agentWarningClass} space-y-3 p-3 text-[13px]`}>
                    <div className="flex items-start gap-2">
                        <TriangleAlert aria-hidden="true" size={16} className="mt-0.5 shrink-0 text-amber-400" />
                        <p role="alert" className="min-w-0 flex-1 break-words leading-5">{task.error}</p>
                    </div>
                    <div className="flex flex-wrap justify-end gap-2">
                        <button type="button" onClick={() => void mutate(() => removeAgentTask(task.id))} className={agentOutlineButtonClass}>Remove failed action</button>
                        <button type="button" onClick={() => void mutate(() => retryAgentTask(task.id))} className={agentPrimaryButtonClass}>Retry failed action</button>
                    </div>
                </div>
            </div>)}
            {sharedQueue.filter(task => task.conversationId === conversation.id && task.status === 'queued').map(task => <div key={task.id} id={taskAnchor(task.id)} className="flex flex-col items-end gap-1.5">
                <div className={`${agentUserBubbleClass} border border-dashed border-white/20 !bg-transparent text-neutral-300 ${highlighted === task.id ? 'ring-2 ring-sfl-light' : ''}`}>{task.text}</div>
                <div className="flex max-w-[90%] flex-wrap items-center justify-end gap-x-3 gap-y-1 text-[12px] text-neutral-400">
                    <span role="status" className="inline-flex items-center gap-1.5"><Hourglass aria-hidden="true" size={12} />Waiting in the AI queue{task.position ? ` · #${task.position}` : ''}</span>
                    <button type="button" onClick={() => void mutate(() => removeAgentTask(task.id))} className="rounded font-medium text-red-300 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">Remove from queue</button>
                    <details className="w-full text-left"><summary className="cursor-pointer rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">Request details</summary>
                        <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5">{[...(task.detail ? [['Targets', task.detail]] : []), ...(task.context ? agentScopeEntries(task.context) : [])].map(([label, value]) => <div key={label} className="contents"><dt>{label}</dt><dd className="min-w-0 break-words text-neutral-200">{value}</dd></div>)}</dl>
                    </details>
                </div>
            </div>)}
            {pendingMessage && <><div id={conversation.pendingTaskId ? taskAnchor(conversation.pendingTaskId) : undefined} className="flex justify-end"><div className={agentUserBubbleClass}>{pendingMessage}</div></div><div><ActivityLog items={activity} pending />{liveReply && <div className="mb-3 whitespace-pre-wrap break-words text-[14px] leading-6 text-neutral-100 [overflow-wrap:anywhere]">{liveReply}</div>}<div className="flex items-center gap-3 text-[13px] text-neutral-300"><span role="status" className="flex min-w-0 items-center gap-2"><LoaderCircle aria-hidden="true" size={14} className="shrink-0 animate-spin" />{progress}</span>{conversation.pendingTaskId && sharedQueue.some(task => task.id === conversation.pendingTaskId && task.status === 'running') && <button type="button" onClick={() => void mutate(() => stopAgentTask(conversation.pendingTaskId!))} className={`${agentOutlineButtonClass} ml-auto !text-red-300 hover:!bg-red-950/40`}><Square aria-hidden="true" size={10} fill="currentColor" />Stop</button>}</div></div></>}
        </div>
        {awayFromBottom && !showSetup && <button type="button" aria-label="Jump to latest message" title="Jump to latest message" onClick={() => { if (conversationLog.current) conversationLog.current.scrollTop = conversationLog.current.scrollHeight; }} className={`${agentIconButtonClass} mx-auto mb-2 h-9 w-9 rounded-[10px] border border-white/15`}><ArrowDown aria-hidden="true" size={16} /></button>}
        {error && <div className={`${agentErrorClass} mx-4 mb-3 flex items-start gap-2 py-2 pl-3 pr-2 text-[13px]`}><p role="alert" className="min-w-0 flex-1 break-words py-1.5 leading-5">{error}</p><button type="button" title="Retry connection" aria-label="Retry connection" disabled={busy} onClick={() => { setError(''); setRefresh(value => value + 1); }} className={`${agentIconButtonClass} text-red-200`}><RefreshCw aria-hidden="true" size={14} /></button><button type="button" title="Dismiss error" aria-label="Dismiss error" onClick={() => setError('')} className={`${agentIconButtonClass} text-red-200`}><X aria-hidden="true" size={16} /></button></div>}

        {state && showSetup && <div className="flex shrink-0 items-center justify-between gap-3 border-t border-white/10 px-4 py-3">
            <button type="button" onClick={() => { setDevice(null); setSetupStep(step => step === 3 ? 2 : 1); setCheckState('idle'); setError(''); }} disabled={setupStep === 1 || busy} className={`${outlineButtonClass} disabled:!opacity-40`}>Back</button>
            {setupStep === 1 ? <button type="button" onClick={() => setSetupStep(2)} className={primaryButtonClass}>Next</button>
                : setupStep === 3 ? <button type="button" onClick={() => { setShowConnections(false); setSetupStep(1); setDevice(null); setError(''); }} disabled={checkState !== 'success'} className={primaryButtonClass}>Start using</button>
                    : providerChoice === 'github' ? <button type="button" onClick={() => state.authenticated && !state.provider ? void verifyGitHub() : void signIn()} disabled={busy} className={primaryButtonClass}>{state.authenticated && !state.provider ? 'Verify GitHub connection' : 'Sign in with GitHub'}</button>
                        : <button type="submit" form={providerFormId} disabled={busy} className={primaryButtonClass}>Verify connection</button>}
        </div>}

        {state?.authenticated && state.provider && !selectedModel && !showConnections && models.length > 0 && <p role="status" className="px-4 py-2 text-[13px] text-neutral-300">Choose a model above to start chatting.</p>}

        {waitingWhilePaused && <div role="status" className={`${agentWarningClass} mx-4 mb-3 flex items-start gap-2 px-3 py-2.5 text-[13px]`}>
            <TriangleAlert aria-hidden="true" size={16} className="mt-0.5 shrink-0 text-amber-400" />
            <span className="min-w-0 flex-1 break-words leading-5">AI queue paused: {paused.reason}</span>
        </div>}

        {failedElsewhere && <div role="status" className={`${agentWarningClass} mx-4 mb-3 flex items-center gap-2 px-3 py-2 text-[13px]`}>
            <TriangleAlert aria-hidden="true" size={16} className="shrink-0 text-amber-400" />
            <span className="min-w-0 flex-1 truncate" title={failedElsewhere.title}>AI request failed: {failedElsewhere.title}.</span>
            <button type="button" onClick={() => showTask(failedElsewhere)} className="shrink-0 rounded px-1 font-semibold text-amber-100 underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">View</button>
        </div>}

        {state?.authenticated && state.configured && !showConnections && <form onSubmit={event => void send(event)} className="shrink-0 space-y-3 border-t border-white/10 px-4 pb-4 pt-3">
            <div className="flex min-w-0 items-center gap-2 text-[13px] text-neutral-300">
                <MapPin aria-hidden="true" size={14} className="shrink-0 text-neutral-400" />
                <span className="truncate" title={[pageLabel, scopeLabel].filter(Boolean).join(' / ')}>{pageLabel}{scopeLabel && ` / ${scopeLabel}`}</span>
                {inMain && context.view?.visibleVulnerabilityIds && <span className="ml-auto shrink-0 tabular-nums text-neutral-400">{context.view.visibleVulnerabilityIds.length} displayed</span>}
            </div>
            {inMain && (formAction || context.view?.openVulnerabilityId) && <div className="flex flex-wrap gap-2">
                {formAction && <button type="button" disabled={busy || modelBusy || !ready || conversation.archived} onClick={() => void send(undefined, formAction.message)} className={agentChipButtonClass}><ArrowRight aria-hidden="true" size={14} />{formAction.label}</button>}
                {context.view?.openVulnerabilityId && <button type="button" disabled={busy || modelBusy || !ready} onClick={() => void assessInOwnConversation(context.view!.openVulnerabilityId!)} className={agentChipButtonClass}><ArrowRight aria-hidden="true" size={14} />Assess vulnerability</button>}
            </div>}
            <label htmlFor={composerId} className="sr-only">Message the agent</label>
            <div className="rounded-[12px] border border-white/15 bg-zinc-900 p-3 transition-colors focus-within:border-sfl-light focus-within:ring-2 focus-within:ring-sfl-light/40">
                <textarea ref={composer} id={composerId} rows={2} maxLength={AGENT_MESSAGE_MAX_LENGTH} value={draft} onChange={event => {
                    draftRevision.current += 1;
                    setDraft(event.target.value);
                }} onKeyDown={onKeyDown} disabled={!ready || busy || modelBusy || conversation.archived} placeholder={inMain ? 'Ask about this view...' : 'Follow up in this conversation...'} className="block max-h-40 min-h-14 w-full resize-none bg-transparent text-[14px] leading-6 text-neutral-100 outline-none placeholder:text-neutral-500 disabled:cursor-not-allowed disabled:opacity-50" />
                <div className="mt-2 flex min-w-0 items-center gap-2">
                    <button type="submit" title="Send message" aria-label="Send message" disabled={!draft.trim() || busy || modelBusy || !ready || conversation.archived} className={`ml-auto flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-cyan-800 text-white transition-colors hover:bg-cyan-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-900 disabled:cursor-not-allowed disabled:bg-white/[0.06] disabled:text-neutral-500 ${pendingMessage ? 'disabled:!bg-cyan-800 disabled:!text-white' : ''}`}>{pendingMessage ? <LoaderCircle aria-hidden="true" size={16} className="animate-spin" /> : <ArrowUp aria-hidden="true" size={16} />}</button>
                </div>
            </div>
            {conversation.messages.length > 0 && <details className="text-[12px] text-neutral-400"><summary className="w-fit cursor-pointer rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">Conversation usage</summary><div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 tabular-nums"><span>{conversation.usage.cost == null ? 'Cost not reported' : `SDK cost ${conversation.usage.cost.toFixed(4)}`}</span><span>{conversation.usage.input_tokens?.toLocaleString() ?? '—'} input tokens</span><span>{conversation.usage.output_tokens?.toLocaleString() ?? '—'} output tokens</span></div></details>}
        </form>}
        </>}
    </div>;
}

export default AgentChat;
