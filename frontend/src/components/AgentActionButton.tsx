import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import type { IconDefinition } from '@fortawesome/free-solid-svg-icons';
import { Hourglass, LoaderCircle, TriangleAlert, WandSparkles, type LucideIcon } from 'lucide-react';
import { openAgentChat } from '../handlers/agentQueue';
import type { AgentActionState } from '../types/agent';

type Props = {
    /** Where the action stands in the AI queue; once queued, the button opens it in the agent chat. */
    state?: AgentActionState;
    label: string;
    /** Accessible name of the action; defaults to the label. */
    name?: string;
    onRun: () => void;
    disabled?: boolean;
    title?: string;
    preparing?: string;
    /** Lucide icon, or a Font Awesome icon from callers not yet moved to lucide. */
    icon?: IconDefinition | LucideIcon;
    className?: string;
    iconClassName?: string;
    openView?: 'chat' | 'conversations';
};

const subLabel = 'text-[13px] font-normal opacity-80';

function ButtonIcon({ icon, className = '', spin = false }: Readonly<{ icon: IconDefinition | LucideIcon; className?: string; spin?: boolean }>) {
    if ('iconName' in icon) return <FontAwesomeIcon icon={icon} spin={spin} className={className} />;
    const Icon = icon;
    return <Icon aria-hidden="true" size={16} className={`shrink-0 ${spin ? 'animate-spin' : ''} ${className}`.trim()} />;
}

const stateText = (state: AgentActionState) => state.status === 'queued' ? `queued, position ${state.position}` : state.status;

/** One look and behaviour for every AI action button: idle, preparing, queued, running or failed. */
export default function AgentActionButton({
    state, label, name = label, onRun, disabled = false, title, preparing, icon = WandSparkles, className = '', iconClassName = '', openView = 'chat',
}: Readonly<Props>) {
    const content = preparing ? <><ButtonIcon icon={LoaderCircle} spin className={iconClassName} />{preparing}</>
        : state?.status === 'running' ? <><ButtonIcon icon={LoaderCircle} spin className={iconClassName} />{label}<span className={subLabel}>Running…</span></>
        : state?.status === 'failed' ? <><ButtonIcon icon={TriangleAlert} className={iconClassName} />{label}<span className={subLabel}>Failed · view</span></>
        : state?.status === 'queued' ? <><ButtonIcon icon={Hourglass} className={iconClassName} />{label}<span className={subLabel}>Queued · #{state.position}</span></>
        : <><ButtonIcon icon={icon} className={iconClassName} />{label}</>;
    const hint = state?.status === 'running' ? 'Running in the agent chat. Click to follow the conversation.'
        : state?.status === 'failed' ? 'Failed. Click to retry or remove it in the agent chat.'
        : state?.status === 'queued' ? `Waiting in the AI queue (#${state.position}). Click to see it.`
        : title;
    return <button
        type="button"
        onClick={() => state ? openAgentChat(openView === 'chat' ? state.taskId : undefined, openView) : onRun()}
        disabled={Boolean(preparing) || (!state && disabled)}
        aria-busy={Boolean(preparing) || state?.status === 'running'}
        aria-label={preparing ? `${name} (preparing)` : state ? `${name} (${stateText(state)})` : name}
        title={hint}
        data-ai-state={preparing ? 'preparing' : state?.status ?? 'idle'}
        className={`${className} ${state?.status === 'failed' ? '!border-amber-500/70 !bg-amber-950/30 !text-amber-300' : ''}`.trim()}
    >{content}</button>;
}
