import { Check, LoaderCircle, Person, PersonWalking, X } from 'lucide-react';
import type { Activity } from '../types/agent';

/** Tool calls behind an answer, folded by default and open while the reply runs. */
export function ActivityLog({ items, pending = false }: Readonly<{ items: Activity[]; pending?: boolean }>) {
    if (!items.length) return null;
    return <details open={pending || undefined} className="mb-3 rounded-[10px] border border-white/10 bg-white/[0.02] px-3 py-2 text-[13px] text-neutral-300">
        <summary className="cursor-pointer rounded text-neutral-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light">Activity ({items.length})</summary>
        <ul className="mt-2 space-y-1.5 pb-1">{items.map(item => <li key={item.id} className="flex items-start gap-2">
            {item.status === 'running'
                ? <LoaderCircle aria-hidden="true" size={14} className="mt-[3px] shrink-0 animate-spin text-sfl-light" />
                : item.status === 'done'
                    ? <Check aria-hidden="true" size={14} className="mt-[3px] shrink-0 text-green-400" />
                    : <X aria-hidden="true" size={14} className="mt-[3px] shrink-0 text-red-400" />}
            <span className="min-w-0 break-words">{item.name.replace(/_/g, ' ')}<span className="sr-only">: {item.status}</span></span>
        </li>)}</ul>
    </details>;
}

/** The AI queue figure: it walks while requests run or wait, and stands still otherwise. */
export function QueueFigure({ walking }: Readonly<{ walking: boolean }>) {
    if (!walking) return <Person aria-hidden="true" size={16} data-testid="ai-queue-idle" />;
    return <span className="agent-walker" data-testid="ai-queue-walking" aria-hidden="true">
        <svg className="agent-walker-motion" viewBox="0 0 24 34" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="4" r="2.5" fill="currentColor" stroke="none" />
            <path d="M12 10L12 19" strokeWidth="4" />
            <path d="M12 11L12 16L14 19" opacity="0.55">
                <animateTransform attributeName="transform" type="rotate" values="-22 12 11;22 12 11;-22 12 11" dur="1.6s" repeatCount="indefinite" />
            </path>
            <path d="M12 19L14 25L16 30" opacity="0.55" className="agent-walker-leg">
                <animate attributeName="d" values="M12 19L14 25L16 30;M12 19L15 23L12 28;M12 19L10 25L8 30;M12 19L12 25L12 30;M12 19L14 25L16 30" dur="1.6s" repeatCount="indefinite" />
            </path>
            <path d="M12 11L12 16L14 19">
                <animateTransform attributeName="transform" type="rotate" values="22 12 11;-22 12 11;22 12 11" dur="1.6s" repeatCount="indefinite" />
            </path>
            <path d="M12 19L10 25L8 30" className="agent-walker-leg">
                <animate attributeName="d" values="M12 19L10 25L8 30;M12 19L12 25L12 30;M12 19L14 25L16 30;M12 19L15 23L12 28;M12 19L10 25L8 30" dur="1.6s" repeatCount="indefinite" />
            </path>
        </svg>
        <PersonWalking size={16} className="agent-walker-still" />
    </span>;
}

/** Step indicator of the connection setup: a bar over each step, lit up to the current one. */
export function SetupSteps({ step }: Readonly<{ step: number }>) {
    return <ol className="mt-4 grid grid-cols-3 gap-2 text-[12px]">
        {['Connector', 'Connect', 'Confirm'].map((label, index) => <li key={label} aria-current={index + 1 === step ? 'step' : undefined}
            className={`border-t-2 pt-2 ${index + 1 <= step ? 'border-sfl-light font-semibold text-sfl-light' : 'border-white/15 text-neutral-400'}`}>
            <span className="mr-1">{index + 1}.</span>{label}
        </li>)}
    </ol>;
}
