// Copyright (C) 2026 Savoir-faire Linux, Inc.
// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useId, useRef, useState, type FocusEvent, type KeyboardEvent } from 'react';
import { Check, LoaderCircle } from 'lucide-react';
import { fieldErrorClass, inputClass as sharedInputClass } from '../helpers/overviewStyles';

type InlineRenameInputProps = {
    initialName: string;
    /** Reject with an Error to keep the input open and display its message under it. */
    onSubmit: (name: string) => Promise<void>;
    onClose: () => void;
    inputAriaLabel: string;
    submitAriaLabel: string;
    className?: string;
};

const inputClass = `${sharedInputClass} min-w-0 flex-1`;
const submitClass = 'flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-cyan-800 text-white transition-colors hover:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light';

export default function InlineRenameInput({
    initialName,
    onSubmit,
    onClose,
    inputAriaLabel,
    submitAriaLabel,
    className,
}: Readonly<InlineRenameInputProps>) {
    const [name, setName] = useState(initialName);
    const [error, setError] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);
    const mountedRef = useRef(true);
    const inputRef = useRef<HTMLInputElement>(null);
    const errorId = useId();

    useEffect(() => {
        mountedRef.current = true;
        inputRef.current?.select();
        return () => { mountedRef.current = false; };
    }, []);

    useEffect(() => {
        if (!busy && error) inputRef.current?.focus();
    }, [busy, error]);

    const trimmed = name.trim();

    const submit = async () => {
        if (!trimmed || busy) return;
        if (trimmed === initialName) {
            onClose();
            return;
        }
        setBusy(true);
        setError(null);
        try {
            await onSubmit(trimmed);
            if (mountedRef.current) onClose();
        } catch (err) {
            if (!mountedRef.current) return;
            setError(err instanceof Error && err.message ? err.message : 'Failed to rename.');
            setBusy(false);
        }
    };

    const handleInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
        if (event.nativeEvent.isComposing || event.key !== 'Enter') return;
        event.preventDefault();
        void submit();
    };

    const handleEditorKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
        if (event.nativeEvent.isComposing || event.key !== 'Escape') return;
        event.preventDefault();
        event.stopPropagation();
        onClose();
    };

    // Focus moving between the input and Save keeps the editor open.
    const handleEditorBlur = (event: FocusEvent<HTMLDivElement>) => {
        if (busy || event.currentTarget.contains(event.relatedTarget as Node | null)) return;
        onClose();
    };

    return (
        <div className={className} onKeyDown={handleEditorKeyDown} onBlur={handleEditorBlur}>
            <div className="flex items-center gap-1.5">
                <input
                    ref={inputRef}
                    type="text"
                    value={name}
                    aria-label={inputAriaLabel}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? errorId : undefined}
                    autoFocus
                    disabled={busy}
                    className={inputClass}
                    onChange={(event) => {
                        setName(event.target.value);
                        setError(null);
                    }}
                    onKeyDown={handleInputKeyDown}
                />
                <button
                    type="button"
                    aria-label={submitAriaLabel}
                    className={submitClass}
                    disabled={!trimmed || busy}
                    onClick={() => void submit()}
                >
                    {busy
                        ? <LoaderCircle aria-hidden="true" size={16} className="animate-spin" />
                        : <Check aria-hidden="true" size={16} strokeWidth={2.25} />}
                </button>
            </div>
            {error && <p id={errorId} role="alert" className={fieldErrorClass}>{error}</p>}
        </div>
    );
}
