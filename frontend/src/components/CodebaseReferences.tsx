import { useEffect, useRef, useState } from "react";
import Context, { type ContextFile } from "../handlers/context";
import Assessments from "../handlers/assessments";
import ConfirmationModal from "./ConfirmationModal";
import FileInputButton from "./FileInputButton";
import HelpPopover from "./HelpPopover";
import { fieldLabelClass, inputClass } from "../helpers/overviewStyles";

const HELP_BUTTON = "text-sfl-link hover:text-cyan-100";

type Action = { kind: "upload"; files: File[]; description: string } | { kind: "delete"; file: ContextFile };

function CodebaseReferences({ variantId, initialFiles, disabled, notify }: Readonly<{
    variantId: string;
    initialFiles: ContextFile[];
    disabled: boolean;
    notify: (message: string, type: "success" | "error") => void;
}>) {
    const [files, setFiles] = useState(initialFiles);
    const [description, setDescription] = useState("");
    const [busy, setBusy] = useState(false);
    const [dragging, setDragging] = useState(false);
    const [pending, setPending] = useState<Action | null>(null);
    const mounted = useRef(true);
    const busyRef = useRef(false);
    useEffect(() => {
        mounted.current = true;
        return () => { mounted.current = false; };
    }, []);
    useEffect(() => { setFiles(initialFiles); }, [initialFiles]);

    const execute = async (action: Action) => {
        try {
            if (action.kind === "delete") {
                await Context.deleteFile(variantId, action.file.id);
                if (!mounted.current) return;
                setFiles(current => current.filter(file => file.id !== action.file.id));
                notify("Codebase reference deleted. Pending AI assessments are marked outdated.", "success");
            } else {
                const failures: string[] = [];
                let uploaded = 0;
                for (const file of action.files) {
                    if (!mounted.current) break;
                    try {
                        const reference = await Context.uploadFile(variantId, file, action.description);
                        uploaded++;
                        if (mounted.current) setFiles(current => [...current, reference]);
                    } catch (error) {
                        failures.push(`${file.name}: ${error instanceof Error ? error.message : "Upload failed."}`);
                    }
                }
                if (!mounted.current) return;
                notify(
                    `${uploaded} reference(s) uploaded.${uploaded ? " Pending AI assessments are marked outdated." : ""}${failures.length ? ` ${failures.join(" ")}` : ""}`,
                    failures.length ? "error" : "success"
                );
            }
        } catch (error) {
            if (mounted.current) notify(error instanceof Error ? error.message : "Reference change failed.", "error");
        } finally {
            busyRef.current = false;
            if (mounted.current) setBusy(false);
        }
    };

    const requestAction = async (action: Action) => {
        if (!variantId || disabled || busyRef.current || pending) return;
        busyRef.current = true;
        setBusy(true);
        if (action.kind === "delete") {
            setPending(action);
            return;
        }
        let warn = true;
        try {
            warn = (await Assessments.listForReview(variantId, undefined, "ai")).length > 0;
        } catch (error) {
            if (mounted.current) notify(
                `${error instanceof Error ? error.message : "Could not check pending AI assessments."} Confirm before changing references.`,
                "error"
            );
        }
        if (!mounted.current) return;
        if (warn) setPending(action);
        else await execute(action);
    };

    const unavailable = disabled || busy || !variantId;
    return (
        <section aria-label="Codebase references" className="space-y-3 rounded-[12px] border border-white/10 bg-neutral-800/60 p-4">
            <div className="flex items-center gap-2">
                <h3 className="text-[15px] font-semibold text-neutral-50">Codebase References</h3>
                <HelpPopover ariaLabel="Codebase references help" role="tooltip" buttonClassName={HELP_BUTTON} surfaceClassName="w-[360px] p-3">
                    Upload source files or ZIP, TAR, TAR.GZ/TGZ archives for the embedded Agent and external MCP clients.
                    References are saved immediately for this variant, separately from the context form.
                    Archives are limited to 500,000 entries. Binary files cannot be read as source.
                    Upload only code you are permitted to share with your selected AI provider; exclude secrets.
                </HelpPopover>
            </div>
            <div
                role="region"
                aria-label="Drop codebase files"
                aria-disabled={unavailable}
                className={`rounded-[12px] border border-dashed p-4 transition-colors ${dragging ? "border-sfl-light bg-cyan-950/40" : "border-white/20 bg-white/[0.02]"} ${unavailable ? "opacity-40" : ""}`}
                onDragOver={event => { event.preventDefault(); if (!unavailable) setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={event => {
                    event.preventDefault();
                    setDragging(false);
                    const dropped = Array.from(event.dataTransfer.files);
                    if (dropped.length) void requestAction({ kind: "upload", files: dropped, description });
                }}
            >
                <label htmlFor="ai-codebase-files" className="mb-2 block text-[13px] text-neutral-300">
                    {busy ? "Updating references..." : "Drag and drop files here, or choose files"}
                </label>
                <FileInputButton
                    id="ai-codebase-files"
                    buttonLabel="Choose files"
                    multiple
                    aria-label="Upload codebase references"
                    disabled={unavailable}
                    onChange={event => {
                        const selected = Array.from(event.target.files ?? []);
                        event.target.value = "";
                        if (selected.length) void requestAction({ kind: "upload", files: selected, description });
                    }}
                />
            </div>
            <div>
                <div className="flex items-center gap-2">
                    <label htmlFor="ai-codebase-description" className={`${fieldLabelClass} !mb-0`}>Reference description</label>
                    <HelpPopover ariaLabel="Reference description help" role="tooltip" buttonClassName={HELP_BUTTON} surfaceClassName="w-[320px] p-3">
                        Optional. Applied to the next upload.
                    </HelpPopover>
                </div>
                <input
                    id="ai-codebase-description"
                    aria-label="Codebase reference description"
                    value={description}
                    onChange={event => setDescription(event.target.value)}
                    disabled={unavailable}
                    className={`${inputClass} mt-1.5 block`}
                    placeholder="e.g. Complete source for this variant, or selected component only"
                />
            </div>
            {files.length === 0 ? <p className="text-[13px] text-neutral-400">No codebase references uploaded.</p> : (
                <ul className="space-y-2">
                    {files.map(file => (
                        <li key={file.id} className="flex items-center justify-between gap-2 rounded-[10px] border border-white/10 bg-[#2a2a2e] px-3 py-2 text-[13px] text-neutral-200">
                            <span className="break-all">
                                <span className="font-mono text-[12.5px]">{file.original_name}</span>
                                {file.description && <span className="block text-[12px] text-neutral-400">{file.description}</span>}
                            </span>
                            <button
                                type="button"
                                aria-label={`Delete reference ${file.original_name}`}
                                disabled={unavailable}
                                className="rounded-md px-1.5 py-1 font-semibold text-red-300 hover:bg-red-900/30 hover:text-red-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light disabled:cursor-not-allowed disabled:opacity-40"
                                onClick={() => void requestAction({ kind: "delete", file })}
                            >Delete</button>
                        </li>
                    ))}
                </ul>
            )}
            <ConfirmationModal
                isOpen={pending !== null}
                title={pending?.kind === "delete" ? "Delete codebase reference?" : "Mark AI assessments as outdated?"}
                message={pending?.kind === "delete"
                    ? `Delete ${pending.file.original_name}? This removes the stored reference and marks any pending AI assessments for this variant as outdated.`
                    : "Changing codebase references marks pending AI assessments for this variant as outdated. Your unsaved context fields are preserved."}
                confirmText={pending?.kind === "delete" ? "Delete reference" : "Upload and mark outdated"}
                cancelText="Cancel"
                onConfirm={() => {
                    const action = pending;
                    setPending(null);
                    if (action) void execute(action);
                }}
                onCancel={() => { setPending(null); busyRef.current = false; setBusy(false); }}
            />
        </section>
    );
}

export default CodebaseReferences;
