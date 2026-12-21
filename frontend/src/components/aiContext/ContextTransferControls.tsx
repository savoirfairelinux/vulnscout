import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ChevronDown, Download, Loader2, Upload } from "lucide-react";
import type { Project } from "../../handlers/project";
import type { Variant } from "../../handlers/variant";
import Variants from "../../handlers/variant";
import Context from "../../handlers/context";
import type { ContextExport, ImportResult } from "../../handlers/context";
import HelpPopover from "../HelpPopover";
import useDismissablePopover from "../../hooks/useDismissablePopover";
import { BUTTON_PRIMARY, BUTTON_TRANSFER } from "./styles";

type Props = {
    projects: Project[];
    /** Runs before the file picker opens; false cancels the import. */
    beforeImport: () => Promise<boolean>;
    onImported: (result: ImportResult) => void;
    notify: (message: ReactNode, type: 'success' | 'error') => void;
};

function downloadJson(document_: ContextExport, filename: string) {
    const blob = new Blob([JSON.stringify(document_, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

const MENU_LINK = "rounded px-1.5 py-0.5 font-semibold text-sfl-link hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light";

/** Import and Export buttons, the export variant menu and the import help. */
function ContextTransferControls({ projects, beforeImport, onImported, notify }: Readonly<Props>) {
    const unmountedRef = useRef(false);
    useEffect(() => {
        unmountedRef.current = false;
        return () => { unmountedRef.current = true; };
    }, []);

    const [exportMenuOpen, setExportMenuOpen] = useState(false);
    const [exportSelection, setExportSelection] = useState<Set<string>>(new Set());
    const [ioBusy, setIoBusy] = useState(false);
    const [allVariants, setAllVariants] = useState<Variant[]>([]);
    const [allVariantsLoaded, setAllVariantsLoaded] = useState(false);
    const exportMenuRef = useRef<HTMLDivElement | null>(null);
    const importInputRef = useRef<HTMLInputElement | null>(null);

    // Load all variants for the export selector (lazily, when the menu first opens)
    const loadAllVariants = useCallback(() => {
        if (allVariantsLoaded) return;
        Variants.listAll().then(vs => {
            if (unmountedRef.current) return;
            setAllVariants(vs);
            setAllVariantsLoaded(true);
        }).catch((e: any) => {
            // Leave allVariantsLoaded false so reopening the menu retries.
            if (!unmountedRef.current) notify(e?.message || "Failed to load variants for export.", "error");
        });
    }, [allVariantsLoaded, notify]);

    const handleExportSelected = async () => {
        if (ioBusy || exportSelection.size === 0) return;
        setIoBusy(true);
        try {
            const doc = await Context.exportSelected([...exportSelection]);
            downloadJson(doc, "vulnscout-context.json");
            if (!unmountedRef.current) setExportMenuOpen(false);
        } catch (e: any) {
            if (!unmountedRef.current) notify(e?.message || "Failed to export context.", "error");
        } finally {
            if (!unmountedRef.current) setIoBusy(false);
        }
    };

    const handleImportClick = async () => {
        if (ioBusy || !(await beforeImport())) return;
        importInputRef.current?.click();
    };

    const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        e.target.value = '';
        if (!file || ioBusy) return;
        setIoBusy(true);
        try {
            const text = await file.text();
            let parsed: unknown;
            try {
                parsed = JSON.parse(text);
            } catch {
                throw new Error("The selected file is not valid JSON.");
            }
            const result = await Context.importContext(parsed);
            if (unmountedRef.current) return;
            const total = result.imported.length + result.ignored.length + result.failed.length;
            const msg =
                `Import complete: ${result.imported.length} of ${total} imported, ` +
                `${result.ignored.length} ignored, ${result.failed.length} failed.`;
            notify(msg, result.failed.length > 0 ? "error" : "success");
            onImported(result);
        } catch (err: any) {
            if (!unmountedRef.current) notify(err?.message || "Import failed.", "error");
        } finally {
            if (!unmountedRef.current) setIoBusy(false);
        }
    };

    const toggleExportVariant = (variantId: string) => {
        setExportSelection(prev => {
            const next = new Set(prev);
            if (next.has(variantId)) next.delete(variantId);
            else next.add(variantId);
            return next;
        });
    };

    const selectAllExport = () => setExportSelection(new Set(allVariants.map(v => v.id)));
    const clearAllExport = () => setExportSelection(new Set());

    // Close the export menu on outside click
    useDismissablePopover(exportMenuOpen, exportMenuRef, useCallback(() => setExportMenuOpen(false), []), { closeOnEscape: false });

    return (
        <div className="ml-auto flex items-center gap-2">
            <button
                type="button"
                aria-label="Import context"
                onClick={() => { void handleImportClick(); }}
                disabled={ioBusy}
                className={BUTTON_TRANSFER}
            >
                <Download aria-hidden="true" className="h-4 w-4" />
                Import
            </button>
            <input
                ref={importInputRef}
                type="file"
                accept="application/json,.json"
                aria-label="Import context file"
                className="hidden"
                onChange={handleImportFile}
            />
            <div className="relative" ref={exportMenuRef}>
                <button
                    type="button"
                    aria-label="Export context"
                    aria-haspopup="true"
                    aria-expanded={exportMenuOpen}
                    onClick={() => setExportMenuOpen(o => { const next = !o; if (next) loadAllVariants(); return next; })}
                    disabled={ioBusy}
                    className={BUTTON_TRANSFER}
                >
                    <Upload aria-hidden="true" className="h-4 w-4" />
                    Export
                    <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
                </button>
                {exportMenuOpen && (
                    <div
                        role="menu"
                        className="absolute right-0 z-20 mt-2 max-h-96 w-72 overflow-auto rounded-[12px] border border-white/10 bg-neutral-900 p-3 shadow-[0_16px_40px_-12px_rgba(0,0,0,0.7)]"
                    >
                        <div className="mb-2 flex items-center justify-between">
                            <span className="text-[13px] font-semibold text-neutral-50">Select variants</span>
                            <div className="flex gap-1 text-[13px]">
                                <button type="button" onClick={selectAllExport} className={MENU_LINK}>All</button>
                                <button type="button" onClick={clearAllExport} className={MENU_LINK}>None</button>
                            </div>
                        </div>
                        {projects.length === 0 && (
                            <p className="text-[13px] text-neutral-400">No projects available.</p>
                        )}
                        {projects.map(p => {
                            const pv = allVariants.filter(v => v.project_id === p.id);
                            return (
                                <div key={p.id} className="mb-2">
                                    <p className="mb-1 mt-2 text-[11px] font-semibold uppercase tracking-[.07em] text-neutral-400">{p.name}</p>
                                    {pv.length === 0 ? (
                                        <p className="pl-2 text-[13px] text-neutral-500">No variants</p>
                                    ) : pv.map(v => (
                                        <label key={v.id} className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-[13px] text-neutral-200 hover:bg-white/5">
                                            <input
                                                className="h-4 w-4 accent-cyan-600"
                                                type="checkbox"
                                                aria-label={`Export ${p.name} / ${v.name}`}
                                                checked={exportSelection.has(v.id)}
                                                onChange={() => toggleExportVariant(v.id)}
                                            />
                                            {v.name}
                                        </label>
                                    ))}
                                </div>
                            );
                        })}
                        <button
                            type="button"
                            onClick={handleExportSelected}
                            disabled={ioBusy || exportSelection.size === 0}
                            className={`${BUTTON_PRIMARY} mt-2 w-full`}
                        >
                            {ioBusy && <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />}
                            Export selected ({exportSelection.size})
                        </button>
                    </div>
                )}
            </div>
            <HelpPopover ariaLabel="Import help" role="tooltip" buttonClassName="text-sfl-link hover:text-cyan-100" surfaceClassName="w-[320px] p-3">
                Each successful import replaces the project description shared by all its variants.
                It also replaces the matching variant’s context, except that unmarked entries
                with only Context text replace the Context text fields and preserve System and STRIDE.
                A project description and a stride_model object are required.
                In a full replacement, omitted or empty tables clear their rows.
                A null model or table fails the entry.
                Unknown projects or variants and entries marked as never configured are ignored.
                A completely blank variant requires context_configured: true to clear its destination.
                Accepts an exported file, whose projects each nest
                their variants. Uploaded codebase references are not included
                in context JSON transfers.
            </HelpPopover>
        </div>
    );
}

/** Lists the ignored and failed entries of the last import, if any. */
export function ImportDetails({ result }: Readonly<{ result: ImportResult | null }>) {
    if (!result || (result.ignored.length === 0 && result.failed.length === 0)) return null;
    return (
        <div className="space-y-3 rounded-[12px] border border-white/10 bg-zinc-700 p-4 text-[13px]">
            {result.failed.length > 0 && (
                <div>
                    <p className="mb-1 font-semibold text-red-300">Failed ({result.failed.length})</p>
                    <ul className="list-inside list-disc text-neutral-300">
                        {result.failed.map((it, i) => (
                            <li key={`f-${i}`}>{it.project_name ?? '—'} / {it.variant_name ?? '—'}: {it.reason}</li>
                        ))}
                    </ul>
                </div>
            )}
            {result.ignored.length > 0 && (
                <div>
                    <p className="mb-1 font-semibold text-amber-300">Ignored ({result.ignored.length})</p>
                    <ul className="list-inside list-disc text-neutral-300">
                        {result.ignored.map((it, i) => (
                            <li key={`i-${i}`}>{it.project_name ?? '—'} / {it.variant_name ?? '—'}: {it.reason}</li>
                        ))}
                    </ul>
                </div>
            )}
        </div>
    );
}

export default ContextTransferControls;
