import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { CloudUpload, FileText, Image as ImageIcon, Loader2, X } from "lucide-react";
import type { ExportDocument } from "./ExportWizard";
import { exportCardClass, extensionBadgeClass, fileExtension } from "../helpers/exportStyles";

const assetExtensions = new Set(["png", "jpg", "jpeg", "gif", "webp"]);
const templateAccept = ".adoc,.asciidoc,.html,.htm,.md,.markdown,.csv,.txt,.json,.xml,.tex,.j2,.jinja,.jinja2";
const assetAccept = ".png,.jpg,.jpeg,.gif,.webp";

const asExportDocument = (data: any): ExportDocument | [] => {
    if (typeof data !== "object" || typeof data?.id !== "string") return [];
    return {
        id: data.id,
        category: Array.isArray(data.category)
            ? data.category.filter((entry: any) => typeof entry === "string")
            : [],
        extension: typeof data.extension === "string"
            ? data.extension
            : data.id.split(".").at(-1) ?? "unk",
    };
};

function FileListCard({ id, title, icon, emptyIcon, emptyText, files }: Readonly<{
    id: string; title: string; icon: ReactNode; emptyIcon: ReactNode; emptyText: string; files: ExportDocument[];
}>) {
    return (
        <section className={`${exportCardClass} overflow-hidden`} aria-labelledby={id}>
            <div className="flex items-center gap-3 border-b border-white/10 px-5 py-4">
                <span aria-hidden="true" className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-cyan-900/70 text-cyan-200">{icon}</span>
                <h2 id={id} aria-label={`${title} (${files.length})`} className="flex min-w-0 flex-1 items-center gap-3 text-[15px] font-semibold text-neutral-50">
                    <span className="truncate">{title}</span>
                    <span className="ml-auto rounded-full bg-white/10 px-2 py-px text-[12px] font-semibold tabular-nums text-neutral-300">{files.length}</span>
                </h2>
            </div>
            <ul className="max-h-60 space-y-3 overflow-y-auto px-5 py-4">
                {files.map(file => <li key={file.id} className="flex min-w-0 items-center gap-3">
                    <span className={extensionBadgeClass(fileExtension(file.id))}>{fileExtension(file.id) || "file"}</span>
                    <span className="truncate font-mono text-[13px] text-neutral-100">{file.id}</span>
                </li>)}
                {files.length === 0 && <li className="flex flex-col items-center gap-3 py-6 text-[14px] text-neutral-400">
                    <span aria-hidden="true" className="flex h-10 w-10 items-center justify-center rounded-[10px] bg-white/10 text-neutral-300">{emptyIcon}</span>
                    <span>{emptyText}</span>
                </li>}
            </ul>
        </section>
    );
}

export default function CustomExportContentManager() {
    const [documents, setDocuments] = useState<ExportDocument[]>([]);
    const [dragActive, setDragActive] = useState(false);
    const [uploading, setUploading] = useState(false);
    const [uploadError, setUploadError] = useState<string | null>(null);
    const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);
    const fileInputRef = useRef<HTMLInputElement>(null);

    const loadDocuments = useCallback(() => {
        fetch(import.meta.env.VITE_API_URL + "/api/documents", { mode: "cors" })
            .then(response => response.json())
            .then(data => setDocuments(Array.isArray(data) ? data.flatMap(asExportDocument) : []))
            .catch(() => setDocuments([]));
    }, []);

    useEffect(() => loadDocuments(), [loadDocuments]);

    const upload = useCallback((file: File) => {
        const extension = file.name.split(".").pop()?.toLowerCase() ?? "";
        const isAsset = assetExtensions.has(extension);
        const body = new FormData();
        body.append("file", file);
        setUploadError(null);
        setUploadSuccess(null);
        setUploading(true);
        fetch(import.meta.env.VITE_API_URL + `/api/documents/${isAsset ? "assets" : "templates"}`, {
            mode: "cors",
            method: "POST",
            body,
        })
            .then(async response => {
                const data = await response.json().catch(() => ({}));
                if (!response.ok) {
                    throw new Error(data?.error || `${isAsset ? "Upload" : "Import"} failed (${response.status})`);
                }
                setUploadSuccess(isAsset
                    ? `Uploaded "${data?.name ?? file.name}".`
                    : `Imported "${data?.id ?? file.name}".`);
                loadDocuments();
            })
            .catch(reason => setUploadError(reason instanceof Error ? reason.message : String(reason)))
            .finally(() => setUploading(false));
    }, [loadDocuments]);

    const onFilesSelected = useCallback((files: FileList | null) => {
        if (files?.[0]) upload(files[0]);
    }, [upload]);

    const customReports = documents.filter(document => document.category.includes("custom"));
    const assets = documents.filter(document => document.category.includes("assets"));

    return <div className="space-y-5">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <FileListCard id="custom-reports-heading" title="Custom reports" files={customReports}
                icon={<FileText size={18} strokeWidth={2} />} emptyIcon={<FileText size={18} strokeWidth={2} />} emptyText="No custom reports installed." />
            <FileListCard id="custom-assets-heading" title="Custom assets" files={assets}
                icon={<ImageIcon size={18} strokeWidth={2} />} emptyIcon={<ImageIcon size={18} strokeWidth={2} />} emptyText="No custom assets installed." />
        </div>

        <input ref={fileInputRef} type="file" className="hidden" accept={`${templateAccept},${assetAccept}`} onChange={event => { onFilesSelected(event.target.files); event.target.value = ""; }} />
        <button
            type="button"
            onClick={() => !uploading && fileInputRef.current?.click()}
            onDragOver={event => { event.preventDefault(); setDragActive(true); }}
            onDragEnter={event => { event.preventDefault(); setDragActive(true); }}
            onDragLeave={event => { event.preventDefault(); setDragActive(false); }}
            onDrop={event => { event.preventDefault(); setDragActive(false); onFilesSelected(event.dataTransfer.files); }}
            aria-label="Upload a custom report or asset"
            className={[
                "flex w-full cursor-pointer flex-col items-center justify-center gap-3 rounded-[14px] border-2 border-dashed px-6 py-10 text-center transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 focus-visible:ring-offset-neutral-800",
                dragActive ? "border-sky-400 bg-sky-900/40" : "border-cyan-700/60 bg-cyan-950/20 hover:border-sfl-light/70 hover:bg-cyan-950/40",
                uploading ? "cursor-wait" : "",
            ].join(" ")}
            disabled={uploading}
        >
            <span aria-hidden="true" className="flex h-12 w-12 items-center justify-center rounded-[12px] bg-cyan-900/50 text-sfl-light">
                {uploading ? <Loader2 size={22} strokeWidth={2} className="animate-spin" /> : <CloudUpload size={22} strokeWidth={2} />}
            </span>
            <span className={`text-[15px] font-semibold ${uploading ? "text-neutral-300" : "text-neutral-50"}`}>{uploading ? "Uploading file..." : "Drag and drop a custom report or asset here, or click to browse"}</span>
            <span className="text-[13px] leading-6 text-neutral-400">
                <span className="block">Reports: <span className="font-mono">.adoc .html .md .csv .txt .json .xml .tex .j2</span></span>
                <span className="block">Assets: <span className="font-mono">.png .jpg .webp .gif</span></span>
            </span>
        </button>

        {uploadError && <div role="alert" className="rounded-[12px] border border-red-700/70 bg-red-950/60 px-4 py-3 text-[14px] text-red-200">{uploadError}</div>}
        {uploadSuccess && <div role="status" className="flex items-center justify-between gap-2 rounded-[12px] border border-emerald-700/70 bg-emerald-950/60 py-2 pl-4 pr-2 text-[14px] text-emerald-200">
            <span>{uploadSuccess}</span>
            <button type="button" onClick={() => setUploadSuccess(null)} aria-label="Dismiss message" className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-emerald-200/80 transition-colors hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"><X aria-hidden="true" size={16} strokeWidth={2} /></button>
        </div>}
    </div>;
}
