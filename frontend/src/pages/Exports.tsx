import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useInRouterContext } from "react-router-dom";
import { Settings } from "lucide-react";
import ExportWizard from "../components/ExportWizard";
import type { ExportDocument } from "../components/ExportWizard";
import Projects from "../handlers/project";
import type { Project } from "../handlers/project";
import Variants from "../handlers/variant";
import type { Variant } from "../handlers/variant";
import type { AgentViewContext } from "../types/agent";
import { SETTINGS_PATHS } from "../routes";

const settingsLinkClass = "rounded font-semibold text-neutral-50 underline underline-offset-2 hover:text-sfl-link focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light";

function CustomReportsSettingsLink() {
    const label = <>Settings &rsaquo; Custom reports &amp; assets</>;
    // The page is also rendered without a router (unit tests); fall back to a plain link there.
    return useInRouterContext()
        ? <Link to={SETTINGS_PATHS.customExport} className={settingsLinkClass}>{label}</Link>
        : <a href={SETTINGS_PATHS.customExport} className={settingsLinkClass}>{label}</a>;
}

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

type Props = {
    onAgentContextChange?: (context: AgentViewContext) => void;
    projectId?: string;
    variantId?: string;
    variantIds?: string[];
};

function Exports({ projectId, onAgentContextChange }: Readonly<Props>) {
    const [documents, setDocuments] = useState<ExportDocument[]>([]);
    const [projects, setProjects] = useState<Project[]>([]);
    const [variants, setVariants] = useState<Variant[]>([]);
    const variantLoadGeneration = useRef(0);

    const loadDocuments = useCallback(() => {
        fetch(import.meta.env.VITE_API_URL + "/api/documents", { mode: "cors" })
            .then(response => response.json())
            .then(data => setDocuments(Array.isArray(data) ? data.flatMap(asExportDocument) : []))
            .catch(error => {
                console.error("Error:", error);
                setDocuments([]);
            });
    }, []);

    useEffect(() => loadDocuments(), [loadDocuments]);
    useEffect(() => {
        Projects.list().then(setProjects).catch(() => setProjects([]));
    }, []);
    useEffect(() => {
        const generation = ++variantLoadGeneration.current;
        setVariants([]);
        if (!projectId) {
            return;
        }
        Variants.list(projectId)
            .then(result => {
                if (generation === variantLoadGeneration.current) setVariants(result);
            })
            .catch(() => {
                if (generation === variantLoadGeneration.current) setVariants([]);
            });
    }, [projectId]);

    const project = projects.find(current => current.id === projectId);

    return <div className="w-full space-y-6">
        <div>
            <h1 className="text-[24px] font-bold leading-tight tracking-tight text-neutral-50">Export</h1>
            <p className="mt-1 text-[14px] text-neutral-300">Generate reports and SBOM files for the selected project.</p>
        </div>

        <div className="flex items-center gap-3 rounded-[14px] border border-sky-700/50 bg-sky-950/40 px-4 py-3 text-[14px] text-neutral-100">
            <span aria-hidden="true" className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-cyan-900/70 text-sfl-light">
                <Settings size={16} strokeWidth={2} />
            </span>
            <p>Custom report templates and their image assets can be managed from <CustomReportsSettingsLink />.</p>
        </div>

        <ExportWizard
            onAgentContextChange={onAgentContextChange}
            isOpen={true}
            embedded={true}
            project={project}
            variants={variants}
            documents={documents}
        />
    </div>;
}

export default Exports;
