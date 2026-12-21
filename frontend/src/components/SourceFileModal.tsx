import { useEffect, useMemo, useState } from 'react';
import { FileText, LoaderCircle, Search } from 'lucide-react';
import Packages, { hasCompilationEvidence, isArtifactFile, type SourceFile } from '../handlers/packages';
import ModalShell, { ModalButton } from './ModalShell';
import { fieldLabelClass, inputClass, outlineButtonClass, selectClass } from '../helpers/overviewStyles';
import { detailsSummaryClass, dialogPanelClass } from '../helpers/dialogStyles';

type Props = {
    packageId: string;
    variantId?: string;
    projectId?: string;
    variantIds?: string[];
    compareVariantId?: string;
    operation?: string;
    dataRevision?: number;
    onClose: () => void;
};

type EvidenceFilter = 'all' | 'compiled' | 'build' | 'listed' | 'artifact';

const fileKey = (file: SourceFile) => JSON.stringify([
    file.document_id, file.spdx_id, file.variant_id, file.scan_id,
]);

function evidenceKind(file: SourceFile): Exclude<EvidenceFilter, 'all'> {
    return isArtifactFile(file) ? 'artifact'
        : hasCompilationEvidence(file) ? 'compiled' : file.builds.length > 0 ? 'build' : 'listed';
}

function EvidenceBadge({ kind }: Readonly<{ kind: Exclude<EvidenceFilter, 'all'> }>) {
    const styles = {
        compiled: 'bg-emerald-500/15 text-emerald-300',
        build: 'bg-amber-500/15 text-amber-300',
        listed: 'bg-white/10 text-neutral-300',
        artifact: 'bg-cyan-500/15 text-cyan-200',
    };
    const labels = {
        compiled: 'Compilation recorded', build: 'Other build input', listed: 'Listed only', artifact: 'Binary / output',
    };
    return <span className={`inline-flex shrink-0 rounded-md px-2 py-0.5 text-[12px] font-semibold ${styles[kind]}`}>{labels[kind]}</span>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function propertyLabel(key: string): string {
    const label = key.replace(/^software_/, '').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ');
    return label.charAt(0).toUpperCase() + label.slice(1);
}

function PropertyValue({ value }: Readonly<{ value: unknown }>) {
    if (value === null || value === undefined || value === '') return <span className="text-neutral-500">Not recorded</span>;
    if (Array.isArray(value)) {
        return value.length > 0
            ? <ul className="space-y-2">{value.map((item, index) =>
                <li key={index}><PropertyValue value={item} /></li>)}</ul>
            : <span className="text-neutral-500">None recorded</span>;
    }
    if (isRecord(value)) {
        return <dl className="space-y-2">{Object.entries(value).map(([key, item]) =>
            <div key={key}>
                <dt className="text-[12px] text-neutral-400">{propertyLabel(key)}</dt>
                <dd className="whitespace-pre-wrap break-all"><PropertyValue value={item} /></dd>
            </div>)}</dl>;
    }
    return <>{String(value)}</>;
}

function FileDetails({ file }: Readonly<{ file: SourceFile }>) {
    const hashes = [file.properties.verifiedUsing, file.properties.checksums]
        .flatMap(value => Array.isArray(value) ? value.filter(isRecord) : []);
    const properties = Object.entries(file.properties).filter(([key]) =>
        !['name', 'fileName', 'spdxId', 'SPDXID', 'type', 'verifiedUsing', 'checksums', 'creationInfo'].includes(key));

    return <section aria-label="File details" className="min-w-0 space-y-5 p-5 text-[13px]">
        <div>
            <div className="mb-2 flex flex-wrap items-center gap-2">
                <h3 className="font-mono text-[16px] font-semibold text-neutral-50">{file.path.split('/').pop() || file.path}</h3>
                <EvidenceBadge kind={evidenceKind(file)} />
            </div>
            <p className="break-all font-mono text-[12px] text-neutral-400">{file.path}</p>
        </div>
        <dl className={`${dialogPanelClass} grid gap-4 p-4 sm:grid-cols-2`}>
            <div><dt className="text-neutral-400">SBOM document</dt><dd className="mt-1 break-all">{file.document_name}</dd></div>
            <div><dt className="text-neutral-400">Variant</dt><dd className="mt-1 break-all">{file.variant_name}</dd></div>
        </dl>
        <section aria-label="File hashes" className="space-y-3">
            <h4 className="text-[14px] font-semibold text-neutral-100">Hashes</h4>
            {hashes.length > 0 ? <dl className="space-y-3">{hashes.map((hash, index) => <div key={index}>
                <dt className="text-xs font-semibold uppercase text-neutral-400"><PropertyValue value={hash.algorithm} /></dt>
                <dd className="mt-1 break-all rounded-[8px] bg-neutral-950/70 p-2 font-mono text-[12px]">
                    <PropertyValue value={hash.hashValue ?? hash.checksumValue} />
                </dd>
            </div>)}</dl> : <p className="text-[13px] text-neutral-400">No hashes recorded.</p>}
        </section>
        <section aria-label="Build evidence" className="space-y-3">
            <h4 className="text-[14px] font-semibold text-neutral-100">Build evidence</h4>
            <p className="text-[13px] text-neutral-400">
                {evidenceKind(file) === 'artifact'
                    ? 'This is a recorded binary or output artifact, not evidence of compiled source. Its package association cannot enable CVE source exclusion.'
                    : evidenceKind(file) === 'compiled'
                    ? 'A compiler target records this file as an input. This does not prove inclusion in the final firmware.'
                    : evidenceKind(file) === 'build'
                        ? 'This file is an input to a build task, such as a recipe or packaging step. Compilation is not proven.'
                        : 'The SBOM lists this file, but no build task links it to compilation.'}
            </p>
            {file.builds.map((build, index) => {
                const parameters = Array.isArray(build.parameters) ? build.parameters : [];
                return <div key={index} className={`${dialogPanelClass} space-y-3 p-4`}>
                    <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-semibold" title={typeof build.spdx_id === 'string' ? build.spdx_id : undefined}>
                            {typeof build.spdx_id === 'string' ? build.spdx_id.split('/').pop() : `Build task ${index + 1}`}
                        </span>
                        <EvidenceBadge kind={isArtifactFile(file) ? 'artifact' : build.compiled === true ? 'compiled' : 'build'} />
                    </div>
                    <dl className="space-y-3">
                        {typeof build.build_type === 'string' && <div>
                            <dt className="text-[12px] text-neutral-400">Build type</dt>
                            <dd className="break-all">{build.build_type}</dd>
                        </div>}
                        {typeof build.document_name === 'string' && <div>
                            <dt className="text-[12px] text-neutral-400">SBOM document</dt>
                            <dd className="break-all">{build.document_name}</dd>
                        </div>}
                        <div>
                            <dt className="mb-1 text-[12px] text-neutral-400">Outputs</dt>
                            <dd>{Array.isArray(build.outputs) && build.outputs.length > 0
                                ? <ul className="space-y-1">{build.outputs.map((output, outputIndex) =>
                                    <li key={outputIndex} className="break-all font-mono text-[12px]"
                                        title={typeof output === 'string' ? output : undefined}>
                                        {typeof output === 'string' ? output.split('/').pop() || output : <PropertyValue value={output} />}
                                    </li>)}</ul>
                                : <span className="text-neutral-400">No outputs recorded.</span>}</dd>
                        </div>
                    </dl>
                    {parameters.length > 0 && <details className="border-t border-white/10 pt-3">
                        <summary className={`${detailsSummaryClass} text-[13px] text-sfl-link`}>Build parameters ({parameters.length})</summary>
                        <dl className="mt-3 space-y-3">{parameters.map((parameter, parameterIndex) => <div key={parameterIndex}>
                            <dt className="mb-1 break-all text-[12px] text-neutral-400">
                                {isRecord(parameter) && typeof parameter.key === 'string' ? parameter.key : `Parameter ${parameterIndex + 1}`}
                            </dt>
                            <dd className="whitespace-pre-wrap break-all font-mono text-[12px]">
                                <PropertyValue value={isRecord(parameter) && 'value' in parameter ? parameter.value : parameter} />
                            </dd>
                        </div>)}</dl>
                    </details>}
                </div>;
            })}
        </section>
        <section aria-label="File properties" className="space-y-3">
            <h4 className="text-[14px] font-semibold text-neutral-100">File properties</h4>
            {properties.length > 0 ? <dl className="space-y-4">{properties.map(([key, value]) => <div key={key}>
                <dt className="mb-1 text-neutral-400">{propertyLabel(key)}</dt>
                <dd className="whitespace-pre-wrap break-all"><PropertyValue value={value} /></dd>
            </div>)}</dl> : <p className="text-[13px] text-neutral-400">No additional properties recorded.</p>}
        </section>
        <details className={`${dialogPanelClass} p-4`}>
            <summary className={detailsSummaryClass}>Technical identifiers and original data</summary>
            <dl className="my-4 space-y-3">
                <div><dt className="text-neutral-400">Import scan</dt><dd className="break-all font-mono text-[12px]">{file.scan_id}</dd></div>
                <div><dt className="text-neutral-400">SPDX ID</dt><dd className="break-all font-mono text-[12px]">{file.spdx_id}</dd></div>
            </dl>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-[8px] bg-neutral-950/70 p-3 font-mono text-[12px]">
                {JSON.stringify({ properties: file.properties, builds: file.builds }, null, 2)}
            </pre>
        </details>
    </section>;
}

export default function SourceFileModal({ packageId, variantId, projectId, variantIds, compareVariantId,
    operation, dataRevision, onClose }: Readonly<Props>) {
    const [files, setFiles] = useState<SourceFile[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [search, setSearch] = useState('');
    const [evidence, setEvidence] = useState<EvidenceFilter>('all');
    const [documentId, setDocumentId] = useState('');
    const [selectedKey, setSelectedKey] = useState('');
    const [retry, setRetry] = useState(0);
    const variantIdsKey = variantIds?.join(',');
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError('');
        setFiles([]);
        setSearch('');
        setEvidence('all');
        setDocumentId('');
        setSelectedKey('');
        Packages.sourceFiles(packageId, variantId, projectId, variantIdsKey?.split(','), compareVariantId, operation)
            .then(result => {
                if (!cancelled) {
                    setFiles(result.files);
                }
            })
            .catch(reason => {
                if (!cancelled) setError(reason instanceof Error ? reason.message : 'Unable to load recorded files');
            })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [packageId, variantId, projectId, variantIdsKey, compareVariantId, operation, dataRevision, retry]);
    const documents = useMemo(() => [...new Map(files.map(file => [
        file.document_id, file.document_name,
    ])).entries()].sort(([, left], [, right]) => left.localeCompare(right)), [files]);
    const visible = useMemo(() => files.filter(file =>
        `${file.path} ${file.document_name} ${file.variant_name}`.toLowerCase().includes(search.trim().toLowerCase())
        && (evidence === 'all' || evidenceKind(file) === evidence)
        && (!documentId || file.document_id === documentId))
        .sort((left, right) => left.path.localeCompare(right.path)
            || left.document_name.localeCompare(right.document_name)
            || left.variant_name.localeCompare(right.variant_name)), [files, search, evidence, documentId]);
    const selected = visible.find(file => fileKey(file) === selectedKey) ?? visible[0];
    const compiledCount = new Set(files.filter(hasCompilationEvidence).map(file => file.path)).size;
    const hasFilters = search !== '' || evidence !== 'all' || documentId !== '';
    const resetFilters = () => { setSearch(''); setEvidence('all'); setDocumentId(''); };

    return <ModalShell isOpen title={`Recorded Files: ${packageId}`} size="fullscreen" onClose={onClose}
        subtitle="Explore file provenance and distinguish compilation evidence, binaries/outputs, and listed or recipe inputs."
        icon={<FileText aria-hidden="true" size={18} className="text-cyan-300" />}
        testId="source-file-modal" contentClassName="flex flex-1 flex-col min-h-0">
        <div className="flex flex-col text-neutral-200 lg:min-h-0 lg:flex-1">
            {loading && <p role="status" className="m-auto flex items-center gap-2 p-8 text-[14px] text-neutral-300"><LoaderCircle aria-hidden="true" size={16} className="animate-spin text-cyan-300" />Loading recorded files...</p>}
            {error && <div role="alert" className="m-auto space-y-4 p-8 text-center">
                <h3 className="text-[15px] font-semibold text-neutral-50">Unable to load recorded files</h3>
                <p className="text-[13px] text-red-300">{error}</p>
                <ModalButton onClick={() => setRetry(value => value + 1)}>Retry</ModalButton>
            </div>}
            {!loading && !error && <>
                <div className="mb-4 flex shrink-0 flex-wrap gap-x-8 gap-y-2 text-[13px] text-neutral-300">
                    <p><strong className="mr-1 text-[20px] font-bold text-neutral-50 tabular-nums">{files.length}</strong> recorded files</p>
                    <p><strong className="mr-1 text-[20px] font-bold text-emerald-300 tabular-nums">{compiledCount}</strong> compiled source paths</p>
                    <p><strong className="mr-1 text-[20px] font-bold text-neutral-50 tabular-nums">{documents.length}</strong> SBOM documents</p>
                </div>
                {files.length === 0 ? <p className="m-auto p-8 text-[14px] text-neutral-400">
                    No files are recorded for this package in the selected SBOMs.
                </p> : <>
                    <div className="mb-3 flex shrink-0 flex-wrap items-end gap-3">
                        <label className="min-w-[12rem] flex-1">
                            <span className={fieldLabelClass}>Search files</span>
                            <span className="relative block">
                                <Search aria-hidden="true" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-neutral-500" />
                                <input aria-label="Filter recorded files" value={search}
                                    onChange={event => setSearch(event.target.value)} placeholder="Path, document, or variant..."
                                    className={`${inputClass} pl-9`} />
                            </span>
                        </label>
                        <label>
                            <span className={fieldLabelClass}>Build evidence</span>
                            <select aria-label="Filter by build evidence" value={evidence}
                                onChange={event => {
                                    const value = event.target.value;
                                    if (value === 'all' || value === 'compiled' || value === 'build' || value === 'listed'
                                        || value === 'artifact') setEvidence(value);
                                }} className={`${selectClass} w-auto`}>
                                <option value="all">All evidence</option>
                                <option value="compiled">Compilation recorded</option>
                                <option value="build">Other build input</option>
                                <option value="listed">Listed only</option>
                                <option value="artifact">Binary / output</option>
                            </select>
                        </label>
                        <label className="min-w-0 max-w-full">
                            <span className={fieldLabelClass}>SBOM document</span>
                            <select aria-label="Filter by SBOM document" value={documentId}
                                onChange={event => setDocumentId(event.target.value)} className={`${selectClass} w-auto max-w-full`}>
                                <option value="">All documents</option>
                                {documents.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
                            </select>
                        </label>
                        {hasFilters && <button type="button" className={outlineButtonClass} onClick={resetFilters}>Clear filters</button>}
                    </div>
                    <p role="status" className="mb-3 shrink-0 text-[12px] text-neutral-400">
                        Showing {visible.length} of {files.length} file records
                    </p>
                    {visible.length === 0 ? <div className="m-auto space-y-3 p-8 text-center">
                        <p className="text-[14px] text-neutral-300">No recorded files match these filters.</p>
                        <ModalButton onClick={resetFilters}>Reset filters</ModalButton>
                    </div> : <div className="grid shrink-0 rounded-[12px] border border-white/10 bg-zinc-800/70 lg:min-h-0 lg:flex-1 lg:shrink lg:grid-cols-[minmax(18rem,2fr)_minmax(0,3fr)] lg:overflow-hidden">
                        <div className="max-h-56 overflow-y-auto border-b border-white/10 lg:max-h-none lg:border-b-0 lg:border-r">
                            <ul aria-label="Recorded files">
                                {visible.map(file => <li key={fileKey(file)}>
                                    <button type="button" aria-label={`Inspect ${file.path} in ${file.document_name} (${file.variant_name})`}
                                        aria-pressed={selected && fileKey(selected) === fileKey(file)}
                                        onClick={() => setSelectedKey(fileKey(file))}
                                        className={`w-full border-b border-white/[0.06] px-4 py-3 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sfl-light ${selected && fileKey(selected) === fileKey(file)
                                            ? 'bg-cyan-900/50 shadow-[inset_3px_0_0_0] shadow-cyan-400'
                                            : 'hover:bg-white/[0.04]'}`}>
                                        <span className="mb-1.5 block break-all font-mono text-[12px] text-neutral-100">{file.path}</span>
                                        <span className="flex flex-wrap items-center gap-2">
                                            <EvidenceBadge kind={evidenceKind(file)} />
                                            <span className="break-all text-[12px] text-neutral-400">{file.document_name} / {file.variant_name}</span>
                                        </span>
                                    </button>
                                </li>)}
                            </ul>
                        </div>
                        <div key={selected && fileKey(selected)} className="min-w-0 lg:overflow-y-auto">
                            {selected && <FileDetails file={selected} />}
                        </div>
                    </div>}
                </>}
            </>}
        </div>
    </ModalShell>;
}
