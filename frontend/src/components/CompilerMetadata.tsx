import type { DependencyDocument } from '../handlers/dependencies';
import { dialogPanelClass, monoChipClass } from '../helpers/dialogStyles';

function CompilerMetadata({ documents, packageId }: Readonly<{
    documents: Pick<DependencyDocument, 'id' | 'source_name' | 'variant_name' | 'build_targets'>[];
    packageId: string;
}>) {
    const sources = documents.flatMap(document => (document.build_targets ?? [])
        .filter(target => target.package_ids.includes(packageId))
        .map(target => ({ document, target })));
    if (!sources.length) return null;
    return <div className="space-y-3 text-[13px] text-neutral-200">
        <p className="text-neutral-400">Declared by the Zephyr SBOM, grouped by build target and language.</p>
        {sources.map(({ document, target }) => <section key={`${document.id}:${target.id}`}
            aria-label={`Build target ${target.name}`} className={`${dialogPanelClass} space-y-1 p-4`}>
            <h3 className="text-[14px] font-semibold text-neutral-50">Build target: {target.name}</h3>
            <p className="break-all font-mono text-[12px] text-neutral-400">{target.id}</p>
            <p className="text-neutral-300">Source: {document.source_name} · Variant: {document.variant_name}</p>
            {target.languages.map(language => <section key={language.language} aria-label={`Language ${language.language}`} className="mt-3 border-t border-white/10 pt-3">
                <h4 className="font-semibold text-neutral-100">Language: {language.language}</h4>
                {(['flags', 'defines'] as const).map(kind => <div key={kind} className="mt-2">
                    <p className="mb-1 text-[11px] font-semibold uppercase tracking-[.07em] text-neutral-400">{kind === 'flags' ? 'Compiler flags' : 'Compiler defines'}</p>
                    {language[kind].length ? language[kind].map((value, index) =>
                        <pre key={index} className={`${monoChipClass} my-1 mr-1.5 max-h-48 max-w-full overflow-auto whitespace-pre-wrap break-all`}>
                            <code>{value}</code>
                        </pre>) : <p className="text-neutral-400">Not recorded</p>}
                </div>)}
            </section>)}
        </section>)}
    </div>;
}

export default CompilerMetadata;
