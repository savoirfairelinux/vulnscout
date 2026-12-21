import { useEffect, useState } from 'react';
import ModalShell from './ModalShell';
import CompilerMetadata from './CompilerMetadata';
import { LoaderCircle, RotateCw } from 'lucide-react';
import { smallOutlineButtonClass } from '../helpers/dialogStyles';
import { filterCompilerDocuments, listCompilerMetadata } from '../handlers/dependencies';
import type { CompilerDocument } from '../handlers/dependencies';

type Props = {
    packageId: string;
    variantId?: string;
    projectId?: string;
    variantIds?: string[];
    compareVariantId?: string;
    operation?: string;
    dataRevision?: number;
    sources: string[];
    sbomDocuments: string[];
    onClose: () => void;
};

function CompilerMetadataModal({ packageId, variantId, projectId, variantIds, compareVariantId, operation,
    dataRevision, sources, sbomDocuments, onClose }: Readonly<Props>) {
    const [documents, setDocuments] = useState<CompilerDocument[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [retry, setRetry] = useState(0);
    const variantIdsKey = variantIds?.join(',');
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError('');
        listCompilerMetadata(false, variantId, projectId, variantIdsKey?.split(','), compareVariantId, operation, packageId)
            .then(result => { if (!cancelled) setDocuments(result); })
            .catch(() => { if (!cancelled) setError('Unable to load compiler flags and defines'); })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [packageId, variantId, projectId, variantIdsKey, compareVariantId, operation, dataRevision, retry]);
    const visible = filterCompilerDocuments(documents, sources, sbomDocuments);
    return <ModalShell isOpen title={`Compiler flags and defines: ${packageId}`} onClose={onClose} size="large">
        {loading ? <p role="status" className="flex items-center gap-2 text-[14px] text-neutral-300"><LoaderCircle aria-hidden="true" size={16} className="animate-spin text-cyan-300" />Loading compiler flags and defines...</p>
            : error ? <div role="alert" className="flex items-center gap-3 rounded-[10px] border border-red-500/40 bg-red-950/40 px-3 py-2 text-[13px] text-red-200">{error} <button type="button" className={smallOutlineButtonClass} onClick={() => setRetry(value => value + 1)}><RotateCw aria-hidden="true" size={14} />Retry</button></div>
                : visible.length ? <CompilerMetadata documents={visible} packageId={packageId} />
                    : <p className="py-12 text-center text-[14px] text-neutral-400">No compiler flags or defines recorded for the selected scope.</p>}
    </ModalShell>;
}

export default CompilerMetadataModal;
