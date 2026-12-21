import type { AssessmentTargetPair } from '../handlers/assessments';
import type { Variant } from '../handlers/variant';
import { formatPkgId } from '../helpers/pkgId';
import { ghostButtonClass, outlineButtonClass } from '../helpers/overviewStyles';

type Props = {
    variants: Variant[];
    packages: string[];
    variantPackageMap: Record<string, string[]>;
    selectedTargets: AssessmentTargetPair[];
    onChange: (targets: AssessmentTargetPair[]) => void;
};

const pairKey = (variantId: string, pkg: string) => JSON.stringify([variantId, pkg]);

/** Stack every label in one grid cell so toggling text never changes the width. */
function StableLabel({ shown, labels }: Readonly<{ shown: string; labels: string[] }>) {
    return (
        <span className="inline-grid">
            {labels.map(label => (
                <span
                    key={label}
                    aria-hidden={label === shown ? undefined : true}
                    className={`col-start-1 row-start-1 ${label === shown ? '' : 'invisible'}`}
                >
                    {label}
                </span>
            ))}
        </span>
    );
}

/** Select exact observed (variant, package) pairs without implying a cross-product. */
export default function TargetPairSelector({
    variants, packages, variantPackageMap, selectedTargets, onChange,
}: Readonly<Props>) {
    const selectedKeys = new Set(selectedTargets.flatMap(target =>
        target.variant_id ? [pairKey(target.variant_id, target.package)] : []
    ));

    const compatibleKeys = variants.flatMap(variant => packages.flatMap(pkg =>
        (variantPackageMap[variant.id] ?? []).includes(pkg)
            ? [pairKey(variant.id, pkg)]
            : []
    ));

    const emit = (nextKeys: Set<string>) => {
        onChange(variants.flatMap(variant => packages.flatMap(packageId =>
            nextKeys.has(pairKey(variant.id, packageId))
                ? [{ variant_id: variant.id, package: packageId }]
                : []
        )));
    };

    const setKeys = (keys: string[], checked: boolean) => {
        const nextKeys = new Set(selectedKeys);
        for (const key of keys) {
            if (checked) nextKeys.add(key);
            else nextKeys.delete(key);
        }
        emit(nextKeys);
    };

    const allSelected = (keys: string[]) =>
        keys.length > 0 && keys.every(key => selectedKeys.has(key));

    return (
        <div className="mt-3 rounded-[12px] border border-white/10 bg-white/[0.02] p-4">
            <div className="mb-3 flex items-start justify-between gap-3">
                <div>
                    <p className="text-[14px] font-semibold text-neutral-100">Apply to exact targets:</p>
                    <p className="text-[13px] text-neutral-400">
                        Select each valid variant and package pair independently.
                    </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                    <span className="text-[13px] tabular-nums text-neutral-300">{selectedKeys.size} selected</span>
                    <button
                        type="button"
                        disabled={compatibleKeys.length === 0}
                        onClick={() => setKeys(compatibleKeys, true)}
                        className={`${outlineButtonClass} !h-8 !px-3 !text-[13px]`}
                    >
                        Select all
                    </button>
                    <button
                        type="button"
                        disabled={selectedKeys.size === 0}
                        onClick={() => emit(new Set())}
                        className={`${ghostButtonClass} !h-8 !px-3 !text-[13px]`}
                    >
                        Deselect all
                    </button>
                </div>
            </div>
            <div className="overflow-x-auto rounded-[10px] border border-white/10">
                <table className="w-full border-collapse text-[13px]">
                    <thead className="bg-slate-700 text-neutral-200">
                        <tr>
                            <th className="sticky left-0 bg-slate-700 px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-[.07em]">Variant</th>
                            {packages.map(pkg => {
                                const packageKeys = variants.flatMap(variant =>
                                    (variantPackageMap[variant.id] ?? []).includes(pkg)
                                        ? [pairKey(variant.id, pkg)]
                                        : []
                                );
                                const selected = allSelected(packageKeys);
                                return (
                                    <th key={pkg} className="min-w-36 px-3 py-2 text-center font-medium">
                                        <div className="font-mono">{formatPkgId(pkg)}</div>
                                        <button
                                            type="button"
                                            disabled={packageKeys.length === 0}
                                            onClick={() => setKeys(packageKeys, !selected)}
                                            aria-label={`${selected ? 'Deselect' : 'Select'} all for package ${formatPkgId(pkg)}`}
                                            className="mt-1 text-[12px] font-normal text-sfl-link hover:underline disabled:cursor-not-allowed disabled:text-neutral-500 disabled:no-underline"
                                        >
                                            <StableLabel shown={selected ? 'Deselect column' : 'Select column'} labels={['Select column', 'Deselect column']} />
                                        </button>
                                    </th>
                                );
                            })}
                        </tr>
                    </thead>
                    <tbody>
                        {variants.map(variant => {
                            const variantKeys = packages.flatMap(pkg =>
                                (variantPackageMap[variant.id] ?? []).includes(pkg)
                                    ? [pairKey(variant.id, pkg)]
                                    : []
                            );
                            const rowSelected = allSelected(variantKeys);
                            return (<tr key={variant.id} className="border-t border-white/10">
                                <th className="sticky left-0 bg-zinc-800 px-3 py-2 text-left font-medium text-neutral-100">
                                    <div>{variant.name}</div>
                                    <button
                                        type="button"
                                        disabled={variantKeys.length === 0}
                                        onClick={() => setKeys(variantKeys, !rowSelected)}
                                        aria-label={`${rowSelected ? 'Deselect' : 'Select'} all for variant ${variant.name}`}
                                        className="mt-1 text-left text-[12px] font-normal text-sfl-link hover:underline disabled:cursor-not-allowed disabled:text-neutral-500 disabled:no-underline"
                                    >
                                        <StableLabel shown={rowSelected ? 'Deselect row' : 'Select row'} labels={['Select row', 'Deselect row']} />
                                    </button>
                                </th>
                                {packages.map(pkg => {
                                    const compatible = (variantPackageMap[variant.id] ?? []).includes(pkg);
                                    const selected = selectedKeys.has(pairKey(variant.id, pkg));
                                    return (
                                        <td key={pkg} className="px-3 py-2 text-center">
                                            <label
                                                className={[
                                                    'inline-flex min-w-24 items-center justify-center gap-2 rounded-[8px] border px-2 py-1.5 transition-colors',
                                                    selected
                                                        ? 'border-sfl-light/80 bg-cyan-900/40 text-neutral-50'
                                                        : 'border-white/15 bg-white/[0.03] text-neutral-300',
                                                    compatible
                                                        ? 'cursor-pointer hover:border-white/40'
                                                        : 'cursor-not-allowed opacity-35',
                                                ].join(' ')}
                                                title={compatible
                                                    ? `Apply to ${variant.name} and ${formatPkgId(pkg)}`
                                                    : 'This package is not available in this variant'}
                                            >
                                                <input
                                                    type="checkbox"
                                                    aria-label={`${variant.name} / ${formatPkgId(pkg)}`}
                                                    checked={selected}
                                                    disabled={!compatible}
                                                    onChange={event => setKeys(
                                                        [pairKey(variant.id, pkg)], event.target.checked)}
                                                    className="h-4 w-4 accent-cyan-600"
                                                />
                                                {compatible
                                                    ? <StableLabel shown={selected ? 'Selected' : 'Select'} labels={['Select', 'Selected']} />
                                                    : <span>Unavailable</span>}
                                            </label>
                                        </td>
                                    );
                                })}
                            </tr>);
                        })}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
