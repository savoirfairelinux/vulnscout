import type { Variant } from '../handlers/variant';
import FileInputButton from './FileInputButton';
import ModalShell, { ModalActions, ModalButton } from './ModalShell';
import { Download, Upload } from 'lucide-react';
import { choiceCardClass, choicePillClass, fieldErrorClass, fieldHintClass, fieldLabelClass, importExportButtonClass } from '../helpers/overviewStyles';

const legendClass = 'mb-3 text-[14px] font-semibold text-neutral-100';

function ChoiceCard({ name, selected, onSelect, title, description }: Readonly<{ name: string; selected: boolean; onSelect: () => void; title: string; description: string }>) {
    return (
        <label className={choiceCardClass(selected)}>
            <input type="radio" name={name} checked={selected} onChange={onSelect} className="mt-1 h-4 w-4 shrink-0 accent-sfl-light" />
            <span className="flex flex-col gap-0.5">
                <span className="text-[14px] font-semibold text-neutral-50">{title}</span>
                <span className="text-[13px] text-neutral-400">{description}</span>
            </span>
        </label>
    );
}

type Props = {
    mode: 'import' | 'export';
    variants: Variant[];
    selectedVariantIds: string[];
    transferFormat: 'custom' | 'openvex';
    timestampPolicy: 'original' | 'current';
    exportMode: 'normal' | 'update';
    existingFileName?: string;
    existingFileError?: string;
    onSelectedVariantIdsChange: (ids: string[]) => void;
    onTransferFormatChange: (format: 'custom' | 'openvex') => void;
    onTimestampPolicyChange: (policy: 'original' | 'current') => void;
    onExportModeChange: (mode: 'normal' | 'update') => void;
    onExistingFileChange: (file?: File) => void;
    onConfirm: () => void;
    onCancel: () => void;
};

function ReviewTransferModal({
    mode,
    variants,
    selectedVariantIds,
    transferFormat,
    timestampPolicy,
    exportMode,
    existingFileName,
    existingFileError,
    onSelectedVariantIdsChange,
    onTransferFormatChange,
    onTimestampPolicyChange,
    onExportModeChange,
    onExistingFileChange,
    onConfirm,
    onCancel,
}: Readonly<Props>) {
    const title = mode === 'export' ? 'Export review data' : 'Import review data';
    const isOpenVex = transferFormat === 'openvex';
    const needsVariantSelection = isOpenVex || mode === 'export';
    const supportsMultipleVariants = !isOpenVex;
    const isUpdateExport = mode === 'export' && exportMode === 'update';

    const toggleVariant = (variantId: string) => {
        onSelectedVariantIdsChange(
            selectedVariantIds.includes(variantId)
                ? selectedVariantIds.filter(id => id !== variantId)
                : [...selectedVariantIds, variantId],
        );
    };

    const confirmDisabled = (needsVariantSelection && (isOpenVex ? selectedVariantIds.length !== 1 : selectedVariantIds.length === 0))
        || (isUpdateExport && (!existingFileName || Boolean(existingFileError)));
    const ConfirmIcon = mode === 'export' ? Upload : Download;

    const footer = (
        <ModalActions>
            <ModalButton onClick={onCancel}>Cancel</ModalButton>
            <button type="button" className={importExportButtonClass} onClick={onConfirm} disabled={confirmDisabled}>
                <ConfirmIcon className="h-4 w-4" aria-hidden="true" />
                {mode === 'export' ? isUpdateExport ? 'Update export' : 'Export' : 'Choose file'}
            </button>
        </ModalActions>
    );

    return (
        <ModalShell
            isOpen={true}
            title={title}
            titleId="review-transfer-title"
            onClose={onCancel}
            closeLabel="Close"
            closeOnBackdrop={false}
            size="standard"
            contentClassName="space-y-5 p-5 md:p-6"
            footer={footer}
        >
            {mode === 'export' && (
                <fieldset>
                    <legend className={legendClass}>Export method</legend>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <ChoiceCard name="review-export-mode" selected={exportMode === 'normal'} onSelect={() => onExportModeChange('normal')} title="Normal export" description="Create a new export file" />
                        <ChoiceCard name="review-export-mode" selected={isUpdateExport} onSelect={() => onExportModeChange('update')} title="Append/update existing file" description="Preserve stable content for a minimal Git diff" />
                    </div>
                </fieldset>
            )}

            {isUpdateExport && (
                <div>
                    <span className={fieldLabelClass}>Existing export file</span>
                    <FileInputButton
                        aria-label="Existing export file"
                        accept=".json,application/json"
                        buttonLabel="Choose file"
                        icon={<Upload className="h-4 w-4" aria-hidden="true" />}
                        status={existingFileName ?? "No file chosen"}
                        statusClassName={existingFileName ? "font-mono text-[13px] text-neutral-100" : "text-[13px] text-neutral-400"}
                        onChange={event => onExistingFileChange(event.target.files?.[0])}
                    />
                    {existingFileName && !existingFileError && <p className={`${fieldHintClass} text-cyan-300`}>Detected {isOpenVex ? 'OpenVEX' : 'VulnScout JSON'}: {existingFileName}</p>}
                    {existingFileError && <p role="alert" className={fieldErrorClass}>{existingFileError}</p>}
                </div>
            )}

            {!isUpdateExport && (
                <fieldset>
                    <legend className={legendClass}>Format</legend>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <ChoiceCard name="review-transfer-format" selected={transferFormat === 'custom'} onSelect={() => onTransferFormatChange('custom')} title="VulnScout JSON" description={mode === 'export' ? 'Assessments, CVSS, and time estimates' : 'Uses the variants recorded in the file'} />
                        <ChoiceCard name="review-transfer-format" selected={isOpenVex} onSelect={() => onTransferFormatChange('openvex')} title="OpenVEX" description="One variant in a JSON document" />
                    </div>
                </fieldset>
            )}

            {mode === 'import' && (
                <fieldset>
                    <legend className={legendClass}>Assessment timestamps</legend>
                    <div className="space-y-3">
                        <ChoiceCard name="review-import-timestamp" selected={timestampPolicy === 'original'} onSelect={() => onTimestampPolicyChange('original')} title="Use original timestamps from file" description="Preserve when each assessment was originally recorded" />
                        <ChoiceCard name="review-import-timestamp" selected={timestampPolicy === 'current'} onSelect={() => onTimestampPolicyChange('current')} title="Use current system time" description="Ignore timestamps stored in the file" />
                    </div>
                </fieldset>
            )}

            {needsVariantSelection && (
                <fieldset>
                    <legend className="float-left mb-3 text-[14px] font-semibold text-neutral-100">{supportsMultipleVariants ? 'Variants' : 'Variant'}</legend>
                    {supportsMultipleVariants && (
                        <div className="mb-3 flex justify-end">
                            <button type="button" className="rounded text-[13px] font-semibold text-sfl-link hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light" onClick={() => onSelectedVariantIdsChange(selectedVariantIds.length === variants.length ? [] : variants.map(variant => variant.id))}>
                                {selectedVariantIds.length === variants.length ? 'Clear all' : 'Select all'}
                            </button>
                        </div>
                    )}
                    <div className="clear-both flex max-h-64 flex-wrap gap-2 overflow-y-auto p-0.5">
                        {variants.map(variant => {
                            const selected = supportsMultipleVariants ? selectedVariantIds.includes(variant.id) : selectedVariantIds[0] === variant.id;
                            return (
                                <label key={variant.id} className={choicePillClass(selected)}>
                                    <input type={supportsMultipleVariants ? 'checkbox' : 'radio'} name="review-openvex-variant" checked={selected} onChange={() => supportsMultipleVariants ? toggleVariant(variant.id) : onSelectedVariantIdsChange([variant.id])} className={supportsMultipleVariants ? 'h-4 w-4 rounded border-white/30 bg-zinc-800 accent-sfl-light' : 'h-4 w-4 accent-sfl-light'} />
                                    {variant.name}
                                </label>
                            );
                        })}
                    </div>
                </fieldset>
            )}
        </ModalShell>
    );
}

export default ReviewTransferModal;
