import { useEffect, useRef, type MutableRefObject, type ReactNode, type RefObject } from "react";
import { Plus } from "lucide-react";
import type { StrideComponent, StrideInteraction, VariantDraft } from "../../handlers/context";
import { isReferenced, nextId } from "../../helpers/strideModel";
import FieldErrorText from "./FieldErrorText";
import { RequiredMark, RequiredNote } from "./RequiredMark";
import { describeField } from "./fieldErrors";
import {
    BUTTON_SMALL, CELL, CELL_FIELD, COUNT_CHIP, FIELD, ID_CHIP, INNER_CARD_TITLE, REMOVE_TEXT_BUTTON, TABLE, TABLE_EMPTY,
    TABLE_HEAD_ROW, TABLE_ROW, TH,
} from "./styles";

type Props = {
    draft: VariantDraft;
    onDraftChange: (draft: VariantDraft) => void;
    fieldErrors: Record<string, string>;
    removedIds: MutableRefObject<string[]>;
    disabled: boolean;
};

export { CELL, TH };
// Block display drops the inline baseline gap that would push the textarea above the row's top.
export const CELL_TEXTAREA = `${CELL_FIELD} !h-auto block resize-y py-1.5`;
// About ten rows (two-line text areas) before the table scrolls; the header stays visible.
const TABLE_SCROLL = "overflow-auto max-h-[45rem]";
const STICKY_HEAD = "sticky top-0 z-10";
const BLOCKED_HINT = 'Remove its interactions, threat targets and risks first.';

type Column<T> = {
    key: keyof T & string; header: string; label: string; kind: 'input' | 'text' | 'source' | 'destination'; required?: boolean;
};

const COMPONENT_COLUMNS: Column<StrideComponent>[] = [
    { key: 'name', header: 'Name', label: 'name', kind: 'input', required: true },
    { key: 'description', header: 'Description / role', label: 'description', kind: 'text' },
    { key: 'trust_zone', header: 'Trust zone', label: 'trust zone', kind: 'text' },
];
const INTERACTION_COLUMNS: Column<StrideInteraction>[] = [
    { key: 'name', header: 'Name', label: 'name', kind: 'input' },
    { key: 'source_id', header: 'Source', label: 'source', kind: 'source', required: true },
    { key: 'destination_id', header: 'Destination', label: 'destination', kind: 'destination', required: true },
    { key: 'interface', header: 'Interface / protocol', label: 'interface', kind: 'input' },
    { key: 'data', header: 'Data / commands', label: 'data', kind: 'text' },
    { key: 'trust_boundary', header: 'Trust boundary', label: 'trust boundary', kind: 'input' },
];

type TableProps<T extends { id: string }> = {
    title: string;
    noun: 'component' | 'interaction';
    prefix: 'components' | 'interactions';
    rows: T[];
    columns: Column<T>[];
    components: StrideComponent[];
    addLabel: string;
    errors: Record<string, string>;
    disabled: boolean;
    blocked: (id: string) => boolean;
    onAdd: () => void;
    onEdit: (index: number, key: string, value: string) => void;
    onRemove: (index: number) => void;
};

type EntityProps<T> = Pick<TableProps<T & { id: string }>, 'noun' | 'prefix' | 'components' | 'errors' | 'disabled'> & {
    row: T & { id: string };
    index: number;
    columns: Column<T & { id: string }>[];
    onEdit: (index: number, key: string, value: string) => void;
};

function EndpointSelect({ components, value, exclude, label, disabled, onChange, aria }: Readonly<{
    components: StrideComponent[];
    value: string;
    exclude: string;
    label: string;
    disabled: boolean;
    onChange: (value: string) => void;
    aria: object;
}>) {
    return (
        <select className={`${FIELD} !h-8 !text-[13px] min-w-[10rem]`} aria-label={label} value={value} disabled={disabled}
            onChange={e => onChange(e.target.value)} {...aria}>
            <option value="">Select a component</option>
            {components.map(c => (
                <option key={c.id} value={c.id} disabled={c.name.trim() === '' || (c.id === exclude && c.id !== value)}>
                    {`${c.id}: ${c.name}`}
                </option>
            ))}
        </select>
    );
}

function Cell<T extends { id: string }>({ row, index, col, noun, prefix, components, errors, disabled, onEdit }: Readonly<
    Omit<EntityProps<T>, 'columns'> & { col: Column<T> }
>) {
    const path = `${prefix}[${index}].${col.key}`;
    const value = String((row as Record<string, unknown>)[col.key] ?? '');
    const label = `${noun === 'component' ? 'Component' : 'Interaction'} ${row.id} ${col.label}`;
    const aria = { ...describeField(path, errors), 'aria-required': col.required ? true : undefined };
    const onChange = (v: string) => onEdit(index, col.key, v);
    let control: ReactNode;
    if (col.kind === 'source' || col.kind === 'destination') {
        const other = col.kind === 'source' ? 'destination_id' : 'source_id';
        const exclude = String((row as Record<string, unknown>)[other] ?? '');
        control = <EndpointSelect components={components} value={value} exclude={exclude} label={label}
            disabled={disabled} onChange={onChange} aria={aria} />;
    } else if (col.kind === 'text') {
        control = <textarea rows={2} className={CELL_TEXTAREA} aria-label={label} value={value}
            disabled={disabled} onChange={e => onChange(e.target.value)} {...aria} />;
    } else {
        control = <input type="text" className={CELL_FIELD} aria-label={label} value={value}
            disabled={disabled} onChange={e => onChange(e.target.value)} {...aria} />;
    }
    return (
        <td className={CELL}>
            {control}
            <FieldErrorText path={path} errors={errors} />
        </td>
    );
}

/** Mono cyan chip for a row id (C1, I1, T1, R1); stays a row header for screen readers. */
export function RowIdHeader({ id }: Readonly<{ id: string }>) {
    return (
        <th scope="row" className={`${CELL} w-px text-left`}>
            <span className={ID_CHIP}>{id}</span>
        </th>
    );
}

/** Inner card around one editable table: title, row count and the add action above the table. */
export function TableCard({ headingId, title, count, addLabel, addDisabled, addDescribedBy, onAdd, scrollerRef, children, footer }: Readonly<{
    headingId: string; title: string; count?: number; addLabel: string; addDisabled: boolean; addDescribedBy?: string;
    onAdd: () => void; scrollerRef?: RefObject<HTMLDivElement>; children: ReactNode; footer?: ReactNode;
}>) {
    return (
        <div className="overflow-hidden rounded-[12px] border border-white/10 bg-neutral-800/60">
            <div className="flex flex-wrap items-center gap-2 px-4 py-3">
                <h3 id={headingId} className={INNER_CARD_TITLE}>{title}</h3>
                {count !== undefined && count > 0 && <span className={COUNT_CHIP}>{count}</span>}
                <button type="button" className={`${BUTTON_SMALL} ml-auto`} disabled={addDisabled}
                    aria-describedby={addDescribedBy} onClick={onAdd}>
                    <Plus aria-hidden="true" className="h-4 w-4" />
                    {addLabel}
                </button>
            </div>
            <div ref={scrollerRef} className={TABLE_SCROLL}>{children}</div>
            {footer}
        </div>
    );
}

/** Table shell with the slate header row; `empty` fills the body when there are no rows. */
export function EditableTable({ headingId, headers, empty, minWidth = "min-w-[40rem]", children }: Readonly<{
    headingId: string; headers: ReactNode[]; empty?: ReactNode; minWidth?: string; children: ReactNode;
}>) {
    return (
        <table aria-labelledby={headingId} className={`${TABLE} ${minWidth} table-auto`}>
            <thead className={STICKY_HEAD}>
                <tr className={TABLE_HEAD_ROW}>{headers}</tr>
            </thead>
            <tbody>
                {children}
                {empty && (
                    <tr className={TABLE_ROW}>
                        <td colSpan={headers.length} className={TABLE_EMPTY}>{empty}</td>
                    </tr>
                )}
            </tbody>
        </table>
    );
}

export function RemoveButton({ noun, id, hintId, blocked, disabled, onClick, hint = BLOCKED_HINT }: Readonly<{
    noun: string; id: string; hintId: string; blocked: boolean; disabled: boolean; onClick: () => void; hint?: string;
}>) {
    return (
        <td className={CELL}>
            <button type="button" className={REMOVE_TEXT_BUTTON} aria-label={`Remove ${noun} ${id}`}
                disabled={disabled || blocked} aria-describedby={blocked ? hintId : undefined} onClick={onClick}>
                Remove
            </button>
            {blocked && <span id={hintId} className="sr-only">{hint}</span>}
        </td>
    );
}

function EntityTable<T extends { id: string }>(props: Readonly<TableProps<T>>) {
    const { title, noun, prefix, rows, columns, disabled } = props;
    const headingId = `ai-variant-${prefix}-heading`;
    const scrollerRef = useRef<HTMLDivElement>(null);
    const added = useRef(false);
    // A row added below the visible part of the capped table is scrolled into view.
    useEffect(() => {
        if (!added.current || !scrollerRef.current) return;
        added.current = false;
        scrollerRef.current.scrollTop = scrollerRef.current.scrollHeight;
    }, [rows.length]);
    const headers = [
        <th key="id" scope="col" className={TH}>ID</th>,
        ...columns.map(col => (
            <th key={col.key} scope="col" className={TH}>{col.header}{col.required && <RequiredMark />}</th>
        )),
        <th key="remove" scope="col" className={TH}><span className="sr-only">Remove</span></th>,
    ];
    return (
        <TableCard headingId={headingId} title={title} count={rows.length} addLabel={props.addLabel}
            addDisabled={disabled} scrollerRef={scrollerRef} onAdd={() => {
                added.current = true;
                props.onAdd();
            }}>
            <EditableTable headingId={headingId} headers={headers} empty={rows.length === 0 ? `No ${noun}s yet.` : undefined}>
                {rows.map((row, index) => (
                    <tr key={row.id} className={TABLE_ROW}>
                        <RowIdHeader id={row.id} />
                        {columns.map(col => <Cell key={col.key} {...props} row={row} index={index} col={col} />)}
                        <RemoveButton noun={noun} id={row.id} hintId={`ai-variant-${prefix}-${index}-blocked`}
                            blocked={props.blocked(row.id)} disabled={disabled} onClick={() => props.onRemove(index)} />
                    </tr>
                ))}
            </EditableTable>
        </TableCard>
    );
}

function SystemTables({ draft, onDraftChange, fieldErrors, removedIds, disabled }: Readonly<Props>) {
    const { stride } = draft;
    const update = (patch: Partial<typeof stride>) => onDraftChange({ ...draft, stride: { ...stride, ...patch } });
    const edit = <T,>(rows: T[], index: number, key: string, value: string): T[] =>
        rows.map((row, i) => (i === index ? { ...row, [key]: value } : row));
    const remove = <T extends { id: string }>(rows: T[], index: number): T[] => {
        removedIds.current = [...removedIds.current, rows[index].id];
        return rows.filter((_, i) => i !== index);
    };

    return (
        <div className="space-y-4">
            <RequiredNote />
            <EntityTable<StrideComponent>
                title="Components" noun="component" prefix="components" addLabel="Add component"
                rows={stride.components} columns={COMPONENT_COLUMNS} components={stride.components}
                errors={fieldErrors} disabled={disabled}
                blocked={id => isReferenced(stride, id)}
                onAdd={() => update({
                    components: [...stride.components,
                        { id: nextId(stride.components, 'C', removedIds.current), name: '', description: '', trust_zone: '' }],
                })}
                onEdit={(i, key, value) => update({ components: edit(stride.components, i, key, value) })}
                onRemove={i => update({ components: remove(stride.components, i) })}
            />
            <EntityTable<StrideInteraction>
                title="Interactions" noun="interaction" prefix="interactions" addLabel="Add interaction"
                rows={stride.interactions} columns={INTERACTION_COLUMNS} components={stride.components}
                errors={fieldErrors} disabled={disabled}
                blocked={id => isReferenced(stride, id)}
                onAdd={() => update({
                    interactions: [...stride.interactions, {
                        id: nextId(stride.interactions, 'I', removedIds.current), name: '', source_id: '',
                        destination_id: '', interface: '', data: '', trust_boundary: '',
                    }],
                })}
                onEdit={(i, key, value) => update({ interactions: edit(stride.interactions, i, key, value) })}
                onRemove={i => update({ interactions: remove(stride.interactions, i) })}
            />
        </div>
    );
}

export default SystemTables;
