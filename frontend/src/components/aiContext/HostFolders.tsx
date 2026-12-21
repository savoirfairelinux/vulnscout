import { useCallback, useEffect, useId, useRef, useState } from "react";
import Context, { type HostMountList } from "../../handlers/context";
import AgentCodeBlock from "../AgentCodeBlock";
import HelpPopover from "../HelpPopover";
import { iconButtonClass } from "../../helpers/overviewStyles";
import {
    BUTTON_SMALL, ERROR, HELP, INNER_CARD, INNER_CARD_TITLE, TABLE, TABLE_HEAD_ROW, TABLE_ROW, TH, WARNING,
} from "./styles";

const message = (failure: unknown, fallback: string) => failure instanceof Error ? failure.message : fallback;
const quote = (value: string) => `'${value.replace(/'/g, "'\\''")}'`;
const HELPER_START = './vulnscout ai-context helper start';
const HELPER_RESTART = './vulnscout ai-context helper restart';
const MISSING_FOLDER = 'Host folder not found.';
const HELP_BUTTON = 'text-sfl-link hover:text-cyan-100 focus-visible:ring-2 focus-visible:ring-sfl-light';
const COPY_BUTTON = `${iconButtonClass} bg-neutral-900`;
// AgentCodeBlock is shared; restyle its light/dark pre to the code surface from the style guide.
const CODE_BLOCK = [
    "[&>div]:!my-0 [&_pre]:!rounded-[10px] [&_pre]:!border-white/10 [&_pre]:!bg-neutral-900",
    "[&_pre]:!py-3 [&_pre]:pl-4 [&_pre]:font-mono [&_pre]:text-[13px] [&_pre]:text-neutral-100",
].join(" ");
const CELL = "px-3 py-2.5 align-middle";

type Props = { variantId: string; projectName: string; variantName: string; disabled: boolean };
type HostMount = HostMountList['mounts'][number];

function helperRecovery(diagnostic: string | null) {
    if (diagnostic?.startsWith(`Host folder helper is not running. On the container host, run '${HELPER_START}'.`)) {
        return HELPER_START;
    }
    if (diagnostic === `Incompatible host folder helper. On the host, run '${HELPER_RESTART}'.`) {
        return HELPER_RESTART;
    }
    return null;
}

function HostFolders({ variantId, projectName, variantName, disabled }: Readonly<Props>) {
    const headingId = useId();
    const [list, setList] = useState<HostMountList | null>(null);
    const [error, setError] = useState('');
    const [notice, setNotice] = useState('');
    const [loading, setLoading] = useState(true);
    const [detaching, setDetaching] = useState(false);
    const busy = loading || detaching;

    const activeScope = useRef<symbol | null>(null);
    const latestRequest = useRef<symbol | null>(null);
    const load = useCallback(async () => {
        const request = Symbol();
        latestRequest.current = request;
        setLoading(true);
        setError('');
        try {
            const value = await Context.listMounts(variantId);
            if (latestRequest.current === request) {
                setList({ helper: value.helper ?? { available: true, message: null }, mounts: value.mounts ?? [] });
            }
        } catch (failure) {
            if (latestRequest.current === request) setError(message(failure, 'Could not load attached folders.'));
        } finally {
            if (latestRequest.current === request) setLoading(false);
        }
    }, [variantId]);

    useEffect(() => {
        activeScope.current = Symbol();
        setList(null);
        setNotice('');
        setDetaching(false);
        void load();
        return () => {
            activeScope.current = null;
            latestRequest.current = null;
        };
    }, [load]);

    const detach = async ({ alias, approval_revision: revision, attachment_id: id }: HostMount) => {
        const scope = activeScope.current;
        setDetaching(true);
        setError('');
        setNotice('');
        try {
            const warning = await Context.detachMount(variantId, alias, revision);
            if (activeScope.current !== scope) return;
            setList(current => current && {
                ...current,
                mounts: current.mounts.filter(mount => mount.attachment_id !== id || mount.approval_revision !== revision),
            });
            setNotice(warning ? `Detached ${alias}. ${warning}` : `Detached ${alias}.`);
            // Starting this refresh invalidates any GET issued before the detach completed.
            await load();
        } catch (failure) {
            if (activeScope.current === scope) setError(message(failure, 'Could not detach this folder.'));
        } finally {
            if (activeScope.current === scope) setDetaching(false);
        }
    };

    const mounts = list?.mounts ?? [];
    const unavailable = mounts.filter(mount => mount.status !== 'available');
    const attach = projectName && variantName
        ? `./vulnscout ai-context attach -p ${quote(projectName)} -v ${quote(variantName)}` : null;
    const helperDown = list?.helper.available === false;
    const helperCommand = helperDown && unavailable.length > 0 ? helperRecovery(list.helper.message) : null;
    const missingFolders = helperDown ? [] : unavailable.filter(mount => mount.message === MISSING_FOLDER);
    const reapprovable = helperDown || !attach ? [] : unavailable.filter(mount => mount.message !== MISSING_FOLDER);
    const copyError = () => setError('Could not copy the command. Select and copy it manually.');

    return (
        <section aria-labelledby={headingId} className={`${INNER_CARD} space-y-3`}>
            <div className="relative flex flex-wrap items-center gap-2">
                <h3 id={headingId} className={INNER_CARD_TITLE}>Attached host folders</h3>
                <HelpPopover ariaLabel="Attached host folders help" role="tooltip" className="!static"
                    buttonClassName={HELP_BUTTON} surfaceClassName="!left-0 !right-auto max-w-full">
                    <p>
                        Agents can read and search each attached folder using <code>mount:&lt;alias&gt;</code>, without
                        uploading its contents. Run this command from the launcher directory on the container host.
                        Replace <code>src</code> with your alias and <code>/path/to/folder</code> with the host folder
                        path, then refresh the list.
                    </p>
                </HelpPopover>
                <button type="button" className={`${BUTTON_SMALL} ml-auto`} disabled={busy} onClick={() => void load()}>
                    Refresh folder status
                </button>
            </div>
            {attach && (
                <div className={CODE_BLOCK}>
                    <AgentCodeBlock buttonClassName={COPY_BUTTON} onCopyError={copyError}>
                        <code>{`${attach} 'src=/path/to/folder'`}</code>
                    </AgentCodeBlock>
                </div>
            )}
            {helperDown && (
                <p role="alert" className={WARNING}>Host folder helper unavailable: {list.helper.message}</p>
            )}
            {list && mounts.length === 0 && <p className={`${HELP} text-[13px]`}>No host folders attached.</p>}
            {mounts.length > 0 && (
                <div className="overflow-x-auto rounded-[10px] border border-white/10">
                    <table aria-label="Attached folders" className={`${TABLE} text-neutral-200`}>
                        <thead>
                            <tr className={TABLE_HEAD_ROW}>
                                <th scope="col" className={TH}>Name</th>
                                <th scope="col" className={TH}>Host folder</th>
                                <th scope="col" className={TH}>Status</th>
                                <th scope="col" className={TH}>Detach</th>
                            </tr>
                        </thead>
                        <tbody>
                            {mounts.map(mount => (
                                <tr key={mount.attachment_id} className={TABLE_ROW}>
                                    <th scope="row" className={`${CELL} text-left font-normal [overflow-wrap:anywhere]`}>
                                        <code className="font-mono text-[12.5px]">{mount.alias}</code>
                                    </th>
                                    <td className={`${CELL} font-mono text-[12.5px] [overflow-wrap:anywhere]`}>{mount.host_path}</td>
                                    <td className={CELL}>
                                        {mount.status === 'available' ? (
                                            <span className="text-[13px] font-medium text-emerald-300">Available</span>
                                        ) : (
                                            <div className={`flex flex-wrap items-center gap-x-1 font-medium ${WARNING}`}>
                                                <span>Unavailable</span>
                                                {mount.message && (
                                                    <HelpPopover ariaLabel={`Unavailable: ${mount.alias} status details`} role="tooltip"
                                                        buttonClassName={HELP_BUTTON}
                                                        surfaceClassName="max-w-[16rem] [overflow-wrap:anywhere]">
                                                        {mount.message}
                                                    </HelpPopover>
                                                )}
                                            </div>
                                        )}
                                    </td>
                                    <td className={CELL}>
                                        <button type="button"
                                            className="rounded-md px-1.5 py-1 text-[13px] font-semibold text-red-300 hover:bg-red-900/30 hover:text-red-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light disabled:cursor-not-allowed disabled:opacity-40"
                                            disabled={disabled || busy}
                                            aria-label={`Detach ${mount.alias}`} onClick={() => void detach(mount)}>
                                            Detach
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            {busy && <p role="status" className={`${HELP} text-[13px]`}>Checking attached folders...</p>}
            {notice && <p role="status" className={`${HELP} text-[13px]`}>{notice}</p>}
            {error && <p role="alert" className={ERROR}>{error}</p>}
            {(helperCommand || missingFolders.length > 0 || reapprovable.length > 0) && (
                <div role="group" aria-label="Reconnect host folders" className="space-y-3 border-t border-white/10 pt-3">
                    {helperCommand && (
                        <>
                            <p className="text-[13px] text-neutral-300">
                                Try restoring the shared helper. Run this from the launcher directory on the
                                container host, then refresh. If folders remain unavailable, check their status details.
                            </p>
                            <div className={CODE_BLOCK}>
                                <AgentCodeBlock key={helperCommand} buttonClassName={COPY_BUTTON} onCopyError={copyError}>
                                    <code>{helperCommand}</code>
                                </AgentCodeBlock>
                            </div>
                        </>
                    )}
                    {missingFolders.length > 0 && (
                        <p className="text-[13px] text-neutral-300">
                            Missing folders: {missingFolders.map(mount => mount.alias).join(', ')}.
                            {' Restore them at their listed host paths, then refresh.'}
                        </p>
                    )}
                    {reapprovable.length > 0 && (
                        <>
                            <p className="text-[13px] text-neutral-300">
                                Verify each path still points to the intended folder before reapproving it.
                                Run the individual command from the launcher directory on the container host, then refresh.
                            </p>
                            {reapprovable.map(mount => {
                                const command = `${attach} ${quote(`${mount.alias}=${mount.host_path}`)}`;
                                return (
                                    <div key={command} role="group" aria-label={`Reapprove ${mount.alias}`} className={CODE_BLOCK}>
                                        <AgentCodeBlock buttonClassName={COPY_BUTTON} onCopyError={copyError}>
                                            <code>{command}</code>
                                        </AgentCodeBlock>
                                    </div>
                                );
                            })}
                        </>
                    )}
                </div>
            )}
        </section>
    );
}

export default HostFolders;
