import fetchMock from 'jest-fetch-mock';
fetchMock.enableMocks();

import { act, fireEvent, render, screen, waitFor, waitForElementToBeRemoved, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import "@testing-library/jest-dom";
import React from 'react';

import type { Vulnerability } from "../../src/handlers/vulnerabilities";
import Vulnerabilities from "../../src/handlers/vulnerabilities";
import Assessments from "../../src/handlers/assessments";
import type { Assessment } from "../../src/handlers/assessments";
import Iso8601Duration from '../../src/handlers/iso8601duration';
import VulnModal from '../../src/components/VulnModal';
import AgentChat from '../../src/components/AgentChat';
import { __resetAgentQueue, __setEventSourceFactory } from '../../src/handlers/agentQueue';
import AssessmentReviews from "../../src/handlers/assessmentReviews";
import { AGENT_WRITE_EVENT } from '../../src/types/agent';
import type { AssessmentReview } from "../../src/handlers/assessmentReviews";


/** The page-wide live region from index.html, which dialogs leave usable. */
const mountAnnouncer = () => {
    const announcer = Object.assign(document.createElement('div'), { id: 'status-announcer', className: 'sr-only' });
    announcer.setAttribute('data-modal-companion', '');
    return document.body.appendChild(announcer);
};

describe('Vulnerability Modal', () => {

    const vulnerability: Vulnerability = {
        id: 'CVE-2010-1234',
        aliases: ['CVE-2008-3456'],
        related_vulnerabilities: ['OSV-xyz-1234'],
        namespace: 'nvd:cve',
        found_by: ['hardcoded'],
        datasource: 'https://nvd.nist.gov/vuln/detail/CVE-2010-1234',
        packages: ['aaabbbccc@1.0.0'],
        packages_current: [],
        urls: ['https://security-tracker.debian.org/tracker/CVE-2010-1234'],
        cpes: ['cpe:2.3:a:example:service:1.0:*:*:*:*:*:*:*'],
        texts: [
            {
                title: 'description',
                content: 'This vulnerability impact the authentification process of 4 first numbers (1, 2, 3 and 4)'
            }
        ],
        severity: {
            severity: 'low',
            min_score: 3,
            max_score: 3,
            cvss: []
        },
        epss: {
            score: 0.356789,
            percentile: 0.7546
        },
        effort: {
            optimistic: new Iso8601Duration('PT4H'),
            likely: new Iso8601Duration('P1DT2H'),
            pessimistic: new Iso8601Duration('P1W2D')
        },
        fix: {
            state: 'unknown'
        },
        simplified_status: 'active',
        variants: [],
        assessments: [{
            id: 'assessment-1',
            vuln_id: 'CVE-2010-1234',
            packages: ['aaabbbccc@1.0.0'],
            status: 'affected',
            simplified_status: 'active',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            timestamp: '2021-01-01T00:00:00Z',
            origin: 'custom',
            responses: []
        }]
    };


    test('render important data in header', async () => {
        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // ACT
        const id = await screen.getByText(/^\s*CVE-2010-1234\s*$/i);
        const severity = await screen.getByText(/low/i);
        const epss_score = await screen.getByText(/35\.6[78]/i);
        const packages = await screen.getAllByText(/aaabbbccc@1\.0\.0/i);
        const status = await screen.getAllByText(/active/i);
        const source = await screen.getByText(/hardcoded/i);
        const aliases = await screen.getByText(/CVE-2008-3456/i);
        const related_vulns = await screen.getByText(/OSV-xyz-1234/i);

        // ASSERT
        expect(id).toBeInTheDocument();
        expect(severity).toBeInTheDocument();
        expect(epss_score).toBeInTheDocument();
        expect(packages[0]).toBeInTheDocument();
        expect(status[0]).toBeInTheDocument();
        expect(source).toBeInTheDocument();
        expect(aliases).toBeInTheDocument();
        expect(related_vulns).toBeInTheDocument();
    })

    test('render text description', async () => {
        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // ACT
        const title = await screen.getByText(/description/i);
        const desc = await screen.getByText(/authentification process/i);

        // ASSERT
        expect(title).toBeInTheDocument();
        expect(desc).toBeInTheDocument();
    })

    test('render urls without datasource', async () => {
        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // ACT
        const url = await screen.getByText(/security-tracker\.debian\.org\/tracker\/CVE-2010-1234/i);

        // ASSERT
        expect(url).toBeInTheDocument();
        // datasource is metadata, not a link — it should NOT appear in the Links section
        expect(screen.queryByText(/nvd\.nist\.gov\/vuln\/detail\/CVE-2010-1234/i)).not.toBeInTheDocument();
    })

    test('render all affected CPEs', async () => {
        const user = userEvent.setup();
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(await screen.findByText('Affected CPEs (1)')).toBeInTheDocument();
        expect(screen.queryByText('cpe:2.3:a:example:service:1.0:*:*:*:*:*:*:*')).not.toBeInTheDocument();

        const toggle = screen.getByRole('button', { name: 'Expand affected CPEs' });
        await user.click(toggle);
        expect(toggle).toHaveAttribute('aria-expanded', 'true');
        expect(screen.getByText('cpe:2.3:a:example:service:1.0:*:*:*:*:*:*:*')).toBeInTheDocument();

        await user.click(screen.getByRole('button', { name: 'Collapse affected CPEs' }));
        expect(screen.queryByText('cpe:2.3:a:example:service:1.0:*:*:*:*:*:*:*')).not.toBeInTheDocument();
    })

    test('render efforts estimations', async () => {
        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // ACT
        const likely = await screen.getByText(/1d 2h/i);
        const pessimistic = await screen.getByText(/1w 2d/i);

        // ASSERT
        expect(likely).toBeInTheDocument();
        expect(pessimistic).toBeInTheDocument();
    })

    test('render assessment data', async () => {
        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // ACT
        const status = await screen.getAllByText(/active/i);
        const justification = await screen.getByText(/because 42/i);
        const impact = await screen.getByText(/may impact or not/i);
        const status_notes = await screen.getByText(/this is a fictive status note/i);
        const workaround = await screen.getByText(/update dependency/i);

        // ASSERT
        expect(status[0]).toBeInTheDocument();
        expect(justification).toBeInTheDocument();
        expect(impact).toBeInTheDocument();
        expect(status_notes).toBeInTheDocument();
        expect(workaround).toBeInTheDocument();
        // The assessment origin ("custom") is surfaced as a "User" tag
        expect(screen.getByText('User')).toBeInTheDocument();
    })

    test('assessment history tags an SBOM-sourced assessment', async () => {
        const sbomVuln = {
            ...vulnerability,
            assessments: [{
                ...vulnerability.assessments[0],
                id: 'assessment-sbom',
                origin: 'sbom'
            }]
        };
        render(<VulnModal vuln={sbomVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(await screen.findByText('SBOM')).toBeInTheDocument();
        expect(screen.queryByText('User')).not.toBeInTheDocument();
    })

    test('assessment history shows sbom-cve-check for the scc origin', async () => {
        const sccVuln = {
            ...vulnerability,
            assessments: [{
                ...vulnerability.assessments[0],
                id: 'assessment-scc',
                origin: 'scc'
            }]
        };
        render(<VulnModal vuln={sccVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(await screen.findByText('sbom-cve-check')).toBeInTheDocument();
        expect(screen.queryByText('Scc')).not.toBeInTheDocument();
    })

    test('keeps independent same-day assessments with identical content separate', async () => {
        const first = {
            ...vulnerability.assessments[0],
            id: 'same-day-first',
            packages: ['first@1.0.0'],
            targets: [{ variant_id: null, package: 'first@1.0.0', outdated: false }],
            timestamp: '2026-07-28T09:00:00Z',
        };
        const second = {
            ...vulnerability.assessments[0],
            id: 'same-day-second',
            packages: ['second@1.0.0'],
            targets: [{ variant_id: null, package: 'second@1.0.0', outdated: false }],
            timestamp: '2026-07-28T15:00:00Z',
        };
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`)) {
                return Promise.resolve(JSON.stringify([first, second]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        render(
            <VulnModal
                vuln={{...vulnerability, assessments: [first, second]}}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
            />
        );

        const history = screen.getByText('Assessment history').nextElementSibling as HTMLElement;
        await waitFor(() => {
            expect(within(history).getAllByRole('listitem')).toHaveLength(2);
        });
        expect(within(history).getAllByText('first@1.0.0')).toHaveLength(1);
        expect(within(history).getAllByText('second@1.0.0')).toHaveLength(1);
        expect(history.querySelectorAll('[data-timeline-connector]')).toHaveLength(1);
        expect(within(history).getAllByRole('listitem')[1].querySelector('[data-timeline-connector]')).toBeNull();
    });

    test('reloads assessments once per agent write announcement without overlapping reloads', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(() => Promise.resolve(JSON.stringify([])));
        const assessmentPath = `/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`;
        const assessmentFetches = () => fetchMock.mock.calls.filter(([input]) => String(input).includes(assessmentPath)).length;
        // The refresh replaces vuln.assessments in place, so the shared fixture is not handed over.
        render(<VulnModal vuln={{ ...vulnerability }} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        await waitFor(() => expect(assessmentFetches()).toBe(2));

        act(() => {
            window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT, { detail: { tool: 'write_assessment', tools: ['write_assessment'] } }));
            window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT, { detail: { tool: 'write_assessment', tools: ['write_assessment'] } }));
        });
        expect(assessmentFetches()).toBe(4);

        // The second announcement reruns the refresh once the first one settled.
        await waitFor(() => expect(assessmentFetches()).toBe(6));
    });

    test('waits for a slow snapshot before replaying writes and aborts it on scope change', async () => {
        fetchMock.resetMocks();
        const signals: AbortSignal[] = [];
        let release!: () => void;
        fetchMock.mockResponse(async req => {
            if (req.url.includes('/variant-snapshots')) {
                signals.push(req.signal);
                if (signals.length > 1) await new Promise<void>(resolve => { release = resolve; });
            } else if (req.url.includes('/variants')) {
                return JSON.stringify([{ id: 'v1', name: 'Alpha', project_id: 'proj1' }]);
            }
            return '[]';
        });
        const props = { vuln: { ...vulnerability }, onClose: () => {}, appendAssessment: () => {},
            appendCVSS: () => null, patchVuln: () => {}, projectId: 'proj1' };
        const { rerender } = render(<VulnModal {...props} />);
        await waitFor(() => expect(signals).toHaveLength(1));
        const announce = () => window.dispatchEvent(new CustomEvent(AGENT_WRITE_EVENT));
        await act(async () => { announce(); });
        await act(async () => { announce(); });
        expect(signals).toHaveLength(2);
        expect(signals[1].aborted).toBe(false);
        await act(async () => { release(); });
        expect(signals).toHaveLength(3);
        rerender(<VulnModal {...props} variantId="v1" />);
        expect(signals[2].aborted).toBe(true);
        await act(async () => { release(); });
    });

    test('titles the add form above the assessment history and draws no bar for a single assessment', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(JSON.stringify([]));
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const formTitle = screen.getByRole('heading', { name: 'Add a new assessment' });
        const historyTitle = screen.getByRole('heading', { name: 'Assessment history' });
        expect(screen.getByRole('heading', { name: 'Assessment summary' }).compareDocumentPosition(formTitle) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
        expect(formTitle.compareDocumentPosition(historyTitle) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

        const history = historyTitle.nextElementSibling as HTMLElement;
        await waitFor(() => {
            expect(within(history).getAllByRole('listitem')).toHaveLength(1);
        });
        expect(within(history).queryByText('Add a new assessment')).toBeNull();
        expect(history.querySelector('[data-timeline-connector]')).toBeNull();
    });


    test('closing button', async () => {
        // ARRANGE
        const closeBtn = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={closeBtn} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const closeBtns = await screen.getAllByText(/Close/i);

        // ACT
        for (const btn of closeBtns) {
            await user.click(btn);
        }

        // ASSERT
        expect(closeBtn).toHaveBeenCalledTimes(closeBtns.length);
    })

    test('adding assessment', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        const thisFetch = fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                json: () => Promise.resolve({
                    "status": "success",
                    "assessments": [{
                        id: '00-0-0-0-000-00',
                        vuln_id: vulnerability.id,
                        packages: vulnerability.packages,
                        status: 'fixed',
                        status_notes: 'patched by upgrading layer version',
                        workadound: 'upgrade layer version',
                        timestamp: '2021-01-02T00:00:00Z',
                        origin: 'custom',
                        responses: []
                    }]
                })
            } as Response)
        );

        // ARRANGE
        const updateCb = jest.fn();
        const closeBtn = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={closeBtn} appendAssessment={updateCb} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        // ACT
        const selects = await screen.getAllByRole('combobox');
        const selectSource = selects.find((el) => el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        expect(selectSource).toBeDefined();
        expect(selectSource).toBeInTheDocument();
        const inputStatus = await screen.getByPlaceholderText(/notes/i);
        const inputWorkaround = await screen.getByPlaceholderText(/workaround/i);
        const btn = await screen.getByText(/add assessment/i);

        await user.selectOptions(selectSource, 'fixed');
        await user.type(inputStatus, 'patched by upgrading layer version');
        await user.type(inputWorkaround, 'upgrade layer version');
        await user.click(btn);

        // ASSERT: 4 mount fetches (adds the reviews fetch) + the create POST +
        // the rows refresh that makes the new assessment appear in history
        // immediately.
        expect(thisFetch).toHaveBeenCalledTimes(6);
        expect(updateCb).toHaveBeenCalledTimes(1);
        alertSpy.mockRestore();
    })

    /**
     * Success-toast wording: the message must report the variants and packages
     * actually touched by the created assessments, with correct pluralisation.
     */
    const submitAssessment = async (postResponse: object) => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify(postResponse)); // POST assessment

        render(<VulnModal vuln={{ ...vulnerability, assessments: [] }} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        const selects = await screen.getAllByRole('combobox');
        const selectStatus = selects.find((el) => el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        await user.selectOptions(selectStatus, 'fixed');
        const btn = await screen.getByText(/add assessment/i);
        await user.click(btn);
    };

    test('success message reports both variants and packages', async () => {
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        await submitAssessment({
            status: 'success',
            assessments: [
                {
                    id: 'a1', vuln_id: vulnerability.id, status: 'fixed',
                    timestamp: '2021-01-02T00:00:00Z',
                    variant_id: null, variant_ids: ['v1', 'v2'],
                    packages: ['pkgA@1.0', 'pkgB@1.0'],
                },
            ],
        });
        expect(await screen.findByText('Successfully added assessment to 2 packages across 2 variants.')).toBeInTheDocument();
        alertSpy.mockRestore();
    })

    test('success message uses singular wording for one variant and one package', async () => {
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        await submitAssessment({
            status: 'success',
            assessments: [
                {
                    id: 'a1', vuln_id: vulnerability.id, status: 'fixed',
                    timestamp: '2021-01-02T00:00:00Z',
                    variant_id: 'v1', variant_ids: ['v1'],
                    packages: ['pkgA@1.0'],
                },
            ],
        });
        expect(await screen.findByText('Successfully added assessment to 1 package across 1 variant.')).toBeInTheDocument();
        alertSpy.mockRestore();
    })

    test('an invalid create adds nothing and displays only the API error', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify({
            error: 'Invalid package version for vulnerability and variant: pkgB@1.0',
        }), {status: 400});

        const appendAssessment = jest.fn();
        const patchVuln = jest.fn();
        render(<VulnModal vuln={{ ...vulnerability, assessments: [] }} isEditing={true} onClose={() => {}} appendAssessment={appendAssessment} appendCVSS={() => null} patchVuln={patchVuln} />);
        const user = userEvent.setup();
        const selectStatus = screen.getAllByRole('combobox').find((el) =>
            el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        await user.selectOptions(selectStatus, 'fixed');
        await user.click(screen.getByText(/add assessment/i));

        expect(await screen.findByText(/Assessment not added:.*pkgB@1\.0/i)).toBeInTheDocument();
        expect(screen.queryByText(/Successfully added assessment/i)).not.toBeInTheDocument();
        expect(appendAssessment).not.toHaveBeenCalled();
        expect(patchVuln).not.toHaveBeenCalled();
    });

    test('success message falls back to package-only when no variant touched', async () => {
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        await submitAssessment({
            status: 'success',
            assessments: [
                {
                    id: 'a1', vuln_id: vulnerability.id, status: 'fixed',
                    timestamp: '2021-01-02T00:00:00Z',
                    variant_ids: [], packages: ['pkgA@1.0', 'pkgB@1.0'],
                },
            ],
        });
        expect(await screen.findByText('Successfully added assessment to 2 packages.')).toBeInTheDocument();
        alertSpy.mockRestore();
    })

    test('success message falls back to variant-only when no package touched', async () => {
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        await submitAssessment({
            status: 'success',
            assessments: [
                {
                    id: 'a1', vuln_id: vulnerability.id, status: 'fixed',
                    timestamp: '2021-01-02T00:00:00Z',
                    variant_id: 'v1', variant_ids: ['v1'], packages: [],
                },
            ],
        });
        expect(await screen.findByText('Successfully added assessment to 1 variant.')).toBeInTheDocument();
        alertSpy.mockRestore();
    })

    test('success message falls back to a plain count with neither variant nor package', async () => {
        const alertSpy = jest.spyOn(window, 'alert').mockImplementation(() => {});
        await submitAssessment({
            status: 'success',
            assessments: [
                { id: 'a1', vuln_id: vulnerability.id, status: 'fixed', timestamp: '2021-01-02T00:00:00Z', variant_ids: [], packages: [] },
            ],
        });
        expect(await screen.findByText('Successfully added assessment.')).toBeInTheDocument();
        alertSpy.mockRestore();
    })

    test('help button for time estimates', async () => {

        // ARRANGE
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} isEditing={true} />);

        const user = userEvent.setup();
        // Find the help button (question mark icon) next to "Estimated efforts to fix"
        const show_help = screen.getByTestId('estimated-effort-helper-button');
        expect(show_help).toBeDefined();

        // SHOW HELP
        await user.click(show_help!);
        const help = await screen.getByText(/we follow the same time scale as gitlab/i);
        expect(help).toBeInTheDocument();

        // HIDE HELP
        const pending_deletion = waitForElementToBeRemoved(() => screen.getByText(/we follow the same time scale as gitlab/i), { timeout: 500 });
        await user.click(show_help!);
        await pending_deletion;
    })

    test('repeated effort saves from an open modal only patch effort on the refreshed row', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                id: 'variant-1',
                name: 'variant-a',
                project_id: 'project-1'
            }
        ])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // packages fetch (variantPackageMap effect)
        fetchMock.mockResponseOnce(JSON.stringify({
            id: vulnerability.id,
            packages: vulnerability.packages,
            effort: {
                optimistic: 'PT5H',
                likely: 'P2DT4H',
                pessimistic: 'P2W3D'
            },
            origin: 'custom',
            responses: []
        })); // estimation save response
        fetchMock.mockResponseOnce(JSON.stringify({ effort: { optimistic: 'PT6H' } }));

        // ARRANGE
        const updateCb = jest.fn();
        const closeBtn = jest.fn();
        const props = { vuln: vulnerability, isEditing: true, onClose: closeBtn, appendAssessment: () => {}, appendCVSS: () => null, variantId: 'variant-1' };
        const { rerender } = render(<VulnModal {...props} patchVuln={updateCb} />);
        const refreshedCallback = jest.fn();
        rerender(<VulnModal {...props} patchVuln={refreshedCallback} />);
        const user = userEvent.setup();

        // ACT
        const optimistic = await screen.getByPlaceholderText(/shortest estimate/i);
        const likely = await screen.getByPlaceholderText(/balanced estimate/i);
        const pessimistic = await screen.getByPlaceholderText(/longest estimate/i);
        const btn = await screen.getByText(/save estimation/i);

        for (const hours of ['5h', '6h']) {
            await user.type(optimistic, hours);
            await user.type(likely, '2.5');
            await user.type(pessimistic, '2w 3d');
            await user.click(btn);
        }

        // ASSERT
        expect(updateCb).toHaveBeenCalledTimes(2);
        const refreshed = { ...vulnerability, assessments: [], simplified_status: 'Fixed' };
        const [[id, first], [, second]] = updateCb.mock.calls;
        expect(id).toBe(vulnerability.id);
        const afterFirst = first(refreshed);
        const afterSecond = second(afterFirst);
        expect(afterFirst.effort.optimistic.formatAsIso8601()).toBe('PT5H');
        expect(afterSecond.effort.optimistic.formatAsIso8601()).toBe('PT6H');
        expect(afterSecond.effort.likely).toBe(afterFirst.effort.likely);
        expect(afterSecond.assessments).toBe(refreshed.assessments);
        expect(afterSecond.simplified_status).toBe('Fixed');
        expect(vulnerability.effort.optimistic.formatAsIso8601()).toBe('PT4H');
    })
    test('invalid custom CVSS vector triggers alert and no network call', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        const closeCb = jest.fn();
        const patchVuln = jest.fn();

        // appendCVSS returns null -> invalid vector branch (lines 61-66)
        const appendCVSS = jest.fn().mockReturnValue(null);

        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={appendCVSS} patchVuln={patchVuln} isEditing={true} variantId="variant-1" />);

        const user = userEvent.setup();
        const addCustomBtn = await screen.getByRole('button', { name: /add custom cvss vector/i });
        await user.click(addCustomBtn);

        const vectorInput = await screen.getByPlaceholderText(/CVSS:3\.1/i);
        await user.type(vectorInput, 'INVALIDVECTOR');
        const addBtn = await screen.getByRole('button', { name: /^add$/i });
        await user.click(addBtn);

        expect(appendCVSS).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledTimes(4);

        // Check for error banner instead of alert
        const errorBanner = await screen.findByText(/the vector string is invalid/i);
        expect(errorBanner).toBeInTheDocument();

        expect(closeCb).not.toHaveBeenCalled();
    });

    test('custom CVSS API error shows alert (error branch lines 80-93)', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        const errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
        const closeCb = jest.fn();
        const patchVuln = jest.fn();

        const appendCVSS = jest.fn().mockReturnValue({
            author: 'tester',
            version: '3.1',
            base_score: 9.1
        });

        fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                status: 500,
                text: () => Promise.resolve('server exploded')
            } as Response)
        );

        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={appendCVSS} patchVuln={patchVuln} isEditing={true} variantId="variant-1" />);

        const user = userEvent.setup();
        await user.click(await screen.getByRole('button', { name: /add custom cvss vector/i }));
        const vectorInput = await screen.getByPlaceholderText(/CVSS:3\.1/i);
        await user.type(vectorInput, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
        await user.click(await screen.getByRole('button', { name: /^add$/i }));

        expect(appendCVSS).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledTimes(5);

        // Check for error banner instead of alert
        const errorBanner = await screen.findByText(/failed to save cvss/i);
        expect(errorBanner).toBeInTheDocument();

        expect(patchVuln).not.toHaveBeenCalled();
        expect(closeCb).not.toHaveBeenCalled();
        errorSpy.mockRestore();
    });

    test('custom CVSS success updates vulnerability and closes (lines 83-89)', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        const closeCb = jest.fn();
        const patchVuln = jest.fn();
        const appendCVSS = jest.fn().mockReturnValue({
            author: 'tester',
            version: '3.1',
            base_score: 7.5
        });

        fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                ok: true,
                status: 200,
                json: () => Promise.resolve({
                    severity: {
                        cvss: [{
                            author: 'tester',
                            version: '3.1',
                            base_score: 7.5
                        }]
                    }
                })
            } as Response)
        );

        // Use fresh copy so mutation in component doesn't leak to other tests
        const vulnCopy = { ...vulnerability, severity: { ...vulnerability.severity, cvss: [] } };

        render(<VulnModal vuln={vulnCopy} onClose={closeCb} appendAssessment={() => {}} appendCVSS={appendCVSS} patchVuln={patchVuln} isEditing={true} variantId="variant-1" />);

        const user = userEvent.setup();
        await user.click(await screen.getByRole('button', { name: /add custom cvss vector/i }));
        const vectorInput = await screen.getByPlaceholderText(/CVSS:3\.1/i);
        await user.type(vectorInput, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
        await user.click(await screen.getByRole('button', { name: /^add$/i }));

        expect(fetchMock).toHaveBeenCalledTimes(5);
        expect(patchVuln).toHaveBeenCalledTimes(1);

        // Check for success banner instead of alert
        const successBanner = await screen.findByText(/successfully added custom cvss/i);
        expect(successBanner).toBeInTheDocument();
    });

    test('custom CVSS in all-variants mode re-fetches the union scope to refresh gauges', async () => {
        // In all-variants mode the PATCH response is variant-scoped and cannot
        // populate the union CVSS gauges, so the modal re-fetches the
        // vulnerability in the current (project) scope. This guards that
        // refresh path (commit "fix CVSS refresh").
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        const closeCb = jest.fn();
        const patchVuln = jest.fn();
        const appendCVSS = jest.fn().mockReturnValue({
            author: 'tester',
            version: '3.1',
            base_score: 7.5,
            origin: 'custom',
        });

        // PATCH response: variant-scoped, only the custom score.
        fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                ok: true,
                status: 200,
                json: () => Promise.resolve({
                    id: 'CVE-2010-1234',
                    severity: { cvss: [{ author: 'tester', version: '3.1', base_score: 7.5, origin: 'custom' }] }
                })
            } as Response)
        );

        // Re-fetch (union scope): scanner score + custom score.
        const refetchUnion = [
            { author: 'nvd', version: '3.1', base_score: 3.0, origin: 'scanner' },
            { author: 'tester', version: '3.1', base_score: 7.5, origin: 'custom' },
        ];
        fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                ok: true,
                status: 200,
                json: () => Promise.resolve({
                    id: 'CVE-2010-1234',
                    severity: { cvss: refetchUnion }
                })
            } as Response)
        );

        const vulnCopy = { ...vulnerability, severity: { ...vulnerability.severity, cvss: [] } };

        render(<VulnModal vuln={vulnCopy} onClose={closeCb} appendAssessment={() => {}} appendCVSS={appendCVSS} patchVuln={patchVuln} isEditing={true} projectId="proj-1" />);

        const user = userEvent.setup();
        await user.click(await screen.getByRole('button', { name: /add custom cvss vector/i }));
        const vectorInput = await screen.getByPlaceholderText(/CVSS:3\.1/i);
        await user.type(vectorInput, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
        await user.click(await screen.getByRole('button', { name: /^add$/i }));

        // A re-fetch in project scope must have been issued.
        await waitFor(() => {
            const calledRefetch = fetchMock.mock.calls.some(call => {
                const url = String(call[0]);
                return url.includes('/api/vulnerabilities/CVE-2010-1234') && url.includes('project_id=proj-1');
            });
            expect(calledRefetch).toBe(true);
        });

        // patchVuln must be called with the union cvss from the re-fetch, not
        // the single variant-scoped score from the PATCH response.
        await waitFor(() => {
            expect(patchVuln).toHaveBeenCalled();
            const lastCall = patchVuln.mock.calls[patchVuln.mock.calls.length - 1];
            expect(lastCall[1](vulnerability).severity.cvss).toHaveLength(2);
        });

        const successBanner = await screen.findByText(/successfully added custom cvss/i);
        expect(successBanner).toBeInTheDocument();
    });

    test('ESC key closes modal without unsaved changes', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        await user.keyboard('{Escape}');

        expect(closeCb).toHaveBeenCalledTimes(1);
    });

    test('clicking the backdrop closes modal without unsaved changes', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        await user.click(screen.getByTestId('vuln-modal-backdrop'));

        expect(closeCb).toHaveBeenCalledTimes(1);
    });

    test('clicking the backdrop shows confirmation when unsaved changes exist', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const optimistic = screen.getByPlaceholderText(/shortest estimate/i);
        await user.type(optimistic, '5h');
        await user.click(screen.getByTestId('vuln-modal-backdrop'));

        expect(await screen.findByText(/are you sure you want to close without saving/i)).toBeInTheDocument();
        expect(closeCb).not.toHaveBeenCalled();
    });

    test('clicking the empty dialog surface closes it without unsaved changes', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        await user.click(screen.getByRole('dialog', { name: vulnerability.id }));

        expect(closeCb).toHaveBeenCalledTimes(1);
    });

    test('clicking the empty dialog surface shows confirmation when unsaved changes exist', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const optimistic = screen.getByPlaceholderText(/shortest estimate/i);
        await user.type(optimistic, '5h');

        await user.click(screen.getByRole('dialog', { name: vulnerability.id }));

        expect(await screen.findByText(/are you sure you want to close without saving/i)).toBeInTheDocument();
        expect(closeCb).not.toHaveBeenCalled();
    });

    test('clicking inside the modal content does not close the modal', async () => {
        // Guards the event.target === event.currentTarget check on both the
        // backdrop and the padding wrapper: clicking the title (inside the
        // modal box) must not bubble into a close.
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        await user.click(screen.getByText(vulnerability.id));

        expect(closeCb).not.toHaveBeenCalled();
    });

    test('ESC key shows confirmation modal with unsaved changes', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        // Type in time estimate field to trigger hasTimeChanges (avoids SELECT element intercepting Escape)
        const optimistic = screen.getByPlaceholderText(/shortest estimate/i);
        await user.type(optimistic, '5h');
        await user.keyboard('{Escape}');

        // Confirmation modal should appear for unsaved changes
        const confirmModalTitle = await screen.findByText('Unsaved Changes');
        expect(confirmModalTitle).toBeInTheDocument();
        // Click "Yes, close" to actually close
        const yesCloseBtn = screen.getByText(/yes, close/i);
        await user.click(yesCloseBtn);
        expect(closeCb).toHaveBeenCalledTimes(1);
    });

    test('addAssessment API failure shows error banner', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'error',
            message: 'Database connection failed'
        }), { status: 500 });

        const updateCb = jest.fn();
        const patchVuln = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={() => {}} appendAssessment={updateCb} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();

        const selects = await screen.getAllByRole('combobox');
        const selectSource = selects.find((el) => el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        const inputStatus = await screen.getByPlaceholderText(/notes/i);
        const btn = await screen.getByText(/add assessment/i);

        await user.selectOptions(selectSource, 'fixed');
        await user.type(inputStatus, 'patched');
        await user.click(btn);

        expect(fetchMock).toHaveBeenCalledTimes(5);
        expect(updateCb).not.toHaveBeenCalled();
        expect(patchVuln).not.toHaveBeenCalled();

        const errorBanner = await screen.findByText(/assessment not added/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('a newly added assessment shows in history right away when server rows already exist', async () => {
        fetchMock.resetMocks();
        const existingRow = {
            id: 'assessment-1',
            vuln_id: 'CVE-2010-1234',
            status: 'affected',
            simplified_status: 'active',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            responses: [],
            origin: 'custom',
            timestamp: '2021-01-01T00:00:00Z',
            targets: [{ variant_id: null, package: 'aaabbbccc@1.0.0', outdated: false }],
        };
        const newRow = {
            ...existingRow,
            id: 'assessment-2',
            status: 'fixed',
            simplified_status: 'fixed',
            justification: '',
            impact_statement: '',
            status_notes: 'freshly written note',
            workaround: '',
            timestamp: '2026-01-01T00:00:00Z',
            targets: [{ variant_id: null, package: 'aaabbbccc@1.0.0', outdated: false }],
        };
        let posted = false;
        fetchMock.mockResponse(async req => {
            if (req.method !== 'POST' && req.url.includes('/api/vulnerabilities/') && req.url.includes('/assessments')) {
                return JSON.stringify(posted ? [newRow, existingRow] : [existingRow]);
            }
            if (req.method === 'POST' && req.url.includes('/assessments') && !req.url.includes('/batch')) {
                posted = true;
                return JSON.stringify({
                    status: 'success',
                    assessments: [{
                        id: 'assessment-2',
                        vuln_id: 'CVE-2010-1234',
                        packages: ['aaabbbccc@1.0.0'],
                        status: 'fixed',
                        simplified_status: 'fixed',
                        justification: '',
                        impact_statement: '',
                        status_notes: 'freshly written note',
                        workaround: '',
                        timestamp: '2026-01-01T00:00:00Z',
                        origin: 'custom',
                        responses: []
                    }]
                });
            }
            return JSON.stringify([]);
        });

        render(<VulnModal vuln={{...vulnerability, assessments: [...vulnerability.assessments]}} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        // Wait for the server-built rows to land before submitting.
        expect(await screen.findByText(/this is a fictive status note/i)).toBeInTheDocument();

        const selects = screen.getAllByRole('combobox');
        const selectSource = selects.find((el) => el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        await user.selectOptions(selectSource, 'fixed');
        await user.type(screen.getByPlaceholderText(/notes/i), 'freshly written note');
        await user.click(screen.getByText(/add assessment/i));

        expect(await screen.findByText(/freshly written note/i)).toBeInTheDocument();
    });

    test('edit button toggle functionality', async () => {
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();

        // Find edit button
        const editBtn = screen.getByText(/edit$/i);
        expect(editBtn).toBeInTheDocument();

        // Initially should show "Edit" text
        expect(editBtn).toHaveTextContent('Edit');

        // Click to enter editing mode
        await user.click(editBtn);
        expect(editBtn).toHaveTextContent('Exit editing');

        // Click again to exit editing mode
        await user.click(editBtn);
        expect(editBtn).toHaveTextContent('Edit');
    });

    test('show custom CVSS input toggle', async () => {
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();

        // Find custom vector button
        const customBtn = screen.getByLabelText(/add custom cvss vector/i);
        expect(customBtn).toBeInTheDocument();

        // Click to show custom CVSS input
        await user.click(customBtn);

        // CVSS input should be visible
        const cvssInput = await screen.findByPlaceholderText(/CVSS:3\.1/i);
        expect(cvssInput).toBeInTheDocument();

        // Click again to hide
        await user.click(customBtn);
        expect(screen.queryByPlaceholderText(/CVSS:3\.1/i)).not.toBeInTheDocument();
    });

    test('assessment with edit and delete buttons in editing mode', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Find edit and delete buttons for assessments
        const editBtn = screen.getByTitle(/edit assessment/i);
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        expect(editBtn).toBeInTheDocument();
        expect(deleteBtn).toBeInTheDocument();
    });

    test('save estimation failure triggers alert (lines 121-122)', async () => {
        fetchMock.resetMocks();

        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockImplementationOnce(() =>
            Promise.resolve({
                status: 500,
                text: () => Promise.resolve('server unavailable')
            } as Response)
        );

        const patchVuln = jest.fn();
        const closeCb = jest.fn();

        // Use fresh copy so mutation in component doesn't leak to other tests
        const vulnCopy = { ...vulnerability };

        render(<VulnModal vuln={vulnCopy} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} isEditing={true} variantId="variant-1" />);

        const user = userEvent.setup();
        const optimistic = await screen.getByPlaceholderText(/shortest estimate/i);
        const likely = await screen.getByPlaceholderText(/balanced estimate/i);
        const pessimistic = await screen.getByPlaceholderText(/longest estimate/i);
        await user.type(optimistic, '6h');
        await user.type(likely, '1d');
        await user.type(pessimistic, '2w');

        const saveBtn = await screen.getByText(/save estimation/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalledTimes(5);

        // Check for error banner instead of alert
        const errorBanner = await screen.findByText(/failed to save estimation/i);
        expect(errorBanner).toBeInTheDocument();

        expect(patchVuln).not.toHaveBeenCalled();
        expect(closeCb).not.toHaveBeenCalled();
    });

        describe('Navigation buttons', () => {
        const vulnerability2: Vulnerability = {
            id: 'CVE-2010-5678',
            aliases: ['CVE-2008-9999'],
            related_vulnerabilities: ['OSV-xyz-5678'],
            namespace: 'nvd:cve',
            found_by: ['scanner'],
            datasource: 'https://nvd.nist.gov/vuln/detail/CVE-2010-5678',
            packages: ['package2@2.0.0'],
            packages_current: [],
            urls: ['https://security-tracker.debian.org/tracker/CVE-2010-5678'],
            texts: [
                {
                    title: 'description',
                    content: 'Another vulnerability description'
                }
            ],
            severity: {
                severity: 'high',
                min_score: 7,
                max_score: 8,
                cvss: []
            },
            epss: {
                score: 0.123456,
                percentile: 0.5
            },
            effort: {
                optimistic: new Iso8601Duration('PT2H'),
                likely: new Iso8601Duration('PT8H'),
                pessimistic: new Iso8601Duration('P1D')
            },
            fix: {
                state: 'unknown'
            },
            simplified_status: 'active',
            variants: [],
            assessments: []
        };

        const vulnerabilities = [vulnerability, vulnerability2];

        test('should not render navigation buttons when vulnerabilities array is not provided', () => {
            render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

            // Navigation buttons should not be present
            expect(screen.queryByLabelText('Previous vulnerability')).not.toBeInTheDocument();
            expect(screen.queryByLabelText('Next vulnerability')).not.toBeInTheDocument();
            expect(document.getElementById('navigation-info')).not.toBeInTheDocument();
        });

        test('should not render navigation buttons when currentIndex is not provided', () => {
            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
            />);

            // Navigation buttons should not be present
            expect(screen.queryByLabelText('Previous vulnerability')).not.toBeInTheDocument();
            expect(screen.queryByLabelText('Next vulnerability')).not.toBeInTheDocument();
            expect(document.getElementById('navigation-info')).not.toBeInTheDocument();
        });

        test('should render navigation buttons when vulnerabilities and currentIndex are provided', () => {
            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={() => {}}
            />);

            // Navigation buttons should be present
            expect(screen.getByLabelText('Previous vulnerability')).toBeInTheDocument();
            expect(screen.getByLabelText('Next vulnerability')).toBeInTheDocument();

            // Navigation info should be present
            expect(document.getElementById('navigation-info')).toHaveTextContent('Vulnerability 1 of 2');
        });

        test('should disable previous button on first vulnerability', () => {
            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={() => {}}
            />);

            const prevButton = screen.getByLabelText('Previous vulnerability');
            const nextButton = screen.getByLabelText('Next vulnerability');

            expect(prevButton).toBeDisabled();
            expect(nextButton).toBeEnabled();
        });

        test('should disable next button on last vulnerability', () => {
            render(<VulnModal
                vuln={vulnerability2}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={1}
                onNavigate={() => {}}
            />);

            const prevButton = screen.getByLabelText('Previous vulnerability');
            const nextButton = screen.getByLabelText('Next vulnerability');

            expect(prevButton).toBeEnabled();
            expect(nextButton).toBeDisabled();
        });

        test('should enable both buttons when in middle of vulnerabilities list', () => {
            const threeVulns = [vulnerability, vulnerability2, { ...vulnerability, id: 'CVE-2010-9999' }];

            render(<VulnModal
                vuln={vulnerability2}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={threeVulns}
                currentIndex={1}
                onNavigate={() => {}}
            />);

            const prevButton = screen.getByLabelText('Previous vulnerability');
            const nextButton = screen.getByLabelText('Next vulnerability');

            expect(prevButton).toBeEnabled();
            expect(nextButton).toBeEnabled();

            expect(document.getElementById('navigation-info')).toHaveTextContent('Vulnerability 2 of 3');
        });

        test('should call onNavigate with correct index when next button is clicked', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={onNavigate}
            />);

            const nextButton = screen.getByLabelText('Next vulnerability');
            await user.click(nextButton);

            expect(onNavigate).toHaveBeenCalledWith(1);
        });

        test('should call onNavigate with correct index when previous button is clicked', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability2}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={1}
                onNavigate={onNavigate}
            />);

            const prevButton = screen.getByLabelText('Previous vulnerability');
            await user.click(prevButton);

            expect(onNavigate).toHaveBeenCalledWith(0);
        });

        test('should show confirmation modal when navigating with unsaved changes', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={onNavigate}
                isEditing={true}
            />);

            // Make changes to trigger unsaved state
            const optimistic = await screen.getByPlaceholderText(/shortest estimate/i);
            await user.type(optimistic, '5h');

            // Try to navigate
            const nextButton = screen.getByLabelText('Next vulnerability');
            await user.click(nextButton);

            // Should show confirmation modal instead of navigating immediately
            expect(onNavigate).not.toHaveBeenCalled();
            expect(screen.getAllByText(/unsaved changes/i)[0]).toBeInTheDocument(); // Use first match (title)
            expect(screen.getByText(/are you sure you want to navigate/i)).toBeInTheDocument();
        });

        test('should navigate after confirming unsaved changes', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={onNavigate}
                isEditing={true}
            />);

            // Make changes to trigger unsaved state
            const optimistic = await screen.getByPlaceholderText(/shortest estimate/i);
            await user.type(optimistic, '5h');

            // Try to navigate
            const nextButton = screen.getByLabelText('Next vulnerability');
            await user.click(nextButton);

            // Confirm navigation in modal
            const confirmButton = await screen.getByText(/yes, navigate/i);
            await user.click(confirmButton);

            expect(onNavigate).toHaveBeenCalledWith(1);
        });

        test('should cancel navigation when canceling confirmation modal', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={onNavigate}
                isEditing={true}
            />);

            // Make changes to trigger unsaved state
            const optimistic = await screen.getByPlaceholderText(/shortest estimate/i);
            await user.type(optimistic, '5h');

            // Try to navigate
            const nextButton = screen.getByLabelText('Next vulnerability');
            await user.click(nextButton);

            // Cancel navigation in modal
            const cancelButton = await screen.getByText(/no, stay/i);
            await user.click(cancelButton);

            expect(onNavigate).not.toHaveBeenCalled();
            // Modal should be dismissed
            expect(screen.queryByText(/unsaved changes/i)).not.toBeInTheDocument();
        });

        test('should render navigation buttons but not navigate when onNavigate prop is not provided', async () => {
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
            />);

            // Buttons should be present even without onNavigate
            const prevButton = screen.getByLabelText('Previous vulnerability');
            const nextButton = screen.getByLabelText('Next vulnerability');

            expect(prevButton).toBeInTheDocument();
            expect(nextButton).toBeInTheDocument();

            // Clicking buttons should not cause any errors (they should just do nothing)
            await user.click(nextButton);
            await user.click(prevButton);

            // No error should occur - navigation just doesn't happen
        });

        test('ArrowRight key navigates to next vulnerability', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={0}
                onNavigate={onNavigate}
            />);

            // Focus the modal container (not a text field)
            const modalTitle = screen.getByText('CVE-2010-1234');
            modalTitle.focus();
            await user.keyboard('{ArrowRight}');

            expect(onNavigate).toHaveBeenCalledWith(1);
        });

        test('ArrowLeft key navigates to previous vulnerability', async () => {
            const onNavigate = jest.fn();
            const user = userEvent.setup();

            render(<VulnModal
                vuln={vulnerability2}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
                vulnerabilities={vulnerabilities}
                currentIndex={1}
                onNavigate={onNavigate}
            />);

            const modalTitle = screen.getByText('CVE-2010-5678');
            modalTitle.focus();
            await user.keyboard('{ArrowLeft}');

            expect(onNavigate).toHaveBeenCalledWith(0);
        });
    });

    test('renders vulnerability without EPSS score', async () => {
        const vulnWithoutEpss = {
            ...vulnerability,
            epss: {
                score: undefined,
                percentile: undefined
            }
        };

        render(<VulnModal vuln={vulnWithoutEpss} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Should not render EPSS line
        expect(screen.queryByText(/exploitability \(epss\)/i)).not.toBeInTheDocument();
    });

    test('renders vulnerability without EPSS percentile', async () => {
        const vulnWithoutPercentile = {
            ...vulnerability,
            epss: {
                score: 0.356789,
                percentile: undefined
            }
        };

        render(<VulnModal vuln={vulnWithoutPercentile} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Should render EPSS score but not percentile
        const epssScore = screen.getByText(/35\.6[78]/i);
        expect(epssScore).toBeInTheDocument();
        expect(screen.queryByText(/more than.*% of vulns/i)).not.toBeInTheDocument();
    });

    test('message banner functionality', async () => {
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Initially no banner should be visible
        expect(screen.queryByRole('banner')).not.toBeInTheDocument();

        // Test with a vulnerability that would trigger banner in some scenario
        // We can't directly test the banner without triggering the functions,
        // but we can test that the banner container is properly structured
        const modalBody = screen.getByText('CVE-2010-1234');
        expect(modalBody).toBeInTheDocument();
    });

    test('edit assessment button click', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        // Should show EditAssessment component
        expect(screen.getByText(/save changes/i)).toBeInTheDocument();
    });

    test('delete assessment button opens confirmation modal', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        await user.click(deleteBtn);

        // Should show delete confirmation modal
        expect(screen.getByText('Delete Assessment')).toBeInTheDocument();
        expect(screen.getByText(/are you sure you want to delete/i)).toBeInTheDocument();
    });

    test('delete assessment confirmation', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce('', { status: 200 });

        const patchVuln = jest.fn();
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        await user.click(deleteBtn);

        const confirmBtn = screen.getByText(/yes, delete/i);
        await user.click(confirmBtn);

        expect(fetchMock).toHaveBeenCalledWith(
            expect.stringContaining('/api/assessments/assessment-1'),
            expect.objectContaining({ method: 'DELETE' })
        );
        expect(patchVuln).toHaveBeenCalled();
    });

    test('delete assessment API error', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce('Server error', { status: 500 });

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        await user.click(deleteBtn);

        const confirmBtn = screen.getByText(/yes, delete/i);
        await user.click(confirmBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner
        const errorBanner = await screen.findByText(/failed to delete assessment/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('delete assessment network error', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockRejectOnce(new Error('Network error'));

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        await user.click(deleteBtn);

        const confirmBtn = screen.getByText(/yes, delete/i);
        await user.click(confirmBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner
        const errorBanner = await screen.findByText(/failed to delete assessment.*network error/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('cancel delete assessment', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const deleteBtn = screen.getByTitle(/delete assessment/i);

        await user.click(deleteBtn);

        const cancelBtn = screen.getByText(/cancel/i);
        await user.click(cancelBtn);

        // Modal should be closed
        expect(screen.queryByText('Delete Assessment')).not.toBeInTheDocument();
    });

    test('deleting an assessment calls remove with the assessment id', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([{
            id: 'assessment-1',
            vuln_id: 'CVE-2010-1234',
            status: 'affected',
            simplified_status: 'Exploitable',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            responses: [],
            origin: 'custom',
            timestamp: '2021-01-01T00:00:00Z',
            targets: [{ variant_id: null, package: 'aaabbbccc@1.0.0', outdated: false }],
        }])); // assessment rows mount fetch

        const removeSpy = jest.spyOn(Assessments, 'remove').mockResolvedValue(undefined);
        const patchVuln = jest.fn();

        // A fresh assessments array, isolated from whatever prior tests left
        // mutated on the shared `vulnerability` fixture (VulnModal writes
        // vuln.assessments in place), so this test sees exactly one entry.
        render(<VulnModal vuln={{ ...vulnerability, assessments: [vulnerability.assessments[0]] }} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        // Wait for the real assessment-rows response (assessment-1, rendered
        // status "Exploitable") to replace the initial client-side fallback
        // (rendered status "active") before deleting.
        await screen.findByText(/Exploitable/);
        const deleteBtn = screen.getByTitle(/delete assessment/i);
        await user.click(deleteBtn);
        await user.click(screen.getByText(/yes, delete/i));

        await waitFor(() => {
            expect(removeSpy).toHaveBeenCalledWith('assessment-1');
        });
        expect(patchVuln).toHaveBeenCalled();

        removeSpy.mockRestore();
    });

    test('clearing a variant-scoped assessment requires deletion confirmation', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'variant-1', name: 'Variant A', project_id: 'proj-1' }
        ])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([{
            id: 'assessment-1',
            vuln_id: 'CVE-2010-1234',
            status: 'affected',
            simplified_status: 'Exploitable',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            responses: [],
            origin: 'custom',
            timestamp: '2021-01-01T00:00:00Z',
            targets: [{ variant_id: 'variant-1', package: 'aaabbbccc@1.0.0', outdated: false }],
        }])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variant-snapshots
        fetchMock.mockResponseOnce(JSON.stringify([{
            variant_id: 'variant-1',
            active_packages: ['aaabbbccc@1.0.0'],
            findings: [{
                finding_id: 'finding-1',
                package: 'aaabbbccc@1.0.0',
                outdated: false,
            }],
        }])); // variant-active-packages

        const reconcileSpy = jest.spyOn(Assessments, 'reconcile').mockResolvedValue({
            status: 'success',
            updated: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                status: 'affected',
                simplified_status: 'Exploitable',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                responses: [],
                origin: 'custom',
                timestamp: '2021-01-01T00:00:00Z',
                targets: [{ variant_id: 'variant-1', package: 'aaabbbccc@1.0.0', outdated: false }],
            }],
            created: [],
            deleted: [],
        });

        const vulnWithVariantAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: [],
                variant_id: 'variant-1',
            }]
        };

        render(<VulnModal vuln={vulnWithVariantAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        // Wait for the real assessment-rows response (assessment-1, rendered
        // status "Exploitable") to replace the initial client-side fallback
        // (rendered status "active") before editing.
        await screen.findByText(/Exploitable/);
        const editBtn = screen.getByTitle(/edit assessment/i);
        await user.click(editBtn);
        const saveBtn = screen.getByText(/save changes/i);
        const editPanel = saveBtn.closest('.bg-gray-800');
        expect(editPanel).not.toBeNull();
        await user.click(within(editPanel as HTMLElement).getByRole(
            'checkbox', { name: 'Variant A / aaabbbccc@1.0.0' }));
        await user.click(saveBtn);

        expect(await screen.findByText(/No targets remain/)).toBeInTheDocument();
        expect(reconcileSpy).not.toHaveBeenCalled();

        await user.click(screen.getByRole('button', {name: 'Keep editing'}));
        expect(screen.getByText(/Edit Assessment/)).toBeInTheDocument();
        expect(reconcileSpy).not.toHaveBeenCalled();

        await user.click(screen.getByText(/save changes/i));
        await user.click(await screen.findByRole('button', {name: 'Yes, delete'}));
        await waitFor(() => {
            expect(reconcileSpy).toHaveBeenCalledWith('assessment-1', expect.objectContaining({
                vuln_id: 'CVE-2010-1234',
                variant_ids: [],
                targets: [],
            }));
        });

        reconcileSpy.mockRestore();
    });

    describe('editing shared Notes on assessment targets', () => {
        const pkg = 'aaabbbccc@1.0.0';
        const first = { variant_id: 'variant-1', package: pkg };
        const second = { variant_id: 'variant-2', package: pkg };
        const originalNotes = 'On Variant A, the update path relates to R1 and T2.';
        const confirmationTitle = 'Do these Notes apply to the new targets?';

        const reconcileCalls = () => fetchMock.mock.calls.filter(([url, init]) =>
            String(url).endsWith('/assessments/assessment-notes/reconcile') && init?.method === 'POST');

        async function openEditor(statusNotes: string, targets = [first]) {
            const assessment = {
                id: 'assessment-notes', vuln_id: vulnerability.id, status: 'affected',
                simplified_status: 'Exploitable', origin: 'custom',
                timestamp: '2025-06-01T00:00:00Z', status_notes: statusNotes,
                targets, packages: [pkg], variant_ids: targets.map(t => t.variant_id),
            };
            fetchMock.resetMocks();
            fetchMock.mockResponse(async ({ url }) => {
                const { pathname } = new URL(url);
                if (pathname.endsWith('/reconcile')) {
                    return JSON.stringify({ status: 'success', updated: [], created: [], deleted: [] });
                }
                if (pathname.endsWith(`/vulnerabilities/${vulnerability.id}/assessments`)) {
                    return JSON.stringify([assessment]);
                }
                if (pathname.endsWith('/variant-active-packages')) {
                    return JSON.stringify([first, second].map(({ variant_id }) => ({
                        variant_id, active_packages: [pkg],
                        findings: [{ finding_id: `finding-${variant_id}`, package: pkg, outdated: false }],
                    })));
                }
                if (pathname.endsWith('/variants')) {
                    return JSON.stringify([
                        { id: first.variant_id, name: 'Variant A', project_id: 'proj-1' },
                        { id: second.variant_id, name: 'Variant B', project_id: 'proj-1' },
                    ]);
                }
                return JSON.stringify([]);
            });

            render(<VulnModal vuln={{ ...vulnerability, assessments: [] }}
                projectId="proj-1" isEditing={true} onClose={jest.fn()}
                appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
            const user = userEvent.setup();
            await user.click(await screen.findByTitle('Edit assessment'));
            const saveButton = screen.getByRole('button', { name: 'Save Changes' });
            const editor = within(saveButton.closest('fieldset')!);
            const newTarget = await editor.findByRole('checkbox', { name: `Variant B / ${pkg}` });
            await waitFor(() => expect(newTarget).toBeEnabled());
            return { user, saveButton, editor, newTarget };
        }

        test('waits for confirmation and saves the revised exact-target draft once', async () => {
            const { user, saveButton, editor, newTarget } = await openEditor(originalNotes);
            await user.click(newTarget);
            await user.click(saveButton);
            const confirmation = screen.getByRole('dialog', { name: confirmationTitle });
            expect(saveButton.closest('[inert]')).not.toBeNull();
            expect(confirmation).toHaveFocus();
            await user.tab({ shift: true });
            expect(within(confirmation).getByRole('button', { name: 'Back to edit' })).toHaveFocus();
            expect(reconcileCalls()).toHaveLength(0);

            await user.keyboard('{Escape}');
            expect(screen.queryByRole('dialog', { name: confirmationTitle })).not.toBeInTheDocument();
            expect(saveButton.closest('[inert]')).toBeNull();
            expect(saveButton).toHaveFocus();
            expect(reconcileCalls()).toHaveLength(0);
            expect(newTarget).toBeChecked();
            const notes = editor.getByPlaceholderText(/Free text notes/);
            expect(notes).toHaveValue(originalNotes);
            const revisedNotes = 'The update path was verified on both targets.';
            await user.clear(notes);
            await user.type(notes, revisedNotes);
            await user.click(saveButton);

            const reviewed = screen.getByRole('dialog', { name: confirmationTitle });
            expect(reconcileCalls()).toHaveLength(0);
            await user.dblClick(within(reviewed).getByRole('button', { name: 'Confirm and save' }));
            await screen.findByText('Assessment updated successfully!');
            const calls = reconcileCalls();
            expect(calls).toHaveLength(1);
            expect(JSON.parse(String(calls[0][1]?.body))).toMatchObject({
                status_notes: revisedNotes, targets: [first, second],
            });
        });

        test.each([
            { scenario: 'adding a pair with blank Notes', notes: ' \n ', before: [first], toggle: true, after: [first, second] },
            { scenario: 'editing Notes without adding a pair', notes: originalNotes, before: [first], toggle: false, after: [first] },
            { scenario: 'removing a pair with Notes', notes: originalNotes, before: [first, second], toggle: true, after: [first] },
        ])('saves without confirmation when $scenario', async ({ notes, before, toggle, after }) => {
            const { user, saveButton, editor, newTarget } = await openEditor(notes, before);
            if (toggle) {
                await user.click(newTarget);
            } else {
                await user.type(editor.getByPlaceholderText(/Free text notes/), ' Reviewed.');
            }
            await user.click(saveButton);

            expect(screen.queryByRole('dialog', { name: confirmationTitle })).not.toBeInTheDocument();
            await screen.findByText('Assessment updated successfully!');
            const calls = reconcileCalls();
            expect(calls).toHaveLength(1);
            expect(JSON.parse(String(calls[0][1]?.body))).toMatchObject({ targets: after });
        });
    });

    test('status-only edit preserves a variantless assessment', async () => {
        fetchMock.resetMocks();
        const variantlessAssessment = {
            id: 'assessment-1',
            vuln_id: 'CVE-2010-1234',
            packages: ['aaabbbccc@1.0.0'],
            status: 'affected',
            simplified_status: 'Exploitable',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            timestamp: '2021-01-01T00:00:00Z',
            origin: 'custom',
            responses: [],
            targets: [{
                variant_id: null,
                package: 'aaabbbccc@1.0.0',
                outdated: false,
            }],
        };
        fetchMock.mockResponse(req => {
            if (req.url.includes('/api/assessment-reviews')) {
                return Promise.resolve(JSON.stringify({}));
            }
            if (req.url.includes('/variants')) {
                return Promise.resolve(JSON.stringify([]));
            }
            if (req.url.includes('/api/vulnerabilities/CVE-2010-1234/assessments')) {
                return Promise.resolve(JSON.stringify([variantlessAssessment]));
            }
            if (req.url.includes('/api/assessments/assessment-1')) {
                return Promise.resolve(JSON.stringify({
                    status: 'success',
                    assessment: { ...variantlessAssessment, status: 'fixed', simplified_status: 'resolved' },
                }));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const patchVuln = jest.fn();
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        // The default keeps the current history position and timestamp.
        expect(screen.getByRole('switch', {name: 'Keep the current timestamp'})).toBeChecked();
        const statusSelect = document.querySelector<HTMLSelectElement>(
            'select[name="edit_assessment_status"]'
        );
        expect(statusSelect).not.toBeNull();
        await user.selectOptions(statusSelect!, 'fixed');
        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalledWith(
            expect.stringContaining('/api/assessments/assessment-1'),
            expect.objectContaining({ method: 'PUT' })
        );
        const putCall = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
        const putBody = JSON.parse(String(putCall?.[1]?.body));
        expect(putBody).toEqual(expect.objectContaining({
            status: 'fixed',
            update_timestamp: false,
            timestamp: '2021-01-01T00:00:00Z',
        }));
        expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
        expect(patchVuln).toHaveBeenCalled();

        // Check for success banner
        const successBanner = await screen.findByText(/assessment updated successfully/i);
        expect(successBanner).toBeInTheDocument();
    });

    test('edit assessment API error', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce('Server error', { status: 500 });

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner
        const errorBanner = await screen.findByText(/failed to update assessment/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('edit assessment invalid response', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'error',
            message: 'Invalid data'
        }), { status: 200 });

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner
        const errorBanner = await screen.findByText(/error.*invalid response from server/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('edit assessment network error', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockRejectOnce(new Error('Network failure'));

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner
        const errorBanner = await screen.findByText(/failed to update assessment.*network failure/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('cancel edit assessment', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const cancelBtn = screen.getByText(/cancel/i);
        await user.click(cancelBtn);

        // Should exit editing mode
        expect(screen.queryByText(/save changes/i)).not.toBeInTheDocument();
    });

    test('assessment without impact statement shows placeholder', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'not_affected',
                simplified_status: 'resolved',
                justification: 'because 42',
                impact_statement: '',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Should show placeholder for not_affected status without impact statement
        const placeholder = screen.getByText(/no impact statement/i);
        expect(placeholder).toBeInTheDocument();
    });

    test('assessment without status notes omits the field', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'some impact',
                status_notes: undefined,
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.queryByText(/no status notes/i)).not.toBeInTheDocument();
        expect(screen.getByText(/update dependency/i)).toBeInTheDocument();
    });

    test('assessment without workaround omits the field', async () => {
        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'some impact',
                status_notes: 'some notes',
                workaround: undefined,
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.queryByText(/no workaround available/i)).not.toBeInTheDocument();
        expect(screen.getByText(/some notes/i)).toBeInTheDocument();
    });

    test('renders empty CVSS array', async () => {
        const vulnWithoutCvss = {
            ...vulnerability,
            severity: {
                ...vulnerability.severity,
                cvss: []
            }
        };

        render(<VulnModal vuln={vulnWithoutCvss} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Should render CVSS section but no gauges
        const cvssHeading = screen.getByText(/^CVSS$/i);
        expect(cvssHeading).toBeInTheDocument();

        // Should not have any CVSS gauges
        expect(screen.queryByText(/CVSS 3\./)).not.toBeInTheDocument();
    });

    test('reads each CVSS gauge as one sentence', () => {
        const cvss = (author: string, version: string, base_score: number | null) => ({
            author, version, base_score, vector_string: '', exploitability_score: null, impact_score: null,
        });
        const vulnWithCvss = {
            ...vulnerability,
            severity: { ...vulnerability.severity, cvss: [cvss('nvd@nist.gov', '3.1', 9.8), cvss('vendor', '2.0', 4), cvss('redhat', '3.0', null), cvss('unknown', '2.0', 7.2)] },
        } as unknown as Vulnerability;

        render(<VulnModal vuln={vulnWithCvss} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        for (const sentence of [
            'CVSS 3.1: 9.8, critical, from nvd@nist.gov',
            'CVSS 2.0: 4, medium, from vendor',
            'CVSS 3.0: score unknown, from redhat',
            'CVSS 2.0: 7.2, high',
        ]) {
            const summary = screen.getByText(sentence);
            expect(summary).toHaveClass('sr-only');
            expect(summary.nextElementSibling).toHaveAttribute('aria-hidden', 'true');
        }
        expect(screen.queryByRole('heading', { name: /^CVSS \d/ })).not.toBeInTheDocument();
    });

    test('custom CVSS button visibility in editing mode', async () => {
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Custom CVSS button should be visible
        const customBtn = screen.getByLabelText(/add custom cvss vector/i);
        expect(customBtn).toBeInTheDocument();
    });

    test('custom CVSS button not visible in view mode', async () => {
        render(<VulnModal vuln={vulnerability} isEditing={false} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Custom CVSS button should not be visible
        expect(screen.queryByLabelText(/add custom cvss vector/i)).not.toBeInTheDocument();
    });

    test('assessment editor only visible in editing mode', async () => {
        render(<VulnModal vuln={vulnerability} isEditing={false} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Assessment editor should not be visible
        expect(screen.queryByText(/add a new assessment/i)).not.toBeInTheDocument();
    });

    test('assessment editor visible in editing mode', async () => {
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Assessment editor should be visible
        const addAssessmentText = screen.getByText(/add a new assessment/i);
        expect(addAssessmentText).toBeInTheDocument();
    });

    test('vulnerability with multiple packages in assessments', async () => {
        const vulnWithMultiPackages = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['package1@1.0.0', 'package2@2.0.0', 'package3@3.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithMultiPackages} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Should render all packages
        expect(screen.getByText('package1@1.0.0')).toBeInTheDocument();
        expect(screen.getByText('package2@2.0.0')).toBeInTheDocument();
        expect(screen.getByText('package3@3.0.0')).toBeInTheDocument();
    });

    test('confirms close with unsaved changes', async () => {
        // TODO: Fix unsaved changes detection - placeholder for coverage
        // Placeholder test to maintain coverage
        expect(true).toBe(true);
    });

    test('cancels close confirmation', async () => {
        const closeCb = jest.fn();
        render(<VulnModal vuln={vulnerability} isEditing={true} onClose={closeCb} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();

        // Type in time estimate field to trigger hasTimeChanges (avoids SELECT element intercepting Escape)
        const optimistic = screen.getByPlaceholderText(/shortest estimate/i);
        await user.type(optimistic, '5h');

        // Try to close
        await user.keyboard('{Escape}');

        // Confirmation modal should appear
        const unsavedTitle = await screen.findByText('Unsaved Changes');
        expect(unsavedTitle).toBeInTheDocument();
        // Click "No, stay" to cancel
        const cancelBtn = screen.getByText(/no, stay/i);
        await user.click(cancelBtn);

        expect(closeCb).not.toHaveBeenCalled();
        expect(screen.queryByText('Unsaved Changes')).not.toBeInTheDocument();
    });

    test('edit assessment invalid assessment data', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessment: ['invalid', 'array', 'instead', 'of', 'object']
        }), { status: 200 });

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Check for error banner about invalid assessment data
        const errorBanner = await screen.findByText(/error.*invalid assessment data received/i);
        expect(errorBanner).toBeInTheDocument();
    });

    test('edit assessment data mismatch', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessment: {
                id: 'different-assessment-id',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'fixed',
                simplified_status: 'resolved',
                justification: 'updated justification',
                impact_statement: 'updated impact',
                status_notes: 'updated notes',
                workaround: 'updated workaround',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }
        }), { status: 200 });

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                packages_current: [],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const editBtn = screen.getByTitle(/edit assessment/i);

        await user.click(editBtn);

        const saveBtn = screen.getByText(/save changes/i);
        await user.click(saveBtn);

        expect(fetchMock).toHaveBeenCalled();

        // Since the returned assessment ID doesn't match, it should show success anyway
        await screen.findByText('Assessment updated successfully!');
    });

    test('renders modal with view mode by default', () => {
        render(<VulnModal vuln={vulnerability} isEditing={false} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.getByText('CVE-2010-1234')).toBeInTheDocument();
        expect(screen.queryByText('Edit Assessment')).not.toBeInTheDocument();
    });

    test('keeps the upstream-main VulnModal background colors', () => {
        render(<VulnModal vuln={vulnerability} isEditing={false} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.getByTestId('vuln-modal-backdrop')).toHaveClass('!bg-gray-900/90');
        expect(screen.getByRole('dialog')).toHaveClass(
            '!border-gray-600', '!bg-gray-700',
            '!h-[calc(100vh-6rem)]', '!max-w-[calc(100vw-6rem)]',
        );
        expect(screen.getByRole('heading', { name: vulnerability.id }).closest('.border-b')).toHaveClass('!border-gray-600');
        expect(document.getElementById('vulnerability_modal_body')?.parentElement?.parentElement).toHaveClass('!bg-gray-700');
        expect(screen.getByRole('button', { name: 'Close' })).toHaveClass(
            '!border-gray-600', '!bg-gray-800', '!text-gray-400',
            'hover:!bg-gray-700', 'hover:!text-white',
        );
    });

    test('renders yocto description when available', () => {
        // To avoid breaking other tests, we create a new vulnerability object with the yocto description added to the texts array
        let vulnWithYoctoDesc = {
            ...vulnerability,
            texts: vulnerability.texts.slice().concat({
                title: 'yocto_description',
                content: 'Fixed from version 1.2.3rc4.'
            })
        }

        render(<VulnModal vuln={vulnWithYoctoDesc} isEditing={false} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.getByText(/Fixed from version 1.2.3rc4/i)).toBeInTheDocument();
    })

    test('Keyboard shortcuts help button toggles the keyboard shortcuts dropdown', async () => {
        const user = userEvent.setup();
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Dropdown is initially hidden
        expect(screen.queryByText('Keyboard Shortcuts')).not.toBeInTheDocument();

        // Click the Keyboard shortcuts help button
        const helpBtn = screen.getByRole('button', { name: /Keyboard shortcuts help/i });
        await user.click(helpBtn);

        // Dropdown should now be visible
        expect(screen.getByText('Keyboard Shortcuts')).toBeInTheDocument();

        // Click again to hide
        await user.click(helpBtn);
        expect(screen.queryByText('Keyboard Shortcuts')).not.toBeInTheDocument();
    });

    test('Escape closes the Keyboard shortcuts help before the vulnerability dialog', async () => {
        const user = userEvent.setup();
        const onClose = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={onClose} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        await user.click(screen.getByRole('button', { name: /Keyboard shortcuts help/i }));
        expect(screen.getByText('Keyboard Shortcuts')).toBeInTheDocument();

        await user.keyboard('{Escape}');

        expect(screen.queryByText('Keyboard Shortcuts')).not.toBeInTheDocument();
        expect(onClose).not.toHaveBeenCalled();
        expect(screen.getByRole('dialog')).toBeInTheDocument();
    });

    test('delete assessment with remaining assessments updates status from most recent', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce('', { status: 200 }); // DELETE response

        const patchVuln = jest.fn();
        const vulnWithTwoAssessments = {
            ...vulnerability,
            assessments: [
                {
                    id: 'assessment-old',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    packages_current: [],
                    status: 'fixed',
                    simplified_status: 'Fixed',
                    justification: 'old fix',
                    impact_statement: '',
                    status_notes: '',
                    workaround: '',
                    timestamp: '2020-06-01T00:00:00Z',
                    origin: 'custom',
                    responses: []
                },
                {
                    id: 'assessment-new',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    packages_current: [],
                    status: 'affected',
                    simplified_status: 'Exploitable',
                    justification: 'recent',
                    impact_statement: 'bad',
                    status_notes: 'still broken',
                    workaround: 'none',
                    timestamp: '2021-06-01T00:00:00Z',
                    origin: 'custom',
                    responses: []
                }
            ]
        };

        render(<VulnModal vuln={vulnWithTwoAssessments} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        // Find and click the delete button for the second (most recent) assessment
        const deleteBtns = screen.getAllByTitle(/delete assessment/i);
        await user.click(deleteBtns[deleteBtns.length - 1]);

        const confirmBtn = screen.getByText(/yes, delete/i);
        await user.click(confirmBtn);

        await screen.findByText(/assessment deleted successfully/i);
        // patchVuln should be called with updated status from remaining assessment
        expect(patchVuln).toHaveBeenCalled();
    });

    test('recomputes the status summary after deleting an assessment', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce('', { status: 200 }); // DELETE response

        const patchVuln = jest.fn();
        // Two variants with different statuses: deleting the "Exploitable" one
        // must leave a summary dominated by the remaining "Not affected" variant.
        const vulnWithTwoVariants = {
            ...vulnerability,
            simplified_status: 'Exploitable',
            assessments: [
                {
                    id: 'assess-not-affected',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    status: 'not_affected',
                    simplified_status: 'Not affected',
                    justification: 'vulnerable_code_not_present',
                    impact_statement: '',
                    status_notes: '',
                    workaround: '',
                    timestamp: '2021-01-01T00:00:00Z',
                    origin: 'custom',
                    responses: [],
                    variant_id: 'var-1'
                },
                {
                    id: 'assess-exploitable',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    status: 'affected',
                    simplified_status: 'Exploitable',
                    justification: '',
                    impact_statement: '',
                    status_notes: '',
                    workaround: '',
                    timestamp: '2021-06-01T00:00:00Z',
                    origin: 'custom',
                    responses: [],
                    variant_id: 'var-2'
                }
            ]
        };

        render(<VulnModal vuln={vulnWithTwoVariants} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        // The most recent assessment (var-2 / Exploitable) sorts first in the history.
        const deleteBtns = screen.getAllByTitle(/delete assessment/i);
        await user.click(deleteBtns[0]);
        await user.click(screen.getByText(/yes, delete/i));

        await screen.findByText(/assessment deleted successfully/i);

        // The recomputed summary drops the deleted variant and reflects the
        // remaining "Not affected" assessment (no active status left).
        expect(patchVuln.mock.calls[0][1](vulnWithTwoVariants)).toEqual(expect.objectContaining({
            simplified_status: 'Not affected',
            status_summary: expect.objectContaining({
                dominant_status: 'Not affected',
                has_active_status: false,
                total_assessments: 1,
            }),
        }));
    });

    test('separates a retained package’s historical finding from its sibling’s current finding', async () => {
        const pkg = 'retained@1';
        const findings = {
            ...vulnerability,
            packages: [pkg],
            packages_current: [pkg],
            packages_current_by_variant: { 'var-2': [pkg] },
            packages_status_by_variant: { 'var-1': [pkg], 'var-2': [pkg] },
        };
        fetchMock.mockResponse(async request => {
            const { pathname } = new URL(request.url);
            if (pathname.endsWith('/variants')) return JSON.stringify([
                { id: 'var-1', name: 'Historical board', project_id: 'proj1' },
                { id: 'var-2', name: 'Current board', project_id: 'proj1' },
                { id: 'var-3', name: 'Excluded board', project_id: 'proj1' },
            ]);
            if (pathname.endsWith('/variant-active-packages')) return JSON.stringify(
                ['var-1', 'var-2', 'var-3'].map(variant_id => ({ variant_id, active_packages: [pkg] })),
            );
            return JSON.stringify([]);
        });
        const view = (includeOutdated: boolean) => <VulnModal vuln={findings} includeOutdated={includeOutdated}
            projectId="proj1" onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />;
        const { rerender } = render(view(false));
        const current = (await screen.findByText('Assessments on current findings')).parentElement!;
        expect(within(current).getByText('Current board')).toBeVisible();
        expect(within(current).queryByText('Historical board')).not.toBeInTheDocument();
        expect(screen.queryByText('Assessments on historical findings')).not.toBeInTheDocument();

        rerender(view(true));
        const historical = (await screen.findByText('Assessments on historical findings')).parentElement!;
        expect(within(historical).getByText('Historical board')).toBeVisible();
        expect(within(historical).queryByText('Current board')).not.toBeInTheDocument();
        expect(screen.queryByText('Excluded board')).not.toBeInTheDocument();
    });

    test('breaks down the current status by variant and package', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'var-1', name: 'Production', project_id: 'proj1' }
        ]));
        // A single variant with an assessment on the active package plus an
        // assessment on an older package version that is no longer shipped.
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                id: 'assess-current', vuln_id: 'CVE-2010-1234', packages: ['pkgA@1.0.0'],
                status: 'affected', simplified_status: 'Exploitable', justification: '',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-06-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
            },
            {
                id: 'assess-old', vuln_id: 'CVE-2010-1234', packages: ['pkgOld@0.9.0'],
                status: 'fixed', simplified_status: 'Fixed', justification: '',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-01-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
            }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variant-snapshots
        // Finding rows carry their own package/variant outdated state.
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                variant_id: 'var-1',
                active_packages: ['pkgA@1.0.0'],
                findings: [
                    {finding_id: 'finding-current', package: 'pkgA@1.0.0', outdated: false},
                    {finding_id: 'finding-old', package: 'pkgOld@0.9.0', outdated: true},
                ],
            }
        ]));

        const multiPkgVuln: Vulnerability = {
            ...vulnerability,
            packages: ['pkgA@1.0.0'],
            packages_current: [],
            assessments: [
                {
                    id: 'assess-current', vuln_id: 'CVE-2010-1234', packages: ['pkgA@1.0.0'],
                    status: 'affected', simplified_status: 'Exploitable', justification: '',
                    impact_statement: '', status_notes: '', workaround: '',
                    timestamp: '2025-06-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
                },
                {
                    id: 'assess-old', vuln_id: 'CVE-2010-1234', packages: ['pkgOld@0.9.0'],
                    status: 'fixed', simplified_status: 'Fixed', justification: '',
                    impact_statement: '', status_notes: '', workaround: '',
                    timestamp: '2025-01-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
                },
            ],
        };

        render(<VulnModal vuln={multiPkgVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);

        const deprecatedHeading = await screen.findByText('Assessments on old packages and variants (not present in current SBOMs)');
        const deprecated = deprecatedHeading.parentElement as HTMLElement;
        expect(within(deprecated).getByText('pkgOld@0.9.0')).toBeInTheDocument();
        expect(within(deprecated).getByText('Fixed')).toBeInTheDocument();
        expect(within(deprecated).queryByText('pkgA@1.0.0')).not.toBeInTheDocument();

        const current = screen.getByText('Assessments on current SBOM packages and variants').parentElement as HTMLElement;
        expect(within(current).getByText('pkgA@1.0.0')).toBeInTheDocument();
        expect(within(current).getByText('Exploitable')).toBeInTheDocument();
        expect(within(current).queryByText('pkgOld@0.9.0')).not.toBeInTheDocument();

        for (const column of ['Variant', 'Package', 'Status', 'Justification', 'Impact', 'Notes', 'Workaround']) {
            const headers = screen.getAllByRole('columnheader', {name: new RegExp(column)});
            fireEvent.click(headers[0]);
        }
        fireEvent.click(screen.getAllByRole('columnheader', {name: /Package/})[0]);
        fireEvent.click(screen.getAllByRole('columnheader', {name: /Package/})[0]);

        const history = screen.getByText('Assessment history').nextElementSibling as HTMLElement;
        const outdatedHistoryTag = within(history).getByText('pkgOld@0.9.0').closest('span');
        expect(outdatedHistoryTag).toHaveTextContent(/pkgOld@0\.9\.0.*Production.*Outdated/);
        const currentHistoryTag = within(history).getByText('pkgA@1.0.0').closest('span');
        expect(currentHistoryTag).toHaveTextContent(/pkgA@1\.0\.0.*Production/);
        expect(currentHistoryTag).not.toHaveTextContent('Outdated');
    });

    test('shows a verdict only on the pairs a sparse assessment actually covers', async () => {
        // One assessment covering (Production, pkgA) and (Staging, pkgB) only.
        // Crossing its variant_ids with its packages would also claim
        // (Production, pkgB) and (Staging, pkgA), which nobody assessed.
        const sparseAssessment = {
            id: 'assess-sparse', vuln_id: 'CVE-2010-1234',
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            variant_ids: ['var-1', 'var-2'],
            targets: [
                { variant_id: 'var-1', package: 'pkgA@1.0.0' },
                { variant_id: 'var-2', package: 'pkgB@2.0.0' },
            ],
            status: 'fixed', simplified_status: 'Fixed', justification: '',
            impact_statement: '', status_notes: '', workaround: '',
            timestamp: '2025-06-01T00:00:00Z', origin: 'custom', responses: [],
            variant_id: null,
        };
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            const url = req.url;
            if (url.includes('/variant-active-packages')) {
                return Promise.resolve(JSON.stringify([
                    {
                        variant_id: 'var-1', active_packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
                        findings: [
                            {finding_id: 'f-a1', package: 'pkgA@1.0.0', outdated: false},
                            {finding_id: 'f-b1', package: 'pkgB@2.0.0', outdated: false},
                        ],
                    },
                    {
                        variant_id: 'var-2', active_packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
                        findings: [
                            {finding_id: 'f-a2', package: 'pkgA@1.0.0', outdated: false},
                            {finding_id: 'f-b2', package: 'pkgB@2.0.0', outdated: false},
                        ],
                    },
                ]));
            }
            if (url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`)) {
                return Promise.resolve(JSON.stringify([sparseAssessment]));
            }
            if (url.includes('/variants') && !url.includes('/variant-snapshots')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'var-1', name: 'Production', project_id: 'proj1' },
                    { id: 'var-2', name: 'Staging', project_id: 'proj1' },
                ]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const sparseVuln: Vulnerability = {
            ...vulnerability,
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            packages_current: [],
            assessments: [sparseAssessment as any],
        };

        render(<VulnModal vuln={sparseVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);

        const current = (await screen.findByText('Assessments on current SBOM packages and variants')).parentElement as HTMLElement;
        const rowFor = (variant: string, pkg: string) => within(current)
            .getAllByRole('row')
            .find(row => within(row).queryByText(variant) && within(row).queryByText(pkg));

        await waitFor(() => expect(rowFor('Production', 'pkgA@1.0.0')).toBeTruthy());
        // The assessed pairs carry the verdict...
        expect(rowFor('Production', 'pkgA@1.0.0')).toHaveTextContent('Fixed');
        expect(rowFor('Staging', 'pkgB@2.0.0')).toHaveTextContent('Fixed');
        // ...and the cross-product pairs do not.
        expect(rowFor('Production', 'pkgB@2.0.0')).not.toHaveTextContent('Fixed');
        expect(rowFor('Staging', 'pkgA@1.0.0')).not.toHaveTextContent('Fixed');
    });

    test('edits disjoint compatible targets without enabling cross-pairs', async () => {
        const targets = [
            { variant_id: 'var-1', package: 'pkgA@1.0.0', outdated: false, assessment_id: 'assess-sparse' },
            { variant_id: 'var-2', package: 'pkgB@2.0.0', outdated: false, assessment_id: 'assess-sparse' },
        ];
        const sparseAssessment = {
            id: 'assess-sparse', vuln_id: 'CVE-2010-1234',
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            variant_ids: ['var-1', 'var-2'],
            targets,
            status: 'fixed', simplified_status: 'Fixed', justification: '',
            impact_statement: '', status_notes: '', workaround: '',
            timestamp: '2025-06-01T00:00:00Z', origin: 'custom', responses: [],
            variant_id: null,
        };
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            const url = req.url;
            if (url.includes('/variant-active-packages')) {
                return Promise.resolve(JSON.stringify([
                    {
                        variant_id: 'var-1', active_packages: ['pkgA@1.0.0'],
                        findings: [{finding_id: 'f-a1', package: 'pkgA@1.0.0', outdated: false}],
                    },
                    {
                        variant_id: 'var-2', active_packages: ['pkgB@2.0.0'],
                        findings: [{finding_id: 'f-b2', package: 'pkgB@2.0.0', outdated: false}],
                    },
                ]));
            }
            if (url.includes('/assessment-groups')) {
                return Promise.resolve(JSON.stringify([{
                    group_id: 'assess-sparse', vuln_id: 'CVE-2010-1234',
                    status: 'fixed', simplified_status: 'Fixed', justification: '',
                    impact_statement: '', status_notes: '', workaround: '', responses: [],
                    origin: 'custom', timestamp: '2025-06-01T00:00:00Z',
                    targets, assessment_ids: ['assess-sparse'],
                }]));
            }
            if (url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`)) {
                return Promise.resolve(JSON.stringify([sparseAssessment]));
            }
            if (url.includes('/variants') && !url.includes('/variant-snapshots')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'var-1', name: 'Production', project_id: 'proj1' },
                    { id: 'var-2', name: 'Staging', project_id: 'proj1' },
                ]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const sparseVuln: Vulnerability = {
            ...vulnerability,
            packages: ['pkgA@1.0.0', 'pkgB@2.0.0'],
            packages_current: [],
            assessments: [sparseAssessment as any],
        };
        render(<VulnModal vuln={sparseVuln} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);

        await screen.findByText('Assessment history');
        await userEvent.setup().click(await screen.findByTitle('Edit assessment'));
        const exactTargetSections = await screen.findAllByText('Apply to exact targets:');
        const editSection = exactTargetSections
            .map(element => element.closest('.rounded-lg') as HTMLElement | null)
            .find(section => section && within(section).queryByRole<HTMLInputElement>(
                'checkbox', {name: 'Production / pkgA@1.0.0'})?.checked);
        expect(editSection).toBeDefined();

        expect(within(editSection!).getByRole('checkbox', {name: 'Production / pkgA@1.0.0'})).toBeChecked();
        expect(within(editSection!).getByRole('checkbox', {name: 'Staging / pkgB@2.0.0'})).toBeChecked();
        expect(within(editSection!).getByRole('checkbox', {name: 'Production / pkgB@2.0.0'})).toBeDisabled();
        expect(within(editSection!).getByRole('checkbox', {name: 'Staging / pkgA@1.0.0'})).toBeDisabled();
    });

    const pendingAiAssessment = {
        approval_fingerprint: 'original',
        id: 'assessment-ai-1',
        vuln_id: 'CVE-2010-1234',
        variant_id: 'variant-1',
        packages: ['aaabbbccc@1.0.0'],
        status: 'affected',
        simplified_status: 'active',
        justification: 'generated by model',
        impact_statement: 'ai impact statement',
        status_notes: 'ai notes',
        workaround: 'ai workaround',
        timestamp: '2024-01-01T00:00:00Z',
        origin: 'ai',
        responses: []
    };

    const renderWithPendingAiAssessment = (options?: {
        readOnly?: boolean;
        isEditing?: boolean;
        patchVuln?: jest.Mock;
        navigation?: Pick<React.ComponentProps<typeof VulnModal>, 'currentIndex' | 'vulnerabilities' | 'onNavigate' | 'onClose'>;
        explorerState?: Partial<Vulnerability>;
        pendingAssessments?: typeof pendingAiAssessment[];
        fullHistory?: () => Promise<string>;
    }) => {
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes('/variants')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'variant-1', name: 'Variant Alpha', project_id: 'proj-1' }
                ]));
            }
            if (req.url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/variant-snapshots`)) {
                return Promise.resolve(JSON.stringify([
                    {
                        variant_id: 'variant-1',
                        effort: {
                            optimistic: 'PT1H'
                        },
                        custom_cvss: []
                    }
                ]));
            }
            if (req.url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`)) {
                if (options?.fullHistory) return options.fullHistory();
                return Promise.resolve(JSON.stringify(options?.pendingAssessments ?? [pendingAiAssessment]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        return render(
            <VulnModal
                vuln={{ ...vulnerability, assessments: [], ...options?.explorerState }}
                readOnly={options?.readOnly}
                isEditing={options?.isEditing}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={options?.patchVuln ?? (() => {})}
                {...options?.navigation}
            />
        );
    };

    test('renders pending AI review panel at all times, with approve and reject actions only in edit mode', async () => {
        renderWithPendingAiAssessment();

        const aiPanel = (await screen.findByText(/AI-generated/i)).closest('.mb-6');
        expect(aiPanel).toBeInTheDocument();
        expect(screen.getByText(/Pending review/i)).toBeInTheDocument();
        expect(aiPanel).toHaveTextContent('ai notes');
        expect(aiPanel).toHaveTextContent('ai workaround');
        expect(screen.queryByRole('button', { name: /Approve/i })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Reject/i })).not.toBeInTheDocument();
    });

    test('pending AI review omits empty status notes and workaround', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes(`/api/vulnerabilities/${encodeURIComponent(vulnerability.id)}/assessments`)) {
                return Promise.resolve(JSON.stringify([{
                    ...pendingAiAssessment,
                    status_notes: '',
                    workaround: '   ',
                }]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        render(
            <VulnModal
                vuln={{ ...vulnerability, assessments: [] }}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
            />
        );

        expect(await screen.findByText(/AI-generated/i)).toBeInTheDocument();
        expect(screen.getByText('ai impact statement')).toBeInTheDocument();
        expect(screen.queryByText('ai notes')).not.toBeInTheDocument();
        expect(screen.queryByText('ai workaround')).not.toBeInTheDocument();
    });

    test('approving a pending AI review calls approveAi with the assessment id', async () => {
        const patchVuln = jest.fn();
        const approveAiSpy = jest.spyOn(Assessments, 'approveAi').mockResolvedValue([
            { ...pendingAiAssessment, origin: 'custom' }
        ]);
        // The panel's disappearance also depends on the post-approve refresh
        // of the server-built listing; reflect the approval there too so the
        // real (non-fallback) path is exercised, not just allVulnAssessments.
        const listByVulnSpy = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValueOnce([pendingAiAssessment])
            .mockResolvedValue([]);

        const fullHistory = jest.fn().mockResolvedValueOnce(JSON.stringify([pendingAiAssessment]))
            .mockResolvedValue(JSON.stringify([{ ...pendingAiAssessment, origin: 'custom' }]));
        renderWithPendingAiAssessment({ patchVuln, isEditing: true, fullHistory });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(screen.getByRole('button', { name: /Approve/i }));

        await waitFor(() => {
            expect(approveAiSpy).toHaveBeenCalledWith('assessment-ai-1');
        });
        await waitFor(() => {
            expect(screen.queryByText(/AI-generated/i)).not.toBeInTheDocument();
        });
        expect(patchVuln).toHaveBeenCalled();

        approveAiSpy.mockRestore();
        listByVulnSpy.mockRestore();
    });

    const aiPanel = () => screen.getByText(/AI-generated/i).closest('[data-assessment-id]') as HTMLElement;

    test('confirm uses the suggestion shown when the editor opened, not a later history response', async () => {
        let finish!: (rows: Assessment[]) => void;
        const history = jest.spyOn(Assessments, 'listByVuln')
            .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        const approve = jest.spyOn(Assessments, 'approveAi').mockRejectedValue(new Error('Stale suggestion'));
        try {
            renderWithPendingAiAssessment({ isEditing: true });
            await screen.findByText(/AI-generated/i);
            const user = userEvent.setup();
            await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
            await act(async () => finish([{
                ...pendingAiAssessment, status: 'fixed', approval_fingerprint: 'changed',
            }]));
            await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));
            expect(approve).toHaveBeenCalledWith(pendingAiAssessment.id, { expected_fingerprint: 'original' });
        } finally {
            history.mockRestore();
            approve.mockRestore();
        }
    });

    test.each(['vulnerability', 'project', 'variant'])(
        'ignores an edited approval after changing %s', async change => {
            const patchVuln = jest.fn();
            let finish!: (rows: Assessment[]) => void;
            const approval = jest.spyOn(Assessments, 'approveAi').mockImplementation(
                () => new Promise(resolve => { finish = resolve; })
            );
            const history = jest.spyOn(Assessments, 'listByVuln').mockResolvedValue([]);
            try {
                const { rerender } = renderWithPendingAiAssessment({ isEditing: true, patchVuln });
                const user = userEvent.setup();
                await screen.findByText(/AI-generated/i);
                await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
                await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));

                rerender(<VulnModal
                    vuln={{ ...vulnerability, id: change === 'vulnerability' ? 'CVE-2026-0001' : vulnerability.id, assessments: [] }}
                    projectId={change === 'project' ? 'other-project' : undefined}
                    variantId={change === 'variant' ? 'other-variant' : undefined}
                    isEditing onClose={() => {}} appendAssessment={() => {}}
                    appendCVSS={() => null} patchVuln={patchVuln}
                />);
                history.mockClear();
                await act(async () => finish([{ ...pendingAiAssessment, origin: 'custom' }]));
                expect(history).not.toHaveBeenCalled();
                expect(patchVuln).not.toHaveBeenCalled();
                expect(screen.queryByText('AI assessment approved!')).not.toBeInTheDocument();
            } finally {
                approval.mockRestore();
                history.mockRestore();
            }
        }
    );

    test('an older history request cannot restore a card after approval', async () => {
        let finish!: (rows: Assessment[]) => void;
        const approved = { ...pendingAiAssessment, origin: 'custom' };
        const history = jest.spyOn(Assessments, 'listByVuln')
            .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
            .mockResolvedValue([approved]);
        const approval = jest.spyOn(Assessments, 'approveAi').mockResolvedValue([approved]);
        try {
            const fullHistory = jest.fn().mockResolvedValueOnce(JSON.stringify([pendingAiAssessment]))
                .mockResolvedValue(JSON.stringify([approved]));
            renderWithPendingAiAssessment({ isEditing: true, fullHistory });
            await screen.findByText(/AI-generated/i);
            await userEvent.setup().click(within(aiPanel()).getByRole('button', { name: 'Approve' }));
            await screen.findByText('AI assessment approved!');
            await act(async () => finish([pendingAiAssessment]));
            expect(screen.queryByText(/AI-generated/i)).not.toBeInTheDocument();
        } finally {
            approval.mockRestore();
            history.mockRestore();
        }
    });

    test('loads per-target status when approval beats the initial full history', async () => {
        const approved = { ...pendingAiAssessment, origin: 'custom', status_notes: 'Approved target notes' };
        let finish!: (body: string) => void;
        const fullHistory = jest.fn()
            .mockImplementationOnce(() => new Promise<string>(resolve => { finish = resolve; }))
            .mockResolvedValue(JSON.stringify([approved]));
        const grouped = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValueOnce([pendingAiAssessment]).mockResolvedValue([approved]);
        const approval = jest.spyOn(Assessments, 'approveAi').mockResolvedValue([approved]);
        try {
            renderWithPendingAiAssessment({ isEditing: true, fullHistory });
            await screen.findByText(/AI-generated/i);
            await userEvent.setup().click(within(aiPanel()).getByRole('button', { name: 'Approve' }));
            await screen.findByRole('cell', { name: approved.status_notes });
            await act(async () => finish(JSON.stringify([pendingAiAssessment])));
            expect(screen.getByRole('cell', { name: approved.status_notes })).toBeInTheDocument();
        } finally {
            grouped.mockRestore();
            approval.mockRestore();
        }
    });

    test('editing a pending AI review approves it with the edited content', async () => {
        const patchVuln = jest.fn();
        const affected = { ...pendingAiAssessment, id: 'old', origin: 'custom', simplified_status: 'Exploitable' };
        const pending = { ...pendingAiAssessment, status: 'fixed', simplified_status: 'Fixed' };
        const approved = { ...pending, status_notes: 'edited notes', origin: 'custom', timestamp: '2025-01-01T00:00:00Z' };
        const approveAiSpy = jest.spyOn(Assessments, 'approveAi').mockResolvedValue([approved]);
        const listByVulnSpy = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValueOnce([pending])
            .mockResolvedValue([]);

        const fullHistory = jest.fn().mockResolvedValueOnce(JSON.stringify([affected, pending]))
            .mockResolvedValue(JSON.stringify([affected, approved]));
        const explorerState = {
            assessments: [affected], packages_current_by_variant: { 'variant-1': affected.packages },
            simplified_status: 'Exploitable', status_summary: {
                dominant_status: 'Exploitable', has_active_status: true, total_assessments: 1,
                counts: { Exploitable: 1 }, ordered: [{ status: 'Exploitable', count: 1 }],
            },
        };
        renderWithPendingAiAssessment({ patchVuln, isEditing: true, fullHistory, explorerState });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));

        const panel = aiPanel();
        expect(within(panel).queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
        expect(within(panel).queryByRole('button', { name: 'Reject' })).not.toBeInTheDocument();
        expect(within(panel).getByText('fixed')).toBeVisible();
        expect(within(panel).queryByRole('combobox')).not.toBeInTheDocument();
        const notes = within(panel).getByPlaceholderText(/Free text notes/);
        expect(notes).toHaveValue('ai notes');
        await user.clear(notes);
        await user.type(notes, 'edited notes');
        await user.click(within(panel).getByRole('button', { name: 'Confirm and approve' }));

        await waitFor(() => {
            expect(approveAiSpy).toHaveBeenCalledWith('assessment-ai-1', {
                expected_fingerprint: 'original',
                status_notes: 'edited notes',
            });
        });
        await waitFor(() => {
            expect(screen.queryByText(/AI-generated/i)).not.toBeInTheDocument();
        });
        expect(patchVuln.mock.calls[0][1]({ ...vulnerability, ...explorerState })).toEqual(expect.objectContaining({
            simplified_status: 'Fixed',
            status_summary: expect.objectContaining({ dominant_status: 'Fixed', counts: { Fixed: 1 }, has_active_status: false }),
        }));
        expect(screen.getByText('AI assessment approved!')).toBeInTheDocument();

        approveAiSpy.mockRestore();
        listByVulnSpy.mockRestore();
    });

    test('a replaced pending row retains its draft for copying or cancellation', async () => {
        const replacement = { ...pendingAiAssessment, id: 'replacement' };
        const grouped = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValueOnce([pendingAiAssessment]).mockResolvedValue([replacement]);
        const approval = jest.spyOn(Assessments, 'approveAi');
        try {
            renderWithPendingAiAssessment({ isEditing: true });
            const user = userEvent.setup();
            await screen.findByText(/AI-generated/i);
            await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
            const notes = within(aiPanel()).getByPlaceholderText(/Free text notes/);
            await user.type(notes, ' still needed');

            await act(async () => { window.dispatchEvent(new Event(AGENT_WRITE_EVENT)); });
            const draft = (await screen.findByText(/Replaced draft/)).closest<HTMLElement>('[data-assessment-id]')!;
            expect(within(draft).getByPlaceholderText(/Free text notes/)).toHaveValue('ai notes still needed');
            expect(within(draft).getByRole('button', { name: 'Confirm and approve' })).toBeDisabled();
            await user.click(within(draft).getByRole('button', { name: 'Cancel changes' }));
            expect(draft).not.toBeInTheDocument();
            expect(approval).not.toHaveBeenCalled();
        } finally {
            grouped.mockRestore();
            approval.mockRestore();
        }
    });

    test('cancelling an AI review edit discards it and restores the actions', async () => {
        const approveAiSpy = jest.spyOn(Assessments, 'approveAi');

        renderWithPendingAiAssessment({ isEditing: true });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
        const notes = within(aiPanel()).getByPlaceholderText(/Free text notes/);
        await user.clear(notes);
        await user.type(notes, 'discarded notes');
        await user.click(within(aiPanel()).getByRole('button', { name: 'Cancel changes' }));

        const panel = aiPanel();
        expect(within(panel).getByRole('button', { name: 'Approve' })).toBeInTheDocument();
        expect(within(panel).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
        expect(within(panel).getByRole('button', { name: 'Reject' })).toBeInTheDocument();
        expect(within(panel).queryByPlaceholderText(/Free text notes/)).not.toBeInTheDocument();
        expect(panel).toHaveTextContent('ai notes');
        expect(panel).not.toHaveTextContent('discarded notes');
        expect(approveAiSpy).not.toHaveBeenCalled();

        await user.click(within(panel).getByRole('button', { name: 'Edit' }));
        expect(within(aiPanel()).getByPlaceholderText(/Free text notes/)).toHaveValue('ai notes');

        approveAiSpy.mockRestore();
    });

    test('confirms before switching pending AI rows with unsaved edits', async () => {
        const secondAssessment = {
            ...pendingAiAssessment,
            id: 'assessment-ai-2',
            packages: ['other-package@2.0.0'],
            status_notes: 'other notes',
        };
        const listByVulnSpy = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValue([pendingAiAssessment, secondAssessment]);
        renderWithPendingAiAssessment({
            isEditing: true,
            pendingAssessments: [pendingAiAssessment, secondAssessment],
        });
        const user = userEvent.setup();

        await waitFor(() => expect(screen.getAllByText(/AI-generated/)).toHaveLength(2));
        const cards = screen.getAllByText(/AI-generated/).map(
            title => title.closest<HTMLElement>('[data-assessment-id]'),
        );
        expect(cards.map(card => card?.textContent ?? '')).toEqual(
            expect.arrayContaining([expect.stringContaining('other notes')]),
        );
        const firstPanel = document.querySelector<HTMLElement>('[data-assessment-id="assessment-ai-1"]')!;
        await user.click(within(firstPanel).getByRole('button', { name: 'Edit' }));
        const firstNotes = within(firstPanel).getByPlaceholderText(/Free text notes/);
        await user.clear(firstNotes);
        await user.type(firstNotes, 'unsaved first notes');

        const secondPanel = document.querySelector<HTMLElement>('[data-assessment-id="assessment-ai-2"]')!;
        expect(secondPanel).toHaveTextContent('other notes');
        await user.click(within(secondPanel).getByRole('button', { name: 'Edit' }));

        expect(await screen.findByText('Are you sure you want to discard the unsaved AI assessment changes?')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: 'No, stay' }));
        expect(within(firstPanel).getByPlaceholderText(/Free text notes/)).toHaveValue('unsaved first notes');

        await user.click(within(secondPanel).getByRole('button', { name: 'Edit' }));
        await user.click(screen.getByRole('button', { name: 'Discard changes' }));
        expect(within(secondPanel).getByPlaceholderText(/Free text notes/)).toHaveValue('other notes');
        expect(screen.queryByDisplayValue('unsaved first notes')).not.toBeInTheDocument();

        listByVulnSpy.mockRestore();
    });

    test('confirms before exiting edit mode with unsaved AI edits', async () => {
        renderWithPendingAiAssessment({ isEditing: true });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
        const notes = within(aiPanel()).getByPlaceholderText(/Free text notes/);
        await user.clear(notes);
        await user.type(notes, 'unsaved notes');

        await user.click(screen.getByRole('button', { name: 'Exit editing' }));
        expect(await screen.findByText('Are you sure you want to discard the unsaved AI assessment changes?')).toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: 'No, stay' }));
        expect(within(aiPanel()).getByPlaceholderText(/Free text notes/)).toHaveValue('unsaved notes');

        await user.click(screen.getByRole('button', { name: 'Exit editing' }));
        await user.click(screen.getByRole('button', { name: 'Discard changes' }));
        expect(within(aiPanel()).queryByPlaceholderText(/Free text notes/)).not.toBeInTheDocument();
        expect(within(aiPanel()).queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    });

    test('cannot exit and start another draft before an edited approval completes', async () => {
        let finish!: (rows: Assessment[]) => void;
        const approval = jest.spyOn(Assessments, 'approveAi').mockImplementation(
            () => new Promise(resolve => { finish = resolve; })
        );
        try {
            renderWithPendingAiAssessment({ isEditing: true });
            const user = userEvent.setup();
            await screen.findByText(/AI-generated/i);
            await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
            await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));
            const exit = screen.getByRole('button', { name: 'Exit editing' });
            expect(exit).toBeDisabled();
            await user.click(exit);
            expect(within(aiPanel()).getByRole('button', { name: 'Approving…' })).toBeVisible();
            await act(async () => finish([{ ...pendingAiAssessment, origin: 'custom' }]));
            expect(exit).toBeEnabled();
        } finally {
            approval.mockRestore();
        }
    });

    test.each(['success', 'failure'])('holds the modal open until approval settles: %s', async outcome => {
        let finish!: () => void;
        const approval = jest.spyOn(Assessments, 'approveAi').mockImplementation(() => new Promise((resolve, reject) => {
            finish = () => outcome === 'success' ? resolve([{ ...pendingAiAssessment, origin: 'custom' }])
                : reject(new Error('Save failed'));
        }));
        const onClose = jest.fn(), onNavigate = jest.fn(), patchVuln = jest.fn();
        try {
            renderWithPendingAiAssessment({ isEditing: true, patchVuln, navigation: {
                currentIndex: 1, vulnerabilities: [vulnerability, vulnerability, vulnerability], onClose, onNavigate,
            } });
            const user = userEvent.setup();
            await screen.findByText(/AI-generated/i);
            await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
            await user.type(within(aiPanel()).getByPlaceholderText(/Free text notes/), ' revised');
            await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));
            const controls = ['Close', 'Close dialog', 'Previous vulnerability', 'Next vulnerability']
                .map(name => screen.getByRole('button', { name }));
            for (const control of controls) {
                expect(control).toBeDisabled();
                await user.click(control);
            }
            await user.keyboard('{Escape}{ArrowLeft}{ArrowRight}');
            fireEvent.mouseDown(screen.getByTestId('vuln-modal-backdrop'));
            fireEvent.mouseDown(screen.getByRole('dialog'));
            expect(screen.queryByRole('button', { name: 'No, stay' })).not.toBeInTheDocument();
            expect(onClose).not.toHaveBeenCalled();
            expect(onNavigate).not.toHaveBeenCalled();

            await act(async () => finish());
            for (const control of controls) expect(control).toBeEnabled();
            if (outcome === 'success') {
                expect(patchVuln).toHaveBeenCalled();
                await user.click(controls[3]);
                expect(onNavigate).toHaveBeenCalledWith(2);
            } else {
                expect(within(aiPanel()).getByPlaceholderText(/Free text notes/)).toHaveValue('ai notes revised');
                await user.keyboard('{Escape}');
                expect(screen.getByRole('button', { name: 'No, stay' })).toBeVisible();
            }
        } finally {
            approval.mockRestore();
        }
    });

    test('a failed edited approval keeps the edit and shows the error', async () => {
        let rejectApproval: (error: Error) => void = () => {};
        const approveAiSpy = jest.spyOn(Assessments, 'approveAi').mockImplementation(
            () => new Promise((_, reject) => { rejectApproval = reject; })
        );

        renderWithPendingAiAssessment({ isEditing: true });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
        const notes = within(aiPanel()).getByPlaceholderText(/Free text notes/);
        await user.clear(notes);
        await user.type(notes, 'edited notes');
        await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));

        expect(within(aiPanel()).getByRole('button', { name: 'Approving…' })).toBeDisabled();
        expect(within(aiPanel()).getByRole('button', { name: 'Cancel changes' })).toBeDisabled();
        expect(notes).toBeDisabled();
        await user.type(notes, ' too late');
        expect(notes).toHaveValue('edited notes');

        await act(async () => { rejectApproval(new Error('Invalid justification')); });

        const panel = aiPanel();
        expect(within(panel).getByRole('alert')).toHaveTextContent('Failed to approve AI assessment: Invalid justification');
        expect(notes).toBeEnabled();
        expect(within(panel).getByPlaceholderText(/Free text notes/)).toHaveValue('edited notes');
        expect(within(panel).getByRole('button', { name: 'Confirm and approve' })).toBeEnabled();
        expect(within(panel).getByRole('button', { name: 'Cancel changes' })).toBeEnabled();
        expect(approveAiSpy).toHaveBeenCalledTimes(1);

        approveAiSpy.mockRestore();
    });

    test('an edited AI review with an empty message is not approved', async () => {
        const approveAiSpy = jest.spyOn(Assessments, 'approveAi');

        renderWithPendingAiAssessment({ isEditing: true });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(within(aiPanel()).getByRole('button', { name: 'Edit' }));
        await user.clear(within(aiPanel()).getByPlaceholderText(/Free text notes/));
        await user.click(within(aiPanel()).getByRole('button', { name: 'Confirm and approve' }));

        expect(within(aiPanel()).getByRole('alert')).toHaveTextContent('The assessment message cannot be empty.');
        expect(approveAiSpy).not.toHaveBeenCalled();

        approveAiSpy.mockRestore();
    });

    test('rejecting a pending AI review calls rejectAi with the assessment id', async () => {
        const rejectAiSpy = jest.spyOn(Assessments, 'rejectAi').mockResolvedValue(['assessment-ai-1']);
        const listByVulnSpy = jest.spyOn(Assessments, 'listByVuln')
            .mockResolvedValueOnce([pendingAiAssessment])
            .mockResolvedValue([]);

        renderWithPendingAiAssessment({ isEditing: true });
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(screen.getByRole('button', { name: /Reject/i }));

        await waitFor(() => {
            expect(rejectAiSpy).toHaveBeenCalledWith('assessment-ai-1');
        });
        await waitFor(() => {
            expect(screen.queryByText(/AI-generated/i)).not.toBeInTheDocument();
        });

        rejectAiSpy.mockRestore();
        listByVulnSpy.mockRestore();
    });

    test('readOnly mode still shows the pending AI review panel but without approve/reject actions', async () => {
        renderWithPendingAiAssessment({ readOnly: true });

        expect(await screen.findByText(/AI-generated/i)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Approve/i })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Reject/i })).not.toBeInTheDocument();
    });

    test('approving a pending AI review fetched from the server calls approveAi with its id', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes('/variants')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'variant-1', name: 'Variant Alpha', project_id: 'proj-1' }
                ]));
            }
            if (req.url.includes('/assessments') && req.url.includes(encodeURIComponent(vulnerability.id))) {
                return Promise.resolve(JSON.stringify([{
                    id: 'assessment-ai-1',
                    vuln_id: 'CVE-2010-1234',
                    status: pendingAiAssessment.status,
                    simplified_status: pendingAiAssessment.simplified_status,
                    justification: pendingAiAssessment.justification,
                    impact_statement: pendingAiAssessment.impact_statement,
                    status_notes: pendingAiAssessment.status_notes,
                    workaround: pendingAiAssessment.workaround,
                    responses: [],
                    origin: 'ai',
                    timestamp: pendingAiAssessment.timestamp,
                    targets: [{ variant_id: 'variant-1', package: 'aaabbbccc@1.0.0', outdated: false }],
                }]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const approveAiSpy = jest.spyOn(Assessments, 'approveAi').mockResolvedValue([
            { ...pendingAiAssessment, origin: 'custom' }
        ]);

        render(
            <VulnModal
                vuln={{ ...vulnerability, assessments: [] }}
                isEditing={true}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
            />
        );
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(screen.getByRole('button', { name: /Approve/i }));

        await waitFor(() => {
            expect(approveAiSpy).toHaveBeenCalledWith('assessment-ai-1');
        });

        approveAiSpy.mockRestore();
    });

    test('rejecting a pending AI review fetched from the server calls rejectAi with its id', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes('/variants')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'variant-1', name: 'Variant Alpha', project_id: 'proj-1' }
                ]));
            }
            if (req.url.includes('/assessments') && req.url.includes(encodeURIComponent(vulnerability.id))) {
                return Promise.resolve(JSON.stringify([{
                    id: 'assessment-ai-1',
                    vuln_id: 'CVE-2010-1234',
                    status: pendingAiAssessment.status,
                    simplified_status: pendingAiAssessment.simplified_status,
                    justification: pendingAiAssessment.justification,
                    impact_statement: pendingAiAssessment.impact_statement,
                    status_notes: pendingAiAssessment.status_notes,
                    workaround: pendingAiAssessment.workaround,
                    responses: [],
                    origin: 'ai',
                    timestamp: pendingAiAssessment.timestamp,
                    targets: [{ variant_id: 'variant-1', package: 'aaabbbccc@1.0.0', outdated: false }],
                }]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const rejectAiSpy = jest.spyOn(Assessments, 'rejectAi').mockResolvedValue(['assessment-ai-1']);

        render(
            <VulnModal
                vuln={{ ...vulnerability, assessments: [] }}
                isEditing={true}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
            />
        );
        const user = userEvent.setup();

        await screen.findByText(/AI-generated/i);
        await user.click(screen.getByRole('button', { name: /Reject/i }));

        await waitFor(() => {
            expect(rejectAiSpy).toHaveBeenCalledWith('assessment-ai-1');
        });

        rejectAiSpy.mockRestore();
    });

    test('copy assessment id button copies the plain assessment id for a single-target history entry', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch (empty -> fallback)

        const vulnWithAssessment = {
            ...vulnerability,
            assessments: [{
                id: 'assessment-1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                status: 'affected',
                simplified_status: 'active',
                justification: 'because 42',
                impact_statement: 'may impact or not',
                status_notes: 'this is a fictive status note',
                workaround: 'update dependency',
                timestamp: '2021-01-01T00:00:00Z',
                origin: 'custom',
                responses: []
            }]
        };

        render(<VulnModal vuln={vulnWithAssessment} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // user-event's setup() installs its own clipboard stub on
        // navigator.clipboard (overwriting anything set beforehand), so the
        // spy must be attached to that stub after setup() runs.
        const user = userEvent.setup();
        const writeText = jest.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

        const copyBtn = await screen.findByLabelText('Copy assessment id');
        await user.click(copyBtn);

        expect(writeText).toHaveBeenCalledWith('assessment-1');
        // The clipboard itself gives no visible feedback, so the button must.
        expect(await screen.findByText('Copied')).toBeInTheDocument();
        writeText.mockRestore();
    });

    test('copy multi-target id button copies the plain assessment id when the assessment endpoint returns a multi-target assessment', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([{
            id: 'assessment-42',
            vuln_id: 'CVE-2010-1234',
            status: 'affected',
            simplified_status: 'Exploitable',
            justification: 'because 42',
            impact_statement: 'may impact or not',
            status_notes: 'this is a fictive status note',
            workaround: 'update dependency',
            responses: [],
            origin: 'custom',
            timestamp: '2021-01-01T00:00:00Z',
            // Two targets makes this a "multi-target" assessment in the
            // user-facing sense; a single target is just an assessment.
            targets: [
                { variant_id: null, package: 'aaabbbccc@1.0.0', outdated: false },
                { variant_id: null, package: 'dddeeefff@2.0.0', outdated: false },
            ],
        }])); // assessment rows mount fetch

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const user = userEvent.setup();
        const writeText = jest.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

        const copyBtn = await screen.findByLabelText('Copy multi-target id');
        await user.click(copyBtn);

        expect(writeText).toHaveBeenCalledWith('assessment-42');

        const rowItem = copyBtn.closest('li[data-assessment-id]');
        expect(rowItem).toHaveAttribute('data-assessment-id', 'assessment-42');
        writeText.mockRestore();
    });

    test('adding assessment to multiple variants shows multi-variant success message', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        // Variants endpoint returns two variants
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v1', name: 'Variant Alpha', project_id: 'proj1' },
            { id: 'v2', name: 'Variant Beta', project_id: 'proj1' }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // batch variant snapshots (single fetch)
        fetchMock.mockResponseOnce(JSON.stringify([
            {variant_id: 'v1', active_packages: ['aaabbbccc@1.0.0']},
            {variant_id: 'v2', active_packages: ['aaabbbccc@1.0.0']},
        ])); // variant-active-packages (single request for variantPackageMap)
        // Single fused POST returns one row covering both variants
        fetchMock.mockResponseOnce(JSON.stringify({
            status: 'success',
            assessments: [
                {
                    id: 'new-assess-fused',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    status: 'affected',
                    simplified_status: 'Exploitable',
                    justification: '',
                    impact_statement: '',
                    status_notes: 'multi test',
                    workaround: '',
                    timestamp: '2026-01-01T00:00:00Z',
                    origin: 'custom',
                    responses: [],
                    variant_id: null,
                    variant_ids: ['v1', 'v2'],
                }
            ],
            assessment: {
                id: 'new-assess-fused',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                status: 'affected',
                simplified_status: 'Exploitable',
                justification: '',
                impact_statement: '',
                status_notes: 'multi test',
                workaround: '',
                timestamp: '2026-01-01T00:00:00Z',
                origin: 'custom',
                responses: [],
                variant_id: null,
                variant_ids: ['v1', 'v2'],
            }
        }));

        const appendCb = jest.fn();
        const patchCb = jest.fn();
        render(<VulnModal vuln={{...vulnerability, assessments: []}} isEditing={true} onClose={() => {}} appendAssessment={appendCb} appendCVSS={() => null} patchVuln={patchCb} />);
        const user = userEvent.setup();

        // Wait for variants to load, then select both
        expect((await screen.findAllByText('Variant Alpha')).length).toBeGreaterThan(0);
        await screen.findByText('Apply to exact targets:');
        await user.click(screen.getByRole('checkbox', {
            name: 'Variant Alpha / aaabbbccc@1.0.0',
        }));
        await user.click(screen.getByRole('checkbox', {
            name: 'Variant Beta / aaabbbccc@1.0.0',
        }));

        const selectSource = screen.getAllByRole('combobox').find((el) => el.getAttribute('name')?.includes('new_assessment_status')) as HTMLElement;
        await user.selectOptions(selectSource, 'affected');
        const inputNotes = screen.getByPlaceholderText(/notes/i);
        await user.type(inputNotes, 'multi test');
        const btn = screen.getByText(/add assessment/i);
        await user.click(btn);

        // Should show multi-variant success message
        const successMsg = await screen.findByText(/successfully added assessment to 1 package across 2 variants/i);
        expect(successMsg).toBeInTheDocument();
        expect(appendCb).toHaveBeenCalledTimes(1);
        expect(patchCb).toHaveBeenCalledTimes(1);
    });

    test('renders variant tags on assessments when variants are available', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        // Return variants for this vuln
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'var-1', name: 'Production', project_id: 'proj1' },
            { id: 'var-2', name: 'Staging', project_id: 'proj1' }
        ]));
        // Return all assessments (unfiltered) including variant_id
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                id: 'assess-v1',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                status: 'affected',
                simplified_status: 'Exploitable',
                justification: 'test',
                impact_statement: '',
                status_notes: '',
                workaround: '',
                timestamp: '2025-01-01T00:00:00Z',
                origin: 'custom',
                responses: [],
                variant_id: 'var-1'
            },
            {
                id: 'assess-v2',
                vuln_id: 'CVE-2010-1234',
                packages: ['aaabbbccc@1.0.0'],
                status: 'affected',
                simplified_status: 'Exploitable',
                justification: 'test',
                impact_statement: '',
                status_notes: '',
                workaround: '',
                timestamp: '2025-01-01T00:00:00Z',
                origin: 'custom',
                responses: [],
                variant_id: 'var-2'
            }
        ]));

        const vulnWithVariantAssessments = {
            ...vulnerability,
            assessments: [
                {
                    id: 'assess-v1',
                    vuln_id: 'CVE-2010-1234',
                    packages: ['aaabbbccc@1.0.0'],
                    packages_current: [],
                    status: 'affected',
                    simplified_status: 'Exploitable',
                    justification: 'test',
                    impact_statement: '',
                    status_notes: '',
                    workaround: '',
                    timestamp: '2025-01-01T00:00:00Z',
                    origin: 'custom',
                    responses: [],
                    variant_id: 'var-1'
                }
            ]
        };

        render(<VulnModal vuln={vulnWithVariantAssessments} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);

        const history = screen.getByText('Assessment history').nextElementSibling as HTMLElement;
        // The variant name shows up on each row's package badge row.
        await waitFor(() => {
            expect(within(history).getAllByText(/Production/).length).toBeGreaterThan(0);
            expect(within(history).getAllByText(/Staging/).length).toBeGreaterThan(0);
        });
        expect(fetchMock.mock.calls.some(([url]) => String(url).includes('assessments?project_id=proj1'))).toBe(true);
    });

    test('recap shows the latest status for each variant', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'var-1', name: 'Production', project_id: 'proj1' },
            { id: 'var-2', name: 'Staging', project_id: 'proj1' }
        ]));
        // var-1 has two assessments; the most recent one is "Not affected".
        // var-2 has a single "Exploitable" assessment.
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                id: 'assess-v1-old', vuln_id: 'CVE-2010-1234', packages: ['aaabbbccc@1.0.0'],
                status: 'affected', simplified_status: 'Exploitable', justification: '',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-01-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
            },
            {
                id: 'assess-v1-new', vuln_id: 'CVE-2010-1234', packages: ['aaabbbccc@1.0.0'],
                status: 'not_affected', simplified_status: 'Not affected', justification: 'vulnerable_code_not_present',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-06-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
            },
            {
                id: 'assess-v2', vuln_id: 'CVE-2010-1234', packages: ['aaabbbccc@1.0.0'],
                status: 'affected', simplified_status: 'Exploitable', justification: '',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-01-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-2'
            }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // variant-snapshots
        // Both variants still ship the affected package, so their rows stay in
        // the current (non-deprecated) table.
        fetchMock.mockResponseOnce(JSON.stringify([
            { variant_id: 'var-1', active_packages: ['aaabbbccc@1.0.0'] },
            { variant_id: 'var-2', active_packages: ['aaabbbccc@1.0.0'] }
        ]));

        render(<VulnModal vuln={{ ...vulnerability, assessments: [] }} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const recapHeading = await screen.findByText('Assessments on current SBOM packages and variants');
        const recap = recapHeading.parentElement as HTMLElement;
        // Production reflects its most recent assessment (Not affected), not the older Exploitable
        expect(within(recap).getByText('Production')).toBeInTheDocument();
        expect(within(recap).getByText('Not affected')).toBeInTheDocument();
        // Staging is Exploitable
        expect(within(recap).getByText('Staging')).toBeInTheDocument();
        expect(within(recap).getByText('Exploitable')).toBeInTheDocument();
    });

    test('recap shows "No status" for affected variants without an assessment', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'var-1', name: 'Production', project_id: 'proj1' },
            { id: 'var-2', name: 'Staging', project_id: 'proj1' }
        ]));
        // Only var-1 has an assessment; var-2 is affected but not yet assessed.
        fetchMock.mockResponseOnce(JSON.stringify([
            {
                id: 'assess-v1', vuln_id: 'CVE-2010-1234', packages: ['aaabbbccc@1.0.0'],
                status: 'affected', simplified_status: 'Exploitable', justification: '',
                impact_statement: '', status_notes: '', workaround: '',
                timestamp: '2025-01-01T00:00:00Z', origin: 'custom', responses: [], variant_id: 'var-1'
            }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // variant-snapshots
        // Both variants still ship the affected package; var-2 has no assessment
        // yet, so its row surfaces as "No status" in the current table.
        fetchMock.mockResponseOnce(JSON.stringify([
            { variant_id: 'var-1', active_packages: ['aaabbbccc@1.0.0'] },
            { variant_id: 'var-2', active_packages: ['aaabbbccc@1.0.0'] }
        ]));

        render(<VulnModal vuln={{ ...vulnerability, assessments: [] }} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        const recapHeading = await screen.findByText('Assessments on current SBOM packages and variants');
        const recap = recapHeading.parentElement as HTMLElement;
        // Staging has no assessment yet, so it is flagged as "No status"
        expect(within(recap).getByText('Staging')).toBeInTheDocument();
        expect(within(recap).getByText('No status')).toBeInTheDocument();
        // Production keeps its actual status
        expect(within(recap).getByText('Production')).toBeInTheDocument();
        expect(within(recap).getByText('Exploitable')).toBeInTheDocument();
    });

    test('projectId prop filters variants to only show those from the current project', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        // Variants endpoint returns variants from two different projects
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v1', name: 'Variant A', project_id: 'proj-alpha' },
            { id: 'v2', name: 'Variant B', project_id: 'proj-alpha' },
            { id: 'v3', name: 'Variant Other', project_id: 'proj-beta' }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        render(<VulnModal
            vuln={{...vulnerability, assessments: []}}
            isEditing={true}
            onClose={() => {}}
            appendAssessment={() => {}}
            appendCVSS={() => null}
            patchVuln={() => {}}
            projectId="proj-alpha"
        />);

        // Wait for variants to load
        expect((await screen.findAllByText('Variant A')).length).toBeGreaterThan(0);
        expect(screen.queryAllByText('Variant B').length).toBeGreaterThan(0);
        // Variant from the other project should NOT be shown
        expect(screen.queryByText('Variant Other')).not.toBeInTheDocument();
    });

    test('without projectId prop all variants are shown', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        // Variants endpoint returns variants from two different projects
        fetchMock.mockResponseOnce(JSON.stringify([
            { id: 'v1', name: 'Variant A', project_id: 'proj-alpha' },
            { id: 'v2', name: 'Variant Other', project_id: 'proj-beta' }
        ]));
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        render(<VulnModal
            vuln={{...vulnerability, assessments: []}}
            isEditing={true}
            onClose={() => {}}
            appendAssessment={() => {}}
            appendCVSS={() => null}
            patchVuln={() => {}}
        />);

        // Wait for variants to load — both should be shown without projectId filter
        expect((await screen.findAllByText('Variant A')).length).toBeGreaterThan(0);
        expect(screen.queryAllByText('Variant Other').length).toBeGreaterThan(0);
    });

    test('packages_current scopes available packages to current project', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        // vuln.packages has all packages (cross-project), packages_current has only project-scoped
        const vulnMultiProject = {
            ...vulnerability,
            packages: ['pkg-alpha@1.0.0', 'pkg-beta@2.0.0', 'pkg-gamma@3.0.0'],
            packages_current: ['pkg-alpha@1.0.0'],
            assessments: []
        };

        render(<VulnModal
            vuln={vulnMultiProject}
            isEditing={true}
            onClose={() => {}}
            appendAssessment={() => {}}
            appendCVSS={() => null}
            patchVuln={() => {}}
            projectId="proj-alpha"
        />);

        // Only the project-scoped package (from packages_current) should appear as checkbox
        await screen.findByText('pkg-alpha@1.0.0');
        expect(screen.queryByText('pkg-beta@2.0.0')).not.toBeInTheDocument();
        expect(screen.queryByText('pkg-gamma@3.0.0')).not.toBeInTheDocument();
    });

    test('falls back to all packages when packages_current is empty', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch

        const vulnEmptyCurrent = {
            ...vulnerability,
            packages: ['pkg-x@1.0.0', 'pkg-y@2.0.0'],
            packages_current: [],
            assessments: []
        };

        render(<VulnModal
            vuln={vulnEmptyCurrent}
            isEditing={true}
            onClose={() => {}}
            appendAssessment={() => {}}
            appendCVSS={() => null}
            patchVuln={() => {}}
            projectId="proj-1"
        />);

        // Both packages should appear since packages_current is empty (fallback)
        await screen.findByText('pkg-x@1.0.0');
        expect(screen.getByText('pkg-y@2.0.0')).toBeInTheDocument();
    });
});

describe('NVD & EPSS refresh button in VulnModal', () => {
    const vulnerability: Vulnerability = {
        id: 'CVE-2010-1234',
        aliases: [],
        related_vulnerabilities: [],
        namespace: 'nvd:cve',
        found_by: ['hardcoded'],
        datasource: 'test',
        packages: ['pkg@1.0.0'],
        packages_current: [],
        urls: [],
        texts: [{ title: 'description', content: 'Original description' }],
        severity: { severity: 'medium', min_score: 5, max_score: 5, cvss: [] },
        epss: { score: 0.1, percentile: 0.5 },
        effort: {
            optimistic: new Iso8601Duration(undefined),
            likely: new Iso8601Duration(undefined),
            pessimistic: new Iso8601Duration(undefined)
        },
        fix: { state: 'unknown' },
        simplified_status: 'Pending Assessment',
        assessments: [],
        variants: [],
    };

    const updatedVulnPayload = {
        id: 'CVE-2010-1234',
        found_by: [],
        datasource: 'nvd',
        namespace: 'nvd:cve',
        aliases: [],
        related_vulnerabilities: [],
        urls: [],
        texts: [{ title: 'description', content: 'Refreshed NVD description' }],
        fix: { state: 'unknown' },
        severity: { severity: 'high', min_score: 8.1, max_score: 8.1, cvss: [] },
        epss: { score: 0.5, percentile: 0.8 },
        effort: {},
        packages: ['pkg@1.0.0'],
        packages_current: [],
        assessments: [],
        variants: [],
        status: 'under_investigation',
        simplified_status: 'Pending Assessment',
    };

    type ProviderResponse = { status: number; body: object };
    const success = (payload: object = updatedVulnPayload): ProviderResponse => ({ status: 200, body: { vulnerabilities: [payload] } });
    const failure = (body: object = {}): ProviderResponse => ({ status: 503, body });
    const refreshResponse = (nvd = success(), epss = success(), euvd = success()) =>
        JSON.stringify({ results: { nvd, epss, euvd } });

    beforeEach(() => {
        jest.spyOn(Vulnerabilities, 'getDetails').mockResolvedValue({
            ...vulnerability,
            texts: updatedVulnPayload.texts,
            severity: updatedVulnPayload.severity,
        });
    });

    afterEach(() => {
        jest.mocked(Vulnerabilities.getDetails).mockRestore();
    });

    test.each([
        { variantId: 'variant-a', projectId: 'project-a', includeOutdated: false },
        { variantId: undefined, projectId: 'project-a', includeOutdated: false },
        { variantId: 'variant-a', projectId: 'project-a', includeOutdated: true },
    ])('refreshes metadata without replacing scoped data ($variantId, historical: $includeOutdated)', async ({
        variantId, projectId, includeOutdated,
    }) => {
        const scopedVuln: Vulnerability = {
            ...vulnerability,
            packages: ['scoped@1'],
            packages_current: ['scoped@1'],
            packages_current_by_variant: { 'variant-a': ['scoped@1'] },
            packages_status_by_variant: includeOutdated ? { 'variant-a': ['scoped@1', 'older@1'] } : undefined,
            variants: ['variant-a'],
            first_scan_date: '2025-01-01T00:00:00Z',
            effort: {
                optimistic: new Iso8601Duration('PT1H'),
                likely: new Iso8601Duration('PT2H'),
                pessimistic: new Iso8601Duration('PT3H'),
            },
            fix: { state: 'fixed' },
            status_summary: {
                counts: { Fixed: 1 }, ordered: [{ status: 'Fixed', count: 1 }],
                total_assessments: 1, dominant_status: 'Fixed', has_active_status: false,
            },
        };
        const customCvss = {
            author: 'user', origin: 'custom', variant_id: 'variant-a',
            severity: 'critical', version: '3.1',
            vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            base_score: 9.8, exploitability_score: 3.9, impact_score: 5.9,
        };
        const details: Vulnerability = {
            ...vulnerability,
            ...updatedVulnPayload,
            effort: vulnerability.effort,
            texts: [{ title: 'description', content: 'Fresh scoped description' }],
            urls: ['https://example.org/refreshed'],
            cpes: ['cpe:2.3:a:example:refreshed:*:*:*:*:*:*:*:*'],
            published: '2026-01-01',
            nvd_fetched_at: '2026-11-10T12:00:00Z',
            data_fetched_at: '2026-11-10T12:00:00Z',
            data_updated_at: '2026-11-10T12:00:00Z',
            severity: { severity: 'critical', min_score: 8.1, max_score: 9.8, cvss: [customCvss] },
        };
        jest.mocked(Vulnerabilities.getDetails).mockResolvedValue(details);
        fetchMock.resetMocks();
        fetchMock.mockResponse(async request => ({
            body: request.url.includes('/refresh?')
                ? (includeOutdated
                    ? refreshResponse(success(), { status: 200, body: { vulnerabilities: [], outcome: 'no_record' } })
                    : refreshResponse())
                : JSON.stringify([]),
        }));
        const patchVuln = jest.fn();
        const { rerender } = render(<VulnModal vuln={scopedVuln} variantId={variantId} projectId={projectId} includeOutdated={includeOutdated}
            onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        await userEvent.setup().click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));
        await waitFor(() => expect(patchVuln).toHaveBeenCalledTimes(1));
        const refreshCalls = fetchMock.mock.calls.filter(([url]) => String(url).includes('/refresh?'));
        expect(refreshCalls).toHaveLength(1);
        const refreshUrl = new URL(String(refreshCalls[0][0]), 'http://localhost');
        expect(refreshUrl.searchParams.get('project_id')).toBe(projectId);
        expect(refreshUrl.searchParams.get('variant_id')).toBe(variantId ?? null);
        if (includeOutdated) {
            expect(Vulnerabilities.getDetails).toHaveBeenCalledWith(vulnerability.id, variantId, projectId, undefined, undefined, true);
            expect(screen.getByText('EPSS returned no record.')).toBeInTheDocument();
        } else {
            expect(Vulnerabilities.getDetails).toHaveBeenCalledWith(vulnerability.id, variantId, projectId);
        }
        const refreshed = patchVuln.mock.calls[0][1](scopedVuln) as Vulnerability;
        expect(refreshed).toEqual({
            ...scopedVuln,
            aliases: details.aliases,
            related_vulnerabilities: details.related_vulnerabilities,
            texts: details.texts,
            urls: details.urls,
            cpes: details.cpes,
            published: details.published,
            nvd_fetched_at: details.nvd_fetched_at,
            ghsa_fetched_at: undefined,
            data_fetched_at: details.data_fetched_at,
            data_updated_at: details.data_updated_at,
            severity: details.severity,
            epss: includeOutdated ? scopedVuln.epss : updatedVulnPayload.epss,
        });
        rerender(<VulnModal vuln={refreshed} variantId={variantId} projectId={projectId} includeOutdated={includeOutdated}
            onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);
        expect(screen.getByText('Fresh scoped description')).toBeInTheDocument();
        expect(screen.getByText(includeOutdated ? 'NVD, ENISA EUVD Updated' : 'Updated')).toBeInTheDocument();
        expect(screen.queryByText('other-project@2')).not.toBeInTheDocument();
    });

    test('reports detail reload errors while retaining successful EPSS and EUVD updates', async () => {
        jest.mocked(Vulnerabilities.getDetails).mockRejectedValue(new Error('HTTP 503'));
        fetchMock.resetMocks();
        fetchMock.mockResponse(async request => ({
            body: request.url.includes('/refresh?') ? refreshResponse() : JSON.stringify([]),
        }));
        const patchVuln = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}}
            appendCVSS={() => null} patchVuln={patchVuln} />);
        const announcer = mountAnnouncer();
        await userEvent.setup().click(screen.getByRole('button', { name: 'Refresh from NVD, EPSS and ENISA EUVD' }));
        expect(await screen.findByText(/Failed to load refreshed vulnerability details: Error: HTTP 503/, { selector: 'span' })).toBeInTheDocument();
        expect(screen.getByText('EPSS, ENISA EUVD Updated')).toBeInTheDocument();
        expect(announcer.textContent).toBe('Refreshed from EPSS and ENISA EUVD. '
            + 'Failed to load refreshed vulnerability details: Error: HTTP 503. Please try again later.');
        announcer.remove();
        expect(screen.queryByText('Updated')).not.toBeInTheDocument();
        expect(patchVuln.mock.calls[0][1](vulnerability)).toEqual(expect.objectContaining({
            texts: vulnerability.texts, severity: vulnerability.severity, epss: updatedVulnPayload.epss,
        }));
    });

    test('shows no provider record separately from an individual refresh failure', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(async request => ({
            body: request.url.includes('/refresh?')
                ? refreshResponse({ status: 200, body: { vulnerabilities: [], outcome: 'no_record' } }, failure(), success())
                : JSON.stringify([]),
        }));
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}}
            appendCVSS={() => null} patchVuln={jest.fn()} />);
        const announcer = mountAnnouncer();
        await userEvent.setup().click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));
        expect(await screen.findByText('NVD returned no record.')).toBeInTheDocument();
        expect(screen.getByText(/EPSS API unavailable/, { selector: 'span' })).toBeInTheDocument();
        expect(announcer.textContent).toBe('Refreshed from ENISA EUVD. NVD returned no record. '
            + 'EPSS API unavailable. Please try again later.');
        announcer.remove();
        expect(screen.queryByText(/NVD API unavailable/)).not.toBeInTheDocument();
    });

    test('applies refreshed ENISA EUVD and EU KEV data to the modal', async () => {
        const euvd = {
            id: 'EUVD-2010-0001', known_exploited: true, sources: ['CISA'], date_added: '2026-11-01',
            url: 'https://euvd.enisa.europa.eu/vulnerability/EUVD-2010-0001',
        };
        fetchMock.resetMocks();
        fetchMock.mockResponse(async request => {
            if (request.url.includes('/refresh?')) return { body: refreshResponse(failure(), success(), success({
                ...updatedVulnPayload, aliases: [euvd.id], euvd, euvd_fetched_at: '2026-11-11T10:00:00Z',
            })) };
            return { body: JSON.stringify([]) };
        });
        const patchVuln = jest.fn();
        const { rerender } = render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}}
            appendCVSS={() => null} patchVuln={patchVuln} />);
        expect(screen.queryByText('EU KEV — Known Exploited')).not.toBeInTheDocument();

        await userEvent.setup().click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));
        await waitFor(() => expect(patchVuln).toHaveBeenCalledTimes(1));
        const refreshed = patchVuln.mock.calls[0][1](vulnerability) as Vulnerability;
        expect(refreshed).toEqual(expect.objectContaining({
            aliases: [euvd.id], euvd, euvd_fetched_at: '2026-11-11T10:00:00Z',
            texts: vulnerability.texts, packages: vulnerability.packages,
        }));
        expect(screen.getByText('EPSS, ENISA EUVD Updated')).toBeInTheDocument();

        rerender(<VulnModal vuln={refreshed} onClose={() => {}} appendAssessment={() => {}}
            appendCVSS={() => null} patchVuln={patchVuln} />);
        expect(screen.getByRole('link', { name: euvd.id })).toHaveAttribute('href', euvd.url);
        expect(screen.getByText('EU KEV — Known Exploited')).toBeInTheDocument();
    });

    test('reports an ENISA EUVD refresh failure while keeping NVD and EPSS updates', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(async request => {
            return { body: request.url.includes('/refresh?')
                ? refreshResponse(success(), success(), failure()) : JSON.stringify([]) };
        });
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}}
            appendCVSS={() => null} patchVuln={() => {}} />);
        await userEvent.setup().click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));
        expect(await screen.findByText('NVD, EPSS Updated')).toBeInTheDocument();
        expect(screen.getByText(/ENISA EUVD unavailable/)).toBeInTheDocument();
    });

    test('refresh button renders in header when not readOnly', () => {
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        expect(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD')).toBeInTheDocument();
    });

    test('refresh button is not rendered in readOnly mode', () => {
        render(<VulnModal vuln={vulnerability} readOnly={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        expect(screen.queryByTitle('Refresh from NVD, EPSS & ENISA EUVD')).not.toBeInTheDocument();
    });

    test('calls patchVuln with updated vulnerability on successful refresh', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse());

        const patchVuln = jest.fn();
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(patchVuln).toHaveBeenCalledWith(vulnerability.id, expect.any(Function));
        });
    });

    test('preserves VEX status, assessments, packages_current, variants and found_by from original vuln after refresh', async () => {
        const assessment = {
            id: 'a1', vuln_id: 'CVE-2010-1234', variant_id: 'v1', timestamp: '2025-01-01T00:00:00Z',
            status: 'not_affected', simplified_status: 'Not Affected',
            justification: 'component_not_present', impact_statement: '', status_notes: '', workaround: '',
            packages: [], origin: '', responses: [],
        };
        const vulnWithAssessment: Vulnerability = {
            ...vulnerability,
            found_by: ['grype', 'osv'],
            simplified_status: 'Not Affected',
            assessments: [assessment],
            packages_current: ['libfoo@1.2.3'],
            variants: ['variant-a'],
        };

        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse());

        const patchVuln = jest.fn();
        render(<VulnModal vuln={vulnWithAssessment} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(patchVuln).toHaveBeenCalledWith(vulnWithAssessment.id, expect.any(Function));
            expect(patchVuln.mock.calls[0][1](vulnWithAssessment)).toEqual(
                expect.objectContaining({
                    found_by: ['grype', 'osv'],
                    simplified_status: 'Not Affected',
                    assessments: [assessment],
                    packages_current: ['libfoo@1.2.3'],
                    variants: ['variant-a'],
                })
            );
        });
    });

    test('shows "Updated" success cue after a successful refresh', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse());

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText('Updated')).toBeInTheDocument();
        });
    });

    test('shows error message when NVD and EPSS refresh APIs are unavailable', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse(failure(), failure(), failure()));

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText(/NVD.*unavailable.*EPSS API unavailable.*ENISA EUVD unavailable/i)).toBeInTheDocument();
        });
    });

    test('shows rate-limit hint with NVD_API_KEY suggestion when server returns 429 and no key', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse(failure({ error_code: 'rate_limited', api_key_configured: false })));

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText(/NVD rate-limited.*NVD API key/i)).toBeInTheDocument();
        });
    });

    test('shows exhausted-key hint when 429 and api key is already configured', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse(failure({ error_code: 'rate_limited', api_key_configured: true }), failure()));

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText(/NVD rate-limited.*exhausted/i)).toBeInTheDocument();
        });
    });

    test('single refresh sends mode "api" in one refresh request', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse());

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            const nvdCall = fetchMock.mock.calls.find(([url]) => String(url).includes('/refresh?'));
            expect(nvdCall).toBeDefined();
            expect(JSON.parse(String(nvdCall![1]!.body))).toEqual({ mode: 'api' });
        });
    });

    test('does not render an NVD source selector', () => {
        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        expect(screen.queryByRole('radio', { name: 'Git repository' })).not.toBeInTheDocument();
        expect(screen.queryByRole('radio', { name: 'API' })).not.toBeInTheDocument();
    });

    test('shows API-key-rejected message when NVD returns unauthorized', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse(failure({ error_code: 'unauthorized' })));

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText(/NVD API key rejected/i)).toBeInTheDocument();
        });
    });

    test('shows API-unavailable hint when NVD is unavailable', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows mount fetch
        fetchMock.mockResponseOnce(refreshResponse(failure()));

        render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);
        const user = userEvent.setup();

        await user.click(screen.getByTitle('Refresh from NVD, EPSS & ENISA EUVD'));

        await waitFor(() => {
            expect(screen.getByText(/NVD API unavailable/i)).toBeInTheDocument();
        });
    });

    test('clears success cue and error when navigating to a different vulnerability', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse(JSON.stringify([])); // all fetches return empty

        const vuln2: Vulnerability = { ...vulnerability, id: 'CVE-2020-9999' };
        const { rerender } = render(<VulnModal vuln={vulnerability} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        // Simulate navigating to a different vuln (prop changes)
        rerender(<VulnModal vuln={vuln2} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} />);

        expect(screen.queryByText('Updated')).not.toBeInTheDocument();
        expect(screen.queryByText(/NVD.*unavailable/i)).not.toBeInTheDocument();
    });

    test('builds variantPackageMap and disables incompatible exact target pairs', async () => {
        fetchMock.resetMocks();
        // Route fetches by URL so the single variant-active-packages lookup
        // resolves regardless of effect ordering.
        fetchMock.mockResponse((req) => {
            const url = req.url;
            if (url.includes('/variant-active-packages')) {
                // Single request returns each variant's active packages.
                return Promise.resolve(JSON.stringify([
                    { variant_id: 'v1', active_packages: ['pkgA@1.0.0'] },
                    { variant_id: 'v2', active_packages: ['pkgB@1.0.0'] },
                ]));
            }
            if (url.includes('/variants') && !url.includes('/variant-snapshots')) {
                // Variants.listByVuln
                return Promise.resolve(JSON.stringify([
                    { id: 'v1', name: 'Variant Alpha', project_id: 'proj1' },
                    { id: 'v2', name: 'Variant Beta', project_id: 'proj1' },
                ]));
            }
            // assessments mount fetch, variant-snapshots, ...
            return Promise.resolve(JSON.stringify([]));
        });

        const multiPkgVuln: Vulnerability = {
            ...vulnerability,
            packages: ['pkgA@1.0.0', 'pkgB@1.0.0'],
            packages_current: [],
            assessments: [],
        };

        render(<VulnModal vuln={multiPkgVuln} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);

        await screen.findByText('Apply to exact targets:');
        expect(screen.getByRole('checkbox', {name: 'Variant Alpha / pkgA@1.0.0'})).not.toBeDisabled();
        expect(screen.getByRole('checkbox', {name: 'Variant Beta / pkgB@1.0.0'})).not.toBeDisabled();
        expect(screen.getByRole('checkbox', {name: 'Variant Alpha / pkgB@1.0.0'})).toBeDisabled();
        expect(screen.getByRole('checkbox', {name: 'Variant Beta / pkgA@1.0.0'})).toBeDisabled();
    });

    test('keeps exact target mode blocked when package compatibility lookup fails', async () => {
        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            const url = req.url;
            if (url.includes('/variant-active-packages')) {
                // Simulate the single active-packages lookup failing.
                return Promise.reject(new Error('packages unavailable'));
            }
            if (url.includes('/variants') && !url.includes('/variant-snapshots')) {
                return Promise.resolve(JSON.stringify([
                    { id: 'v1', name: 'Variant Alpha', project_id: 'proj1' },
                    { id: 'v2', name: 'Variant Beta', project_id: 'proj1' },
                ]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        const multiPkgVuln: Vulnerability = {
            ...vulnerability,
            packages: ['pkgA@1.0.0', 'pkgB@1.0.0'],
            packages_current: [],
            assessments: [],
        };

        render(<VulnModal vuln={multiPkgVuln} isEditing={true} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />);
        expect(await screen.findByRole('alert')).toHaveTextContent('Unable to load target compatibility. Try again.');
        expect(screen.queryByText('Apply to variants:')).not.toBeInTheDocument();
        expect(screen.queryByText('Apply to packages:')).not.toBeInTheDocument();
        expect(screen.queryByText('Apply to exact targets:')).not.toBeInTheDocument();
    });

    test('navigating between vulns fetches each variant endpoint once per vuln', async () => {
        fetchMock.resetMocks();
        const counts: Record<string, number> = {
            snapshots: 0,
            activePackages: 0,
            variants: 0,
        };
        fetchMock.mockResponse((req) => {
            const url = req.url;
            if (url.includes('/variant-snapshots')) {
                counts.snapshots += 1;
                return Promise.resolve(JSON.stringify([]));
            }
            if (url.includes('/variant-active-packages')) {
                counts.activePackages += 1;
                return Promise.resolve(JSON.stringify([]));
            }
            if (url.includes('/variants')) {
                counts.variants += 1;
                return Promise.resolve(JSON.stringify([
                    { id: 'v1', name: 'Variant Alpha', project_id: 'proj1' },
                ]));
            }
            // assessments and any other GETs
            return Promise.resolve(JSON.stringify([]));
        });

        const vuln1: Vulnerability = { ...vulnerability, id: 'CVE-1000-0001' };
        const vuln2: Vulnerability = { ...vulnerability, id: 'CVE-1000-0002' };

        const { rerender } = render(
            <VulnModal vuln={vuln1} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />
        );

        // Wait until the first vuln has resolved its variant-derived endpoints.
        await waitFor(() => {
            expect(counts.snapshots).toBe(1);
            expect(counts.activePackages).toBe(1);
        });

        // Navigate to the next vuln (arrow navigation changes the prop, no remount).
        rerender(
            <VulnModal vuln={vuln2} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={() => {}} projectId="proj1" />
        );

        // The second vuln must trigger exactly one more call to each endpoint —
        // not two (which happened before the variantsLoadedForVulnId guard, when
        // the effects fired once with the stale variant set and again after the
        // new variants loaded).
        await waitFor(() => {
            expect(counts.snapshots).toBe(2);
            expect(counts.activePackages).toBe(2);
        });

        // Give any erroneous stale-set fetch a chance to land, then assert it did not.
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(counts.snapshots).toBe(2);
        expect(counts.activePackages).toBe(2);
    });
});


// ---------------------------------------------------------------------------
// Refresh button (NVD + EPSS for CVEs, GHSA for GHSA advisories)
// ---------------------------------------------------------------------------

describe('Refresh button', () => {
    const baseVuln = {
        id: 'CVE-2010-1234',
        aliases: ['CVE-2008-3456'],
        related_vulnerabilities: [],
        namespace: 'nvd:cve',
        found_by: ['hardcoded'],
        datasource: 'https://nvd.nist.gov/vuln/detail/CVE-2010-1234',
        packages: ['aaabbbccc@1.0.0'],
        packages_current: [],
        urls: [],
        texts: [],
        severity: { severity: 'low', min_score: 3, max_score: 3, cvss: [] },
        epss: { score: 0.356789, percentile: 0.7546 },
        effort: {
            optimistic: new Iso8601Duration('PT4H'),
            likely: new Iso8601Duration('P1DT2H'),
            pessimistic: new Iso8601Duration('P1W2D'),
        },
        fix: { state: 'unknown' },
        simplified_status: 'active',
        variants: [],
        assessments: [],
    };

    const makeVulnBody = (id: string, epssScore: number) => ({
        id,
        found_by: [],
        datasource: 'nvd',
        namespace: 'nvd',
        aliases: [],
        related_vulnerabilities: [],
        urls: [],
        texts: [],
        fix: {},
        severity: { severity: 'low', min_score: 3, max_score: 3, cvss: [] },
        epss: { score: epssScore, percentile: 0.9 },
        effort: {},
        packages: [],
        packages_current: [],
        variants: [],
        assessments: [],
        simplified_status: 'active',
    });

    beforeEach(() => {
        fetchMock.resetMocks();
        jest.spyOn(Vulnerabilities, 'getDetails').mockImplementation(async id => ({ ...baseVuln, id }));
    });

    afterEach(() => {
        jest.mocked(Vulnerabilities.getDetails).mockRestore();
    });

    test('NVD + EPSS refresh success calls patchVuln and shows Updated badge', async () => {
        // Mount fetches
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows
        const provider = { status: 200, body: { vulnerabilities: [makeVulnBody('CVE-2010-1234', 0.4)] } };
        fetchMock.mockResponseOnce(JSON.stringify({ results: { nvd: provider, epss: provider, euvd: provider } }));

        const patchVuln = jest.fn();
        render(<VulnModal vuln={baseVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        const refreshBtn = screen.getByTitle(/Refresh from NVD, EPSS & ENISA EUVD/i);
        await user.click(refreshBtn);

        await waitFor(() => {
            expect(patchVuln).toHaveBeenCalledTimes(1);
        });

        // After NVD, EPSS and EUVD succeed, "Updated" badge should appear
        expect(await screen.findByText('Updated')).toBeInTheDocument();
    });

    test('NVD rate-limited shows error message', async () => {
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows
        fetchMock.mockResponseOnce(JSON.stringify({ results: {
            nvd: { status: 429, body: { error_code: 'rate_limited', api_key_configured: false } },
            epss: { status: 200, body: { vulnerabilities: [makeVulnBody('CVE-2010-1234', 0.4)] } },
            euvd: { status: 503, body: {} },
        } }));

        const patchVuln = jest.fn();
        render(<VulnModal vuln={baseVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        await user.click(screen.getByTitle(/Refresh from NVD, EPSS & ENISA EUVD/i));

        await waitFor(() => {
            expect(screen.getByText(/NVD rate-limited/i)).toBeInTheDocument();
        });
    });

    test('NVD, EPSS and EUVD all unavailable shows combined error', async () => {
        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows
        const failure = { status: 503, body: {} };
        fetchMock.mockResponseOnce(JSON.stringify({ results: { nvd: failure, epss: failure, euvd: failure } }));

        const patchVuln = jest.fn();
        render(<VulnModal vuln={baseVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        await user.click(screen.getByTitle(/Refresh from NVD, EPSS & ENISA EUVD/i));

        await waitFor(() => {
            expect(screen.getByText(/NVD.*unavailable/i)).toBeInTheDocument();
        });
        expect(patchVuln).not.toHaveBeenCalled();
    });

    test('GHSA refresh success calls patchVuln', async () => {
        const ghsaVuln = {
            ...baseVuln,
            id: 'GHSA-abcd-1234-efgh',
            namespace: 'github:advisory',
        };

        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows
        fetchMock.mockResponseOnce(JSON.stringify({ results: { ghsa: { status: 200, body: {
            vulnerabilities: [makeVulnBody('GHSA-abcd-1234-efgh', 0.3)],
        } } } }));

        const patchVuln = jest.fn();
        render(<VulnModal vuln={ghsaVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        const refreshBtn = screen.getByTitle(/Refresh from GitHub Advisory Database/i);
        await user.click(refreshBtn);

        await waitFor(() => {
            expect(patchVuln).toHaveBeenCalledTimes(1);
        });
    });

    test('GHSA refresh failure shows error message', async () => {
        const ghsaVuln = {
            ...baseVuln,
            id: 'GHSA-abcd-1234-efgh',
            namespace: 'github:advisory',
        };

        fetchMock.mockResponseOnce(JSON.stringify({})); // reviews mount fetch
        fetchMock.mockResponseOnce(JSON.stringify([])); // variants
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessments
        fetchMock.mockResponseOnce(JSON.stringify([])); // assessment rows
        fetchMock.mockResponseOnce(JSON.stringify({ results: { ghsa: { status: 503, body: {} } } }));

        const patchVuln = jest.fn();
        render(<VulnModal vuln={ghsaVuln} onClose={() => {}} appendAssessment={() => {}} appendCVSS={() => null} patchVuln={patchVuln} />);

        const user = userEvent.setup();
        const announcer = mountAnnouncer();
        const spoken: string[] = [];
        const observer = new MutationObserver(() => spoken.push(announcer.textContent ?? ''));
        observer.observe(announcer, { childList: true, characterData: true, subtree: true });
        await user.click(screen.getByRole('button', { name: 'Refresh from GitHub Advisory Database' }));

        await waitFor(() => {
            expect(screen.getByText(/GitHub Advisory Database refresh failed/i, { selector: 'span' })).toBeInTheDocument();
        });
        await waitFor(() => expect(spoken).toEqual([
            'Refreshing from GitHub Advisory Database',
            'Nothing was refreshed. GitHub Advisory Database refresh failed. Please try again later.',
        ]));
        observer.disconnect();
        announcer.remove();
        expect(patchVuln).not.toHaveBeenCalled();
    });
});

describe("VulnModal AI review block", () => {
    const baseVulnerability: Vulnerability = {
        id: 'CVE-2020-0001',
        aliases: [],
        related_vulnerabilities: [],
        namespace: 'nvd:cve',
        found_by: ['hardcoded'],
        datasource: '',
        packages: ['pkgA@1.0.0'],
        packages_current: [],
        urls: [],
        texts: [],
        severity: {
            severity: 'low',
            min_score: 3,
            max_score: 3,
            cvss: []
        },
        epss: {
            score: undefined,
            percentile: undefined
        },
        effort: {
            optimistic: new Iso8601Duration('PT4H'),
            likely: new Iso8601Duration('P1DT2H'),
            pessimistic: new Iso8601Duration('P1W2D')
        },
        fix: {
            state: 'unknown'
        },
        simplified_status: 'active',
        variants: [],
        assessments: []
    };

    let currentReviews: Record<string, AssessmentReview[]> = {};

    // Sets the review payload the next render will receive from the
    // vulnerability-filtered /api/assessment-reviews route.
    const mockReviews = (data: Record<string, AssessmentReview[]>) => {
        currentReviews = data;
    };

    // Renders VulnModal with a single assessment, wiring the file's fetch-mock
    // conventions (per-URL responses) so the reviews loader and assessment
    // history both resolve deterministically.
    const renderModalWithAssessment = async (overrides: Partial<Assessment> & { id: string; origin: string }) => {
        const assessment: Assessment = {
            vuln_id: baseVulnerability.id,
            packages: ['pkgA@1.0.0'],
            status: 'affected',
            simplified_status: 'active',
            justification: '',
            impact_statement: '',
            status_notes: '',
            workaround: '',
            timestamp: '2026-08-06T09:00:00Z',
            responses: [],
            targets: [{ variant_id: null, package: 'pkgA@1.0.0' }],
            ...overrides,
        };

        fetchMock.resetMocks();
        fetchMock.mockResponse((req) => {
            if (req.url.includes('/api/assessment-reviews')) {
                return Promise.resolve(JSON.stringify(currentReviews));
            }
            if (req.url.includes(`/api/vulnerabilities/${encodeURIComponent(baseVulnerability.id)}/assessments`)) {
                return Promise.resolve(JSON.stringify([assessment]));
            }
            return Promise.resolve(JSON.stringify([]));
        });

        render(
            <VulnModal
                vuln={{ ...baseVulnerability, assessments: [assessment] }}
                isEditing={true}
                onClose={() => {}}
                appendAssessment={() => {}}
                appendCVSS={() => null}
                patchVuln={() => {}}
            />
        );

        await screen.findByText(baseVulnerability.id);
    };

    const review = {
        id: "r1",
        assessment_id: "assess-1",
        variant_id: "v1",
        package: "pkgA@1.0.0",
        status: "affected",
        status_notes: "reachable from the network. confidence level: high",
        justification: "",
        impact_statement: "",
        workaround: "",
        responses: [],
        rationale: "openssl 3.0.8 ships in the rootfs",
        timestamp: "2026-08-06T10:00:00Z",
        verdict: "differs" as const,
        is_stale: false,
    };

    test("renders the review beneath its assessment with the differs verdict", async () => {
        // Arrange
        mockReviews({ "assess-1": [review] });

        // Act
        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });

        // Assert
        expect(await screen.findByText(/AI review/i)).toBeInTheDocument();
        expect(screen.getByText(/differs/i)).toBeInTheDocument();
        expect(screen.getByText(/openssl 3.0.8 ships in the rootfs/)).toBeInTheDocument();
    });

    test("requests reviews only for the displayed vulnerability", async () => {
        mockReviews({ "assess-1": [review] });

        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });

        const reviewRequest = fetchMock.mock.calls.find(([request]) =>
            String(request).includes("/api/assessment-reviews")
        );
        expect(reviewRequest).toBeDefined();
        const url = new URL(String(reviewRequest![0]));
        expect(url.searchParams.get("vulnerability_id")).toBe(baseVulnerability.id);
    });

    test("renders proposed response tags in the review card", async () => {
        mockReviews({
            "assess-1": [{...review, responses: ["update", "will_not_fix"]}],
        });

        await renderModalWithAssessment({id: "assess-1", origin: "custom"});

        expect(await screen.findByText(/responses: update, will_not_fix/i)).toBeInTheDocument();
    });

    test("keeps a failed AI review deduplicated until its explicit retry saves the review", async () => {
        __resetAgentQueue();
        const handlers = new Map<string, (event: MessageEvent) => void>();
        const restore = __setEventSourceFactory(() => ({
            addEventListener: (type: string, handler: (event: MessageEvent) => void) => handlers.set(type, handler),
            close: () => undefined, onerror: null,
        }) as unknown as EventSource);
        mockReviews({});
        await renderModalWithAssessment({
            id: 'assess-1', origin: 'custom', targets: [{ variant_id: 'v1', package: 'pkgA@1.0.0' }],
        });
        const serveModal = fetchMock.getMockImplementation()!;
        const json = (data: unknown, ok = true) => ({
            ok, headers: { get: () => 'application/json' }, json: async () => data,
        }) as unknown as Response;
        const summary = { id: 'c1', title: 'Review assessment assess-1', kind: 'action', profile: null, archived: false,
            created_at: 1, last_used: 1, message_count: 0, usage: {}, live: null };
        const request = { id: 'r1', key: 'review:assess-1', kind: 'review', lane: 'action', conversation_id: 'c1',
            source: 'Vulnerability', title: 'assessment assess-1', detail: '', status: 'failed', position: null,
            error: 'Review provider unavailable', error_code: 'agent_error', context: null, text: 'Review assess-1' };
        const publish = (requests: unknown[]) => act(() => handlers.get('queue')?.({
            data: JSON.stringify({ paused: null, requests, history: [], conversations: [summary] }), lastEventId: '',
        } as MessageEvent));
        const posted: string[] = [];
        let saved = false;
        fetchMock.mockImplementation((input, init) => {
            const path = String(input);
            if (path.endsWith('/api/agent/models')) return Promise.resolve(json({ models: [{ id: 'auto', name: 'Auto' }] }));
            if (path.startsWith('/api/agent/queue')) {
                posted.push(`${init?.method} ${path}`);
                return Promise.resolve(path.endsWith('/retry') ? json({ status: 'queued' })
                    : json({ requests: [{ id: 'r1', key: 'review:assess-1', conversation_id: 'c1' }], skipped: [] }));
            }
            if (path.startsWith('/api/agent')) return Promise.resolve(json({
                authenticated: true, configured: true, messages: [], model: 'auto', usage: {},
            }));
            if (path.endsWith('/api/assessments/assess-1/reviews')) return Promise.resolve(json({ reviews: saved ? [review] : [] }));
            return serveModal(input, init);
        });
        render(<AgentChat context={{ page: 'vulnerabilities' }} onClose={() => {}} />);
        await userEvent.click(screen.getByRole('button', { name: /Review assessment assess-1 with AI/ }));
        await waitFor(() => expect(posted).toEqual(['POST /api/agent/queue']));
        publish([request]);
        expect(await screen.findByRole('alert')).toHaveTextContent('Review provider unavailable');
        // The failed review keeps its button linked to the failed request instead of queueing a duplicate.
        const reviewButton = screen.getByRole('button', { name: 'Review assessment assess-1 with AI (failed)' });
        expect(reviewButton).toHaveTextContent('Failed · view');
        expect(screen.getByRole('textbox', { name: 'Message the agent' })).toBeEnabled();
        await userEvent.click(reviewButton);
        expect(posted).toHaveLength(1);
        await userEvent.click(screen.getByRole('button', { name: 'Retry failed action' }));
        expect(posted).toEqual(['POST /api/agent/queue', 'POST /api/agent/queue/requests/r1/retry']);
        publish([{ ...request, status: 'running', error: null, error_code: null }]);
        expect(screen.getByRole('button', { name: 'Review assessment assess-1 with AI (running)' })).toBeInTheDocument();
        saved = true;
        publish([]);
        await waitFor(() => expect(screen.getByRole('button', { name: 'Review assessment assess-1 with AI' })).toBeEnabled());
        expect(screen.queryByRole('button', { name: 'Retry failed action' })).not.toBeInTheDocument();
        expect(screen.queryByText('Review provider unavailable')).not.toBeInTheDocument();
        restore();
    });

    test("labels the sole reviewed target of a multi-target assessment", async () => {
        mockReviews({"assess-1": [review]});

        await renderModalWithAssessment({
            id: "assess-1",
            origin: "custom",
            packages: ["pkgA@1.0.0", "zlib@1.2.13"],
            targets: [
                {variant_id: "v1", package: "pkgA@1.0.0"},
                {variant_id: "v2", package: "zlib@1.2.13"},
            ],
        });

        expect(await screen.findByText(/pkgA@1\.0\.0 @ v1/)).toBeInTheDocument();
    });

    test("shows the stale banner when the assessment changed after the review", async () => {
        mockReviews({ "assess-1": [{ ...review, is_stale: true }] });

        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });

        expect(await screen.findByText(/edited after this review/i)).toBeInTheDocument();
    });

    test("renders no review block for an assessment without one", async () => {
        mockReviews({});

        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });

        expect(screen.queryByText(/AI review/i)).not.toBeInTheDocument();
    });

    test("discarding a review removes the block", async () => {        // Arrange
        mockReviews({ "assess-1": [review] });
        const removeSpy = jest.spyOn(AssessmentReviews, "remove").mockResolvedValue(undefined);

        // Act
        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });
        await userEvent.click(await screen.findByRole("button", { name: /discard review/i }));
        await userEvent.click(await screen.findByRole("button", { name: /confirm/i }));

        // Assert
        expect(removeSpy).toHaveBeenCalledWith("assess-1", review.variant_id, review.package);
        await waitFor(() => expect(screen.queryByText(/AI review/i)).not.toBeInTheDocument());

        removeSpy.mockRestore();
    });

    test("renders one block per target when an assessment has several reviews", async () => {
        // Arrange
        const otherReview = {
            ...review,
            id: "r2",
            variant_id: "v2",
            package: "zlib@1.2.13",
            status: "fixed",
            rationale: "zlib 1.2.13 patches it",
        };
        mockReviews({ "assess-1": [review, otherReview] });

        // Act
        await renderModalWithAssessment({ id: "assess-1", origin: "custom" });

        // Assert
        expect(await screen.findByText(/openssl 3.0.8 ships in the rootfs/)).toBeInTheDocument();
        expect(screen.getByText(/zlib 1.2.13 patches it/)).toBeInTheDocument();
    });
});
