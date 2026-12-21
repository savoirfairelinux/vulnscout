import { act, fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
// @ts-expect-error TS6133
import React, { useEffect } from 'react';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';

import NavigationBar from '../../src/components/NavigationBar';
import { ROUTES } from '../../src/routes';
import { UnsavedGuardProvider, useUnsavedGuard } from '../../src/hooks/useUnsavedGuard';

jest.mock('../../src/components/VersionDisplay', () => ({ __esModule: true, default: () => null }));
jest.mock('../../src/components/ProjectVariantSelector', () => ({ __esModule: true, default: () => null }));

const DEFAULT_PROPS = {
    onApply: jest.fn(),
    isAgentOpen: false,
    onToggleAgent: () => undefined,
};

function renderAt(path: string) {
    return render(
        <MemoryRouter initialEntries={[path]}>
            <NavigationBar {...DEFAULT_PROPS} />
        </MemoryRouter>,
    );
}

function LocationDisplay() {
    return <output data-testid="location">{useLocation().pathname}</output>;
}

function BackButton() {
    const navigate = useNavigate();
    return <button type="button" onClick={() => navigate(-1)}>history back</button>;
}

function RegisterGuard() {
    const { registerGuard } = useUnsavedGuard();
    useEffect(() => {
        registerGuard({ label: 'the draft', save: () => Promise.resolve(true) });
    }, [registerGuard]);
    return null;
}

function renderWithLocation(path: string, { guarded = false } = {}) {
    return render(
        <UnsavedGuardProvider>
            <MemoryRouter initialEntries={[path]}>
                {guarded && <RegisterGuard />}
                <NavigationBar {...DEFAULT_PROPS} />
                <LocationDisplay />
                <BackButton />
            </MemoryRouter>
        </UnsavedGuardProvider>,
    );
}

function openMenu() {
    const button = screen.getByRole('button', { name: 'Menu' });
    fireEvent.click(button);
    const list = document.getElementById(button.getAttribute('aria-controls')!);
    expect(list).not.toBeNull();
    return { button, list: list! };
}

describe('NavigationBar', () => {
    test.each([
        ['VulnScout', ROUTES.metrics],
        ['SBOM', ROUTES.packages],
        ['Vulnerabilities', ROUTES.vulnerabilities],
        ['Scans', ROUTES.scans],
        ['Review', ROUTES.review],
        ['AI', ROUTES.ai],
        ['Export', ROUTES.exports],
    ])('links "%s" to its route path', (label, path) => {
        renderAt('/');

        expect(screen.getByRole('link', { name: new RegExp(label) })).toHaveAttribute('href', path);
    });

    test('the settings link has an accessible name and its own route path', () => {
        renderAt('/');

        const settingsLink = screen.getByRole('link', { name: 'Settings' });
        expect(settingsLink).toHaveAttribute('href', ROUTES.settings);
    });

    test('does not show an API documentation link', () => {
        renderAt('/');

        expect(screen.queryByRole('link', { name: 'API documentation' })).not.toBeInTheDocument();
    });

    test('marks the current page link with aria-current', () => {
        renderAt(ROUTES.vulnerabilities);

        expect(screen.getByRole('link', { name: 'Vulnerabilities' })).toHaveAttribute('aria-current', 'page');
        expect(screen.getByRole('link', { name: /VulnScout/ })).not.toHaveAttribute('aria-current');
    });

    test('keeps dependency exploration inside the SBOM tab', () => {
        renderAt(ROUTES.packages);
        expect(screen.queryByRole('link', { name: 'Dependencies' })).not.toBeInTheDocument();
        expect(screen.getByRole('link', { name: 'SBOM' })).toHaveAttribute('aria-current', 'page');
    });

    test.each(['/settings/projects/Apollo', '/settings/projects/Apollo/Release'])('keeps the settings link current on %s', (path) => {
        renderAt(path);

        expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('aria-current', 'page');
    });

    test('marks the dashboard link current only on the exact root path, not on other routes', () => {
        renderAt(ROUTES.packages);

        expect(screen.getByRole('link', { name: /VulnScout/ })).not.toHaveAttribute('aria-current');
        expect(screen.getByRole('link', { name: 'SBOM' })).toHaveAttribute('aria-current', 'page');
    });

    test('shows the operation queue button only once there are tracked operations', () => {
        renderAt('/');
        expect(screen.queryByLabelText(/Open operation queue/)).not.toBeInTheDocument();

        render(
            <MemoryRouter>
                <NavigationBar {...DEFAULT_PROPS} trackedScanCount={3} finishedScanCount={1} activeScanCount={1} />
            </MemoryRouter>,
        );
        expect(screen.getByLabelText('Open operation queue, 1 of 3 finished')).toBeInTheDocument();
    });

    describe('page menu', () => {
        test('toggles aria-expanded and lists every page link inside the main navigation', () => {
            renderWithLocation(ROUTES.scans);
            const button = screen.getByRole('button', { name: 'Menu' });
            expect(button).toHaveAttribute('aria-expanded', 'false');

            const { list } = openMenu();
            expect(button).toHaveAttribute('aria-expanded', 'true');
            expect(screen.getByRole('navigation', { name: 'Main navigation' })).toContainElement(list);
            expect(within(list).getAllByRole('link').map(link => link.textContent)).toEqual(
                ['SBOM', 'Vulnerabilities', 'Scans', 'Refresh', 'Review', 'AI', 'Export'],
            );
            expect(within(list).getByRole('link', { name: 'Scans' })).toHaveAttribute('aria-current', 'page');

            fireEvent.click(button);
            expect(button).toHaveAttribute('aria-expanded', 'false');
            expect(list).not.toBeInTheDocument();
        });

        test('navigates and closes when a link is clicked', () => {
            renderWithLocation(ROUTES.metrics);
            const { button, list } = openMenu();

            fireEvent.click(within(list).getByRole('link', { name: 'Review' }));

            expect(screen.getByTestId('location')).toHaveTextContent(ROUTES.review);
            expect(button).toHaveAttribute('aria-expanded', 'false');
            expect(list).not.toBeInTheDocument();
        });

        test('stays closed when history navigation returns to the entry it was opened on', () => {
            renderWithLocation(ROUTES.scans);
            const { button, list } = openMenu();
            fireEvent.click(within(list).getByRole('link', { name: 'Vulnerabilities' }));

            act(() => {
                screen.getByRole('button', { name: 'history back' }).click();
            });

            expect(screen.getByTestId('location')).toHaveTextContent(ROUTES.scans);
            expect(button).toHaveAttribute('aria-expanded', 'false');
            expect(document.getElementById(button.getAttribute('aria-controls')!)).toBeNull();
        });

        test('closes on Escape and returns focus to the menu button', () => {
            renderWithLocation(ROUTES.metrics);
            const { button, list } = openMenu();
            within(list).getByRole('link', { name: 'SBOM' }).focus();

            fireEvent.keyDown(document.activeElement!, { key: 'Escape' });

            expect(button).toHaveAttribute('aria-expanded', 'false');
            expect(list).not.toBeInTheDocument();
            expect(button).toHaveFocus();
        });

        test('closes on a click outside the menu', () => {
            renderWithLocation(ROUTES.metrics);
            const { button, list } = openMenu();

            fireEvent.pointerDown(screen.getByTestId('location'));

            expect(button).toHaveAttribute('aria-expanded', 'false');
            expect(list).not.toBeInTheDocument();
        });

        test('asks before leaving unsaved changes and navigates only once the leave is confirmed', async () => {
            renderWithLocation(ROUTES.metrics, { guarded: true });
            const { list } = openMenu();

            fireEvent.click(within(list).getByRole('link', { name: 'Export' }));

            expect(screen.getByRole('alertdialog', { name: 'Unsaved changes' })).toBeInTheDocument();
            expect(screen.getByTestId('location')).toHaveTextContent(ROUTES.metrics);

            await act(async () => {
                fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
            });

            expect(screen.getByTestId('location')).toHaveTextContent(ROUTES.exports);
            expect(screen.getByRole('button', { name: 'Menu' })).toHaveAttribute('aria-expanded', 'false');
        });
    });
});
