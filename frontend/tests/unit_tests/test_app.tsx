import { act, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
// @ts-expect-error TS6133
import React from 'react';
import fetchMock from 'jest-fetch-mock';

jest.mock('../../src/components/VersionDisplay', () => () => null);

// The real Explorer loads data from many endpoints; this stand-in exposes the startup contract only.
let reportReady: () => void = () => undefined;
let withDialog = false;
jest.mock('../../src/pages/Explorer', () => ({
    __esModule: true,
    default: ({ onReady }: { onReady: () => void }) => {
        reportReady = onReady;
        return (
            <>
                <main id="main-content" tabIndex={-1} aria-label="Dashboard"><button type="button">Inside app</button></main>
                {withDialog && <div role="dialog" aria-modal="true" aria-label="Add your first project" tabIndex={-1} />}
            </>
        );
    },
}));

import App from '../../src/App';

async function finishScan() {
    fetchMock.mockResponse(JSON.stringify({ status: 'done' }));
    await act(async () => { jest.advanceTimersByTime(1000); });
}

describe('App startup', () => {
    beforeEach(() => {
        fetchMock.enableMocks();
        jest.useFakeTimers();
        withDialog = false;
    });

    afterEach(() => {
        jest.useRealTimers();
        fetchMock.resetMocks();
    });

    test('keeps one loading screen until the app is ready, then hands focus to the main content', async () => {
        render(<App />);
        expect(screen.getByRole('heading', { name: /running/i })).toBeInTheDocument();

        await finishScan();
        // The app loads underneath, unreachable, while the loading screen says data is loading.
        expect(screen.getByText('Loading data...')).toBeInTheDocument();
        expect(screen.getByRole('main', { hidden: true }).closest('[inert]')).not.toBeNull();

        act(() => reportReady());
        expect(screen.queryByRole('heading', { name: /running/i })).not.toBeInTheDocument();
        const main = screen.getByRole('main', { name: 'Dashboard' });
        expect(main.closest('[inert]')).toBeNull();
        expect(main).toHaveFocus();
    });

    test('hands focus to a dialog that opened while the app was loading', async () => {
        withDialog = true;
        render(<App />);

        await finishScan();
        act(() => reportReady());

        expect(screen.getByRole('dialog', { name: 'Add your first project' })).toHaveFocus();
    });
});
