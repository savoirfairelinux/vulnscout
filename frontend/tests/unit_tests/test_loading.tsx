import { render, screen } from '@testing-library/react';
import "@testing-library/jest-dom";
// @ts-expect-error TS6133
import React from 'react';

jest.mock('../../src/components/VersionDisplay', () => () => null);

import Loading from '../../src/pages/Loading';



describe('Loading Page', () => {

    test('should render loading page', async () => {
        // ARRANGE
        render(<Loading />);

        // ACT
        const title = await screen.getByText(/running/i);
        const subtitle = await screen.getByText(/step 0/i);

        // ASSERT
        expect(title).toBeInTheDocument();
        expect(subtitle).toBeInTheDocument();
    })

    test('exposes only its heading and current step to screen readers', () => {
        render(<Loading details="Starting..." />);

        expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/running/i);
        expect(screen.getByText('Starting...')).toBeInTheDocument();
        expect(screen.queryByRole('main')).not.toBeInTheDocument();
        expect(screen.queryByRole('img')).not.toBeInTheDocument();
    })
});
