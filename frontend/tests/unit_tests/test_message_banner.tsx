import { render } from '@testing-library/react';
import "@testing-library/jest-dom";
// @ts-expect-error TS6133
import React from 'react';

import MessageBanner from '../../src/components/MessageBanner';

describe('MessageBanner', () => {

    test('renders error banner', () => {
        const { container } = render(
            <MessageBanner 
                type="error" 
                message="Test error" 
                isVisible={true} 
                onClose={() => {}} 
            />
        );
        expect(container.firstChild).not.toBeNull();
    });

    test('renders success banner', () => {
        const { container } = render(
            <MessageBanner 
                type="success" 
                message="Test success" 
                isVisible={true} 
                onClose={() => {}} 
            />
        );
        expect(container.firstChild).not.toBeNull();
    });

    test('renders info banner', () => {
        const { container } = render(
            <MessageBanner
                type="info"
                message="Test information"
                isVisible={true}
                onClose={() => {}}
            />
        );
        expect(container.firstChild).toHaveClass('bg-sky-800', 'border-sky-700/60');
    });

    test('does not render when invisible', () => {
        const { container } = render(
            <MessageBanner 
                type="error" 
                message="Test" 
                isVisible={false} 
                onClose={() => {}} 
            />
        );
        expect(container.firstChild).toBeNull();
    });
});