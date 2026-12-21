// Copyright (C) 2026 Savoir-faire Linux, Inc.
// SPDX-License-Identifier: GPL-3.0-only

/**
 * Speak a short status message through the page-wide live region declared in index.html.
 * The region exists before the app renders, so screen readers announce every change,
 * including across the switch from the loading screen to the app. An empty message
 * clears the region without speaking.
 */
export function announce(message: string) {
    const region = document.getElementById('status-announcer');
    if (region && region.textContent !== message) region.textContent = message;
}
