/**
 * Routing smoke test.
 *
 * This file previously held the unmodified Create React App boilerplate, which
 * asserted a "learn react" link that has never existed in this app — so it
 * could only ever fail. It now checks what the router actually guarantees.
 */
import React from 'react';
import { render, screen } from '@testing-library/react';

jest.mock('axios', () => {
    const instance = {
        get: jest.fn(() => Promise.resolve({ data: [] })),
        post: jest.fn(() => Promise.resolve({ data: {} })),
        interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    };
    return { __esModule: true, default: Object.assign(instance, { create: jest.fn(() => instance) }) };
});

// eslint-disable-next-line import/first
import App from './App';

beforeEach(() => {
    localStorage.clear();
    window.history.pushState({}, '', '/');
});

test('renders the landing page at the root route', () => {
    render(<App />);
    expect(document.body.textContent.length).toBeGreaterThan(0);
});

test('a protected route redirects to login when signed out', async () => {
    window.history.pushState({}, '', '/admin');
    render(<App />);

    // With no token in storage, PrivateRoute must send the user to /login.
    expect(await screen.findByText(/sign in to continue/i)).toBeInTheDocument();
    expect(window.location.pathname).toBe('/login');
});
