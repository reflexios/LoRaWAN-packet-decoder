(function (g) {
    'use strict';

    const STORAGE_KEY = 'lpp-theme';
    const root = document.documentElement;

    function storedTheme() {
        try {
            return g.localStorage.getItem(STORAGE_KEY);
        } catch (error) {
            return null;
        }
    }

    function preferredTheme() {
        const stored = storedTheme();
        if (stored === 'light' || stored === 'dark') return stored;
        if (g.matchMedia && g.matchMedia('(prefers-color-scheme: light)').matches) {
            return 'light';
        }
        return 'dark';
    }

    function applyTheme(theme) {
        if (theme === 'light') {
            root.dataset.theme = 'light';
        } else {
            delete root.dataset.theme;
        }
    }

    function persistTheme(theme) {
        try {
            g.localStorage.setItem(STORAGE_KEY, theme);
        } catch (error) {
        }
    }

    applyTheme(preferredTheme());

    g.LPP = g.LPP || {};
    g.LPP.theme = {
        current() {
            return root.dataset.theme === 'light' ? 'light' : 'dark';
        },
        toggle() {
            const next = this.current() === 'light' ? 'dark' : 'light';
            applyTheme(next);
            persistTheme(next);
            return next;
        },
    };

    function wireToggle() {
        const button = document.getElementById('theme-toggle');
        if (!button) return;
        const syncLabel = () => {
            button.textContent = g.LPP.theme.current() === 'light' ? 'Dark' : 'Light';
        };
        syncLabel();
        button.addEventListener('click', () => {
            g.LPP.theme.toggle();
            syncLabel();
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', wireToggle);
    } else {
        wireToggle();
    }
})(globalThis);
