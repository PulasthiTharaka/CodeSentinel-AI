const token = (name) => `rgb(var(--${name}) / <alpha-value>)`;

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['selector', '[data-theme="dark"]'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: token('canvas'), surface: token('surface'), raised: token('raised'), line: token('line'),
        ink: token('ink'), muted: token('muted'), accent: token('accent'), 'on-accent': token('on-accent'),
        critical: token('critical'), high: token('high'), medium: token('medium'), low: token('low'), info: token('info'), good: token('good'),
      },
      fontFamily: {
        sans: ['"Inter Tight Variable"', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'Consolas', 'monospace'],
      },
    },
  },
};
