/** @type {import('tailwindcss').Config} */
const tokenColor = (name) => `rgb(var(--kairos-${name}) / <alpha-value>)`;
const solidPalette = (name) => Object.fromEntries(
  [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950]
    .map((shade) => [shade, tokenColor(name)]),
);

export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Fira Code', 'monospace'],
        mono: ['Fira Code', 'monospace'],
      },
      boxShadow: {
        panel: 'none',
        sm: 'none',
        md: 'none',
        lg: 'none',
        xl: 'none',
        '2xl': 'none',
      },
      colors: {
        terminal: {
          background: tokenColor('background'),
          panel: tokenColor('panel'),
          border: tokenColor('border'),
          primary: tokenColor('primary'),
          green: tokenColor('green'),
          blue: tokenColor('blue'),
          muted: tokenColor('muted'),
          yellow: tokenColor('yellow'),
          orange: tokenColor('orange'),
          red: tokenColor('red'),
          unknown: tokenColor('unknown'),
        },
        slate: {
          50: tokenColor('text'),
          100: tokenColor('text'),
          200: tokenColor('text'),
          300: tokenColor('muted'),
          400: tokenColor('muted'),
          500: tokenColor('muted'),
          600: tokenColor('border'),
          700: tokenColor('border-strong'),
          800: tokenColor('border'),
          900: tokenColor('panel'),
          950: tokenColor('background'),
        },
        cyan: solidPalette('primary'),
        sky: solidPalette('primary'),
        emerald: solidPalette('green'),
        amber: solidPalette('yellow'),
        orange: solidPalette('orange'),
        rose: solidPalette('red'),
      },
    },
  },
  plugins: [],
};
