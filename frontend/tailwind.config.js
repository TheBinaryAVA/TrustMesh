/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        canvas: "var(--tm-canvas)",
        surface: "var(--tm-surface)",
        "surface-elevated": "var(--tm-surface-elevated)",
        "surface-subtle": "var(--tm-surface-subtle)",
        ink: {
          DEFAULT: "var(--tm-ink)",
          secondary: "var(--tm-ink-secondary)",
          muted: "var(--tm-ink-muted)",
          subtle: "var(--tm-ink-subtle)",
        },
        line: {
          DEFAULT: "var(--tm-line)",
          strong: "var(--tm-line-strong)",
        },
        brand: {
          DEFAULT: "#2563EB",
          hover: "#1D4ED8",
          soft: "var(--tm-brand-soft)",
          border: "var(--tm-brand-border)",
        },
      },
      boxShadow: {
        xs: "0 1px 2px 0 rgba(16, 24, 40, 0.04)",
        card: "0 1px 3px 0 rgba(16, 24, 40, 0.04), 0 1px 2px -1px rgba(16, 24, 40, 0.03)",
        popover: "0 12px 32px -8px rgba(16, 24, 40, 0.14), 0 4px 8px -4px rgba(16, 24, 40, 0.06)",
      },
    },
  },
  plugins: [],
};
