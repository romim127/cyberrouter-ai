/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        cyber: {
          900: "#0b0f17",
          800: "#1a202c",
          700: "#2d3748",
          500: "#00d4ff",
          400: "#67e8f9",
          300: "#a5f3fc",
        },
      },
      fontFamily: {
        mono: ["JetBrains Mono", "Fira Code", "monospace"],
      },
    },
  },
  plugins: [],
};