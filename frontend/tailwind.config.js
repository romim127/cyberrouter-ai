/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        carbon: {
          100: "#f4f6f3",
          200: "#e2e6e2",
          300: "#c9cfcb",
          400: "#a8b1ab",
          500: "#818d85",
          600: "#606b64",
          700: "#3c4740",
          800: "#2a332e",
          900: "#171e1a",
          950: "#0b0c0c",
        },
        matrix: {
          200: "#c4ffcd",
          300: "#9dffb4",
          400: "#73ff94",
          500: "#65f58a",
          600: "#3abb5d",
          700: "#258946",
          950: "#102517",
        },
      },
      fontFamily: {
        mono: ["JetBrains Mono", "Fira Code", "monospace"],
      },
    },
  },
  plugins: [],
};