/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./src/**/*.{js,jsx,ts,tsx}"],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: "#0a0e1a",
          card: "#0f1629",
          border: "#1e2d4a",
          accent: "#00d4ff",
          green: "#00ff88",
          red: "#ff3366",
          yellow: "#ffcc00",
          purple: "#7c3aed",
          glow: "rgba(0,212,255,0.15)",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Fira Code", "monospace"],
      },
      backgroundImage: {
        "grid-pattern":
          "linear-gradient(rgba(0,212,255,0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0,212,255,0.03) 1px, transparent 1px)",
        "cyber-gradient":
          "linear-gradient(135deg, #0a0e1a 0%, #0d1833 50%, #0a0e1a 100%)",
      },
      backgroundSize: {
        "grid-size": "40px 40px",
      },
      boxShadow: {
        "cyber-glow": "0 0 20px rgba(0,212,255,0.2), 0 0 60px rgba(0,212,255,0.05)",
        "green-glow": "0 0 20px rgba(0,255,136,0.2)",
        "red-glow": "0 0 20px rgba(255,51,102,0.2)",
      },
      animation: {
        "pulse-slow": "pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite",
        "slide-in": "slideIn 0.3s ease-out",
        "fade-in": "fadeIn 0.4s ease-out",
      },
      keyframes: {
        slideIn: {
          "0%": { transform: "translateY(-10px)", opacity: "0" },
          "100%": { transform: "translateY(0)", opacity: "1" },
        },
        fadeIn: {
          "0%": { opacity: "0" },
          "100%": { opacity: "1" },
        },
      },
    },
  },
  plugins: [],
};
