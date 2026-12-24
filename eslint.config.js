import js from "@eslint/js";

export default [
  { ignores: ["**/*.mjs", "coverage/", "reports/"] },
  js.configs.recommended,
  { rules: { complexity: ["warn", 10] } },
  { files: ["src/**/*.js"], languageOptions: { globals: { URLSearchParams: "readonly", window: "readonly" } } },
  { files: ["**/*.test.js"], languageOptions: { globals: { test: "readonly", expect: "readonly" } } },
];
