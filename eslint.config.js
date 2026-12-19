// ESLint flat config (eslint.org/docs/latest/use/configure/configuration-files).
// Only the Send-from-phone page and its crypto are JavaScript; Kotlin uses
// ktlint (android/.editorconfig) and Go uses golangci-lint (golib/.golangci.yml).
import js from '@eslint/js';
import { defineConfig, globalIgnores } from 'eslint/config';
import globals from 'globals';

export default defineConfig([
  globalIgnores([
    '**/node_modules/',
    'android/',
    'golib/phonesend/phonecrypto.min.js',
  ]),
  {
    files: ['golib/phonesend/page.js'],
    extends: [js.configs.recommended],
    languageOptions: {
      // page.js is ES5 on purpose so older phone browsers can still run it.
      ecmaVersion: 5,
      sourceType: 'script',
      // Syntax stays ES5, but the page feature-checks and then uses newer
      // built-ins (Uint8Array, Intl, fetch). phoneCrypto comes from the
      // crypto bundle loaded just before page.js.
      globals: { ...globals.builtin, ...globals.browser, phoneCrypto: 'readonly' },
    },
    rules: {
      // ES5 has no optional catch binding, so unused catch parameters stay.
      'no-unused-vars': ['error', { caughtErrors: 'none' }],
    },
    linterOptions: { reportUnusedDisableDirectives: 'error' },
  },
  {
    // The crypto bundle's source: modern modules, since esbuild compiles it
    // for the browsers that can run noble (BigInt) and Node runs the tests.
    // The Go tests' Node driver is a modern module too.
    files: ['golib/phonesend/crypto/*.js', 'golib/phonesend/testdata/*.mjs'],
    extends: [js.configs.recommended],
    languageOptions: {
      sourceType: 'module',
      globals: { ...globals.browser, ...globals.node },
    },
    linterOptions: { reportUnusedDisableDirectives: 'error' },
  },
  {
    files: ['eslint.config.js'],
    extends: [js.configs.recommended],
    languageOptions: { globals: { ...globals.node } },
  },
]);
