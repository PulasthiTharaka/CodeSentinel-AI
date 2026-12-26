import { defineConfig } from 'vitest/config';

export default defineConfig({ test: { include: ['tests/rules.emulator.ts'], testTimeout: 20_000 } });
