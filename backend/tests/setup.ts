// Fixed settings, so a developer's own .env never changes test results.
Object.assign(process.env, {
  AI_PROVIDER: '', ANTHROPIC_API_KEY: '', GEMINI_API_KEY: '', GROQ_API_KEY: '', OPENROUTER_API_KEY: '', AI_TOKEN_BUDGET: '', AI_CHUNK_TOKENS: '', FIREBASE_PROJECT_ID: '', ALLOW_UNAUTHENTICATED: 'true', HOST: '127.0.0.1',
  SCANS_PER_HOUR: '100', K6_RUNNER_ENABLED: 'true', MAX_EXTRACTED_MB: '2', MAX_UPLOAD_MB: '1',
});
