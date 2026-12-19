/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: 'jsdom',
  testEnvironmentOptions: { url: 'http://localhost:3000' },
  setupFiles: ['./jest.setup.js'],
  coverageThreshold: {
    global: { branches: 80, lines: 90 },
  },
};
