// The test runner for Jest coverage runs (fuzz-js's jest.md, "Coverage"). They start in /, because
// babel-jest instruments only files below the directory that Jest starts in. This goes back to scratch
// before any input runs, so that the fuzzed code can't overwrite files, and loads Jazzer.js's runner.
process.chdir(process.env.TMPDIR);

module.exports = (globalConfig, config, ...rest) => {
  const runner = require.resolve("@jazzer.js/jest-runner", { paths: [config.rootDir] });
  return require(runner).default(globalConfig, config, ...rest);
};
