// Re-exports the CommonJS loader, so that import and require() share one addon instance.
// `default` forwards no names: every export of the addon is listed here.
export { default, EnvelopeServer, Opened } from "./index.js";
