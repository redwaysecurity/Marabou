/* Public library surface. The CLI is a thin wrapper over these. */
export * from './core/index.js';
export { runInventory, type InventoryOptions } from './inventory/index.js';
export {
  parseLockfile,
  detectLockfileType,
  type LockfileParser,
  type LockfileType,
} from './inventory/lockfile/index.js';
export {
  OsvClient,
  type OsvHttpClient,
  type PackageCoordinate,
} from './inventory/osv/client.js';
export {
  runReachability,
  type ReachabilityOptions,
  type ReachabilityReport,
  type ReachabilityFindingFull,
  type VulnerableFunctionSpec,
} from './reachability/index.js';
