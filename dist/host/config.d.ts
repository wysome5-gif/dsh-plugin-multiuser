import type { MultiuserPluginConfig, ResolvedMultiuserConfig } from '../shared/types.js';
export declare const DEFAULT_PUBLIC_PATHS: readonly string[];
export declare function resolveConfig(input?: MultiuserPluginConfig, env?: NodeJS.ProcessEnv): ResolvedMultiuserConfig;
