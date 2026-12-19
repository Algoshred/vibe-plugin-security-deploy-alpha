/**
 * @vibecontrols/vibe-plugin-security-deploy-alpha
 *
 * Pure-JS smoke-check provider for the `deploy.alpha` lifecycle stage.
 * Registers as a `security.release` provider (per
 * PROVIDER_TYPE_FOR_STAGE) with @vibecontrols/vibe-plugin-security on
 * the host's ServiceRegistry.
 */
import { readFileSync } from "node:fs";
import { ProviderRegistry, TelemetryEmitter, createLifecycleHooks } from "@vibecontrols/plugin-sdk";
import type {
  HostServices,
  ProfileContext,
  VibePlugin,
  VibePluginFactory,
} from "@vibecontrols/plugin-sdk/contract";

import { AlphaSmokeProvider } from "./provider.js";

const PLUGIN_NAME = "security-deploy-alpha";
function readPackageVersion(): string {
  try {
    const pkgPath = new URL("../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, "utf-8")) as {
      version?: unknown;
    };
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      return parsed.version.trim();
    }
  } catch {
    /* fallback below if package.json is unavailable */
  }
  return "0.0.0";
}

const PLUGIN_VERSION = readPackageVersion();

export const createPlugin: VibePluginFactory = (_ctx: ProfileContext): VibePlugin => {
  const provider = new AlphaSmokeProvider();
  const telemetry = new TelemetryEmitter(PLUGIN_NAME, PLUGIN_VERSION);

  const lifecycle = createLifecycleHooks({
    name: PLUGIN_NAME,
    telemetryEventName: "security.deploy-alpha.ready",
    onInit: async (host: HostServices) => {
      await provider.init(host);
      const registry = new ProviderRegistry(host);
      registry.registerProvider("security.release", "alpha-smoke", provider);
      telemetry.emit("security.deploy-alpha.registered", {
        provider: "alpha-smoke",
        toolVersion: provider.toolVersion,
      });
    },
  });

  return {
    name: PLUGIN_NAME,
    version: PLUGIN_VERSION,
    description:
      "Pure-JS smoke checks (TLS, security headers, /healthz auth-challenge) for the deploy.alpha lifecycle stage.",
    tags: ["backend", "provider", "integration"],
    capabilities: {
      storage: "rw",
      audit: true,
      telemetry: true,
    },
    onServerStart: lifecycle.onServerStart,
    onServerStop: lifecycle.onServerStop,
  };
};

export default createPlugin;
export { AlphaSmokeProvider } from "./provider.js";
