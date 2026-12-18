import { describe, expect, it } from "vitest";
import { parseSimulationOnly, SIMULATION_ONLY } from "../src/lib/env";

describe("parseSimulationOnly", () => {
  it("enables only for the exact string 'true'", () => {
    expect(parseSimulationOnly("true")).toBe(true);
    expect(parseSimulationOnly("TRUE")).toBe(false);
    expect(parseSimulationOnly("1")).toBe(false);
    expect(parseSimulationOnly("")).toBe(false);
    expect(parseSimulationOnly(undefined)).toBe(false);
  });
});

describe("SIMULATION_ONLY build flag", () => {
  it("is false in the default (normal-app) build/test environment", () => {
    // Tests run without VITE_SIMULATION_ONLY set; the flag must not
    // silently turn on for the normal application build.
    expect(SIMULATION_ONLY).toBe(false);
  });
});
