import { describe, expect, it } from "vitest";
import {
  extractTemplateVariables,
  templateVariablesOf,
} from "../src/lib/templateVars";

describe("extractTemplateVariables", () => {
  it("extracts names in first-appearance order, deduplicated", () => {
    expect(
      extractTemplateVariables(
        "Build {{build}} in {{environment}} again {{build}}",
      ),
    ).toEqual(["build", "environment"]);
  });

  it("tolerates whitespace inside placeholders", () => {
    expect(
      extractTemplateVariables("{{ title }} and {{\tseverity\n}}"),
    ).toEqual(["title", "severity"]);
  });

  it("ignores malformed placeholders", () => {
    expect(extractTemplateVariables("{{}} {{ }} {{my-var}} {{ok}}")).toEqual([
      "ok",
    ]);
  });

  it("returns [] for text without variables", () => {
    expect(extractTemplateVariables("plain body, no placeholders")).toEqual([]);
  });
});

describe("templateVariablesOf (edit recomputation)", () => {
  it("recomputes from the edited body, dropping removed variables", () => {
    // Regression: the editor previously sent the stale declared list, so
    // a body edit that removed {{severity}} still declared it (and a new
    // variable went undeclared) — both fail server validation.
    const draft = { body: "Build {{build}} is live." };
    expect(templateVariablesOf(draft)).toEqual(["build"]);
  });

  it("includes subject variables before body variables", () => {
    const draft = {
      subject: "[{{severity}}] {{title}}",
      body: "{{title}} — {{body}} ({{severity}})",
    };
    expect(templateVariablesOf(draft)).toEqual(["severity", "title", "body"]);
  });

  it("handles a draft without a subject", () => {
    expect(templateVariablesOf({ body: "{{accepted}} accepted" })).toEqual([
      "accepted",
    ]);
  });
});
