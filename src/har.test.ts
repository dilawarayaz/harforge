import { describe, expect, it } from "vitest";
import { countSecrets, fmtBytes, markdownReport, normalize, parseHar, sampleHar, sanitize, summarize } from "./har";

describe("parseHar", () => {
  it("rejects non-JSON", () => expect(() => parseHar("nope")).toThrow(/not valid JSON/));
  it("rejects JSON that is not HAR", () => expect(() => parseHar("{}")).toThrow(/does not look like a HAR/));
  it("accepts a sample HAR", () => expect(parseHar(JSON.stringify(sampleHar())).log.entries).toHaveLength(10));
});

describe("analyze", () => {
  const har = sampleHar(); const entries = normalize(har); const s = summarize(entries, har);
  it("counts requests and errors", () => { expect(s.count).toBe(10); expect(s.errors).toBe(2); });
  it("finds slowest and largest", () => {
    expect(s.slowest.path).toContain("/v1/checkout");
    expect(s.largest.path).toContain("hero.webp");
  });
  it("groups by host and status", () => {
    expect(s.byHost[0][1]).toBeGreaterThanOrEqual(3);
    expect(s.byStatus).toContainEqual(["5xx", 1]);
  });
  it("detects secrets", () => expect(countSecrets(har)).toBeGreaterThan(3));
  it("renders a markdown report without query secrets", () => {
    const md = markdownReport(entries, s);
    expect(md).toContain("Slowest requests");
    expect(md).not.toContain("demo-secret");
  });
});

describe("sanitize", () => {
  it("strips cookies, auth headers, query tokens and bodies", () => {
    const clean = sanitize(sampleHar());
    const text = JSON.stringify(clean);
    expect(text).not.toContain("demo-token-123");
    expect(text).not.toContain("demo-session-id");
    expect(text).not.toContain("demo-secret");
    expect(text).toContain("[REDACTED by HARForge]");
    expect(countSecrets(clean)).toBeGreaterThan(0); // headers remain, values redacted
    for (const e of clean.log.entries) {
      expect(e.request.cookies).toEqual([]);
      expect(e.response.content?.text).toBeUndefined();
    }
  });
  it("does not mutate the original", () => {
    const har = sampleHar(); sanitize(har);
    expect(JSON.stringify(har)).toContain("demo-token-123");
  });
});

describe("fmtBytes", () => {
  it("formats sizes", () => { expect(fmtBytes(512)).toBe("512 B"); expect(fmtBytes(2048)).toBe("2.0 KB"); });
});
