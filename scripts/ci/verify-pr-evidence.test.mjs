import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  validateDiff,
  validatePrBody,
  validateTestReport,
} from "./verify-pr-evidence.mjs";

const VALID_PR_BODY = `## Summary
Add Phase 0 engineering standards and verification gate.

Part of #15
Part of #16

## Acceptance Evidence
| Criterion | Status | Evidence |
| --- | --- | --- |
| Policy checks | Verified | Passed locally |

## Negative / Before-Fix Proof
Verified that spoofable headers and empty reports are rejected with exit code 1 before this guard allows merge.

## Verification Commands & Results
\`\`\`text
node --test scripts/ci/verify-pr-evidence.test.mjs -> pass
\`\`\`

## Checklist
- [x] All sections completed
- [x] Zero unchecked items
`;

describe("validatePrBody", () => {
  it("accepts a complete PR body using Part of #15/#16", () => {
    const result = validatePrBody(VALID_PR_BODY);
    assert.equal(result.ok, true);
    assert.deepEqual(result.errors, []);
  });

  it("rejects empty or whitespace-only PR bodies", () => {
    assert.equal(validatePrBody("").ok, false);
    assert.equal(validatePrBody("   \n\t  ").ok, false);
  });

  it("rejects missing required sections", () => {
    const missing = "## Summary\nPart of #15\n## Acceptance Evidence\nok\n";
    const result = validatePrBody(missing);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes("Negative / Before-Fix Proof")));
    assert.ok(
      result.errors.some((e) => e.includes("Verification Commands & Results")),
    );
  });

  it("rejects unchecked checklist items", () => {
    const body = `${VALID_PR_BODY}\n- [ ] Incomplete item\n`;
    const result = validatePrBody(body);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes("unchecked")));
  });

  it("rejects Closes/Fixes/Resolves #15 or #16", () => {
    for (const phrase of [
      "Closes #15",
      "Fixes #16",
      "Resolves #15",
      "Close: #16",
      "Closes #12, #15",
    ]) {
      const body = VALID_PR_BODY.replace("Part of #15", phrase);
      const result = validatePrBody(body);
      assert.equal(result.ok, false, `Expected failure for: ${phrase}`);
    }
  });

  it("allows Closes for unrelated issue numbers", () => {
    const body = `${VALID_PR_BODY}\nCloses #99\n`;
    const result = validatePrBody(body);
    assert.equal(result.ok, true);
  });

  it("rejects empty or placeholder Negative / Before-Fix Proof", () => {
    const placeholder = VALID_PR_BODY.replace(
      "Verified that spoofable headers and empty reports are rejected with exit code 1 before this guard allows merge.",
      "TBD",
    );
    const result = validatePrBody(placeholder);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes("Negative / Before-Fix Proof")));
  });
});

describe("validateDiff", () => {
  it("accepts a clean diff", () => {
    const diff = [
      "diff --git a/src/app.py b/src/app.py",
      "+++ b/src/app.py",
      "+def compute_digest(data: bytes) -> str:",
      "+    return hashlib.sha256(data).hexdigest()",
    ].join("\n");
    const result = validateDiff(diff);
    assert.equal(result.ok, true);
    assert.deepEqual(result.errors, []);
  });

  it("rejects continue-on-error: true in workflow files", () => {
    const diff = [
      "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
      "+++ b/.github/workflows/ci.yml",
      "+      continue-on-error: true",
    ].join("\n");
    const result = validateDiff(diff);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes("continue-on-error")));
  });

  it("rejects unresolved TODO and FIXME in src/ and frontend/src/", () => {
    for (const file of ["src/core.py", "frontend/src/App.tsx"]) {
      const diff = [
        `diff --git a/${file} b/${file}`,
        `+++ b/${file}`,
        "+// TODO: clean this up",
      ].join("\n");
      const result = validateDiff(diff);
      assert.equal(result.ok, false, `Expected TODO failure in ${file}`);
    }
    const fixmeDiff = [
      "diff --git a/src/core.py b/src/core.py",
      "+++ b/src/core.py",
      "+# FIXME: broken edge case",
    ].join("\n");
    assert.equal(validateDiff(fixmeDiff).ok, false);
  });

  it("rejects spoofable raw headers in non-doc added lines", () => {
    const headers = [
      "x-actor-roles",
      "x-actor-permissions",
      "x-actor-id",
      "x-role",
      "x-authenticated-tenant",
    ];
    for (const header of headers) {
      const diff = [
        "diff --git a/src/auth.py b/src/auth.py",
        "+++ b/src/auth.py",
        `+role = request.headers.get("${header}")`,
      ].join("\n");
      const result = validateDiff(diff);
      assert.equal(result.ok, false, `Expected header failure for ${header}`);
    }
  });

  it("rejects FNV-1a names, constants, and MD5 in src/", () => {
    const samples = [
      "+def fnv1a_32(data):",
      "+offset = 2166136261",
      "+offset = 0x811c9dc5",
      "+digest = hashlib.md5(data)",
    ];
    for (const line of samples) {
      const diff = [
        "diff --git a/src/hash.py b/src/hash.py",
        "+++ b/src/hash.py",
        line,
      ].join("\n");
      const result = validateDiff(diff);
      assert.equal(result.ok, false, `Expected hash failure for ${line}`);
    }
  });

  it("rejects skipped or focused tests", () => {
    const samples = [
      ["tests/test_a.py", "+@pytest.mark.skip(reason='later')"],
      ["tests/test_a.py", "+pytest.skip('later')"],
      ["tests/test_a.py", "+@pytest.mark.xfail"],
      ["frontend/src/a.test.ts", "+it.only('focused', () => {})"],
      ["frontend/src/a.test.ts", "+describe.skip('skipped', () => {})"],
      ["frontend/src/a.test.ts", "+fit('focused', () => {})"],
    ];
    for (const [file, line] of samples) {
      const diff = [
        `diff --git a/${file} b/${file}`,
        `+++ b/${file}`,
        line,
      ].join("\n");
      const result = validateDiff(diff);
      assert.equal(result.ok, false, `Expected skip/focus failure for ${line}`);
    }
  });

  it("allows documenting policy strings inside docs/ markdown files", () => {
    const diff = [
      "diff --git a/docs/engineering/incidents.md b/docs/engineering/incidents.md",
      "+++ b/docs/engineering/incidents.md",
      "+- Disallowed header: x-actor-roles",
    ].join("\n");
    const result = validateDiff(diff);
    assert.equal(result.ok, true);
  });
});

describe("validateTestReport", () => {
  const validReport = {
    success: true,
    exit_code: 0,
    total: 2,
    passed: 2,
    failed: 0,
    skipped: 0,
    duration_seconds: 0.42,
    tests: [
      { nodeid: "tests/test_a.py::test_one", outcome: "passed", duration: 0.2 },
      { nodeid: "tests/test_a.py::test_two", outcome: "passed", duration: 0.22 },
    ],
  };

  it("accepts a passing report with zero failures and zero skips", () => {
    assert.equal(validateTestReport(validReport).ok, true);
    assert.equal(validateTestReport(JSON.stringify(validReport)).ok, true);
  });

  it("rejects invalid JSON and non-object inputs", () => {
    assert.equal(validateTestReport("{not-json").ok, false);
    assert.equal(validateTestReport([]).ok, false);
    assert.equal(validateTestReport(null).ok, false);
  });

  it("rejects empty test runs", () => {
    const empty = { ...validReport, total: 0, passed: 0, tests: [] };
    assert.equal(validateTestReport(empty).ok, false);
  });

  it("rejects failing reports", () => {
    const failed = { ...validReport, success: false, exit_code: 1, failed: 1, passed: 1 };
    assert.equal(validateTestReport(failed).ok, false);
  });

  it("rejects skipped tests", () => {
    const skipped = { ...validReport, skipped: 1, passed: 1 };
    assert.equal(validateTestReport(skipped).ok, false);
  });

  it("rejects disallowed outcomes inside tests array", () => {
    const badEntry = {
      ...validReport,
      tests: [{ nodeid: "tests/test_a.py::test_one", outcome: "skipped" }],
    };
    assert.equal(validateTestReport(badEntry).ok, false);
  });
});
