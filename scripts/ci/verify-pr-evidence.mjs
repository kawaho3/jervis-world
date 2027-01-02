import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REQUIRED_SECTIONS = [
  {
    name: "Acceptance Evidence",
    regex: /^#{1,6}\s+acceptance\s+evidence\b/im,
  },
  {
    name: "Negative / Before-Fix Proof",
    regex: /^#{1,6}\s+negative\s*\/\s*before-fix\s+proof\b/im,
  },
  {
    name: "Verification Commands & Results",
    regex: /^#{1,6}\s+verification\s+commands\s*&\s*results\b/im,
  },
];

const UNCHECKED_BOX_RE = /^\s*[-*]\s+\[\s\]/m;
const FORBIDDEN_CLOSE_RE =
  /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b\s*:?\s*(?:#\d+[\s,;/]*)*#(?:15|16)\b/i;
const PLACEHOLDER_RE = /^(?:tbd|todo|n\/a|none|placeholder|-|\.)+$/i;

const CONTINUE_ON_ERROR_RE = /\bcontinue-on-error\s*:\s*true\b/i;
const TODO_FIXME_RE = /\b(?:TODO|FIXME)\b/;
const SPOOFABLE_HEADER_RE =
  /\bx-(?:actor-(?:roles|permissions|id)|role|authenticated-tenant)\b/i;
const FNV1A_NAME_RE = /\bfnv[-_]?1a(?:[_-]?\d+)?\b/i;
const FNV1A_DEC_RE = /\b2166136261\b/;
const FNV1A_HEX_RE = /\b0x811c9dc5\b/i;
const MD5_RE = /\bmd5\b/i;
const SKIP_OR_FOCUS_RE =
  /(?:@pytest\.mark\.skip\b|pytest\.skip\s*\(|@unittest\.skip\b|\bpytest\.mark\.xfail\b|\.(?:skip|only)\s*\(|\b(?:fit|fdescribe|xit|xdescribe)\s*\()/;

function extractSectionBody(body, headingRegex) {
  const match = headingRegex.exec(body);
  if (!match) {
    return null;
  }
  const rest = body.slice(match.index + match[0].length);
  const nextHeading = /\r?\n#{1,6}\s+/.exec(rest);
  const section = nextHeading ? rest.slice(0, nextHeading.index) : rest;
  return section.replace(/<!--[\s\S]*?-->/g, "").trim();
}

export function validatePrBody(rawBody) {
  const errors = [];

  if (typeof rawBody !== "string" || rawBody.trim().length === 0) {
    return {
      ok: false,
      errors: ["PR body is empty."],
    };
  }

  for (const section of REQUIRED_SECTIONS) {
    const content = extractSectionBody(rawBody, section.regex);
    if (content === null) {
      errors.push(`Missing required PR section: "${section.name}".`);
      continue;
    }

    if (section.name === "Negative / Before-Fix Proof") {
      if (
        content.length === 0 ||
        PLACEHOLDER_RE.test(content) ||
        content.replace(/\s+/g, "").length < 10
      ) {
        errors.push(
          'Section "Negative / Before-Fix Proof" must include substantive proof.',
        );
      }
    }
  }

  if (UNCHECKED_BOX_RE.test(rawBody)) {
    errors.push("PR body contains unchecked checklist items (- [ ]).");
  }

  if (FORBIDDEN_CLOSE_RE.test(rawBody)) {
    errors.push(
      "PR body must use 'Part of #15' or 'Part of #16', not Closes/Fixes/Resolves #15/#16.",
    );
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

export function validateDiff(rawDiff) {
  const errors = [];

  if (typeof rawDiff !== "string") {
    return {
      ok: false,
      errors: ["Diff input must be a string."],
    };
  }

  const lines = rawDiff.split(/\r?\n/);
  let currentFile = "";

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];

    if (line.startsWith("diff --git ")) {
      const match = /^diff --git a\/.+ b\/(.+)$/.exec(line);
      currentFile = match ? match[1].trim() : "";
      continue;
    }

    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim();
      continue;
    }

    if (line === "+++ /dev/null") {
      currentFile = "";
      continue;
    }

    if (!line.startsWith("+") || line.startsWith("+++ ")) {
      continue;
    }

    const added = line.slice(1);
    const isWorkflow = currentFile.startsWith(".github/workflows/");
    const isSrc = currentFile.startsWith("src/");
    const isFrontendSrc = currentFile.startsWith("frontend/src/");
    const isDoc =
      currentFile.startsWith("docs/") || currentFile.endsWith(".md");
    const isSelfVerifier =
      currentFile === "scripts/ci/verify-pr-evidence.mjs" ||
      currentFile === "scripts/ci/verify-pr-evidence.test.mjs";
    const fileLabel = currentFile || "<unknown>";

    if (isWorkflow && CONTINUE_ON_ERROR_RE.test(added)) {
      errors.push(
        `Forbidden 'continue-on-error: true' added in workflow ${fileLabel}.`,
      );
    }

    if ((isSrc || isFrontendSrc) && TODO_FIXME_RE.test(added)) {
      errors.push(`Unresolved TODO/FIXME marker added in ${fileLabel}.`);
    }

    if ((isSrc || isFrontendSrc) && SPOOFABLE_HEADER_RE.test(added)) {
      errors.push(
        `Forbidden spoofable raw header reference added in ${fileLabel}.`,
      );
    }

    if (
      isSrc &&
      (FNV1A_NAME_RE.test(added) ||
        FNV1A_DEC_RE.test(added) ||
        FNV1A_HEX_RE.test(added))
    ) {
      errors.push(`Forbidden FNV-1a hash reference added in ${fileLabel}.`);
    }

    if (isSrc && MD5_RE.test(added)) {
      errors.push(`Forbidden MD5 hash reference added in ${fileLabel}.`);
    }

    if (!isDoc && !isSelfVerifier && SKIP_OR_FOCUS_RE.test(added)) {
      errors.push(`Forbidden skipped or focused test added in ${fileLabel}.`);
    }
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

export function validateTestReport(rawReport) {
  const errors = [];
  let report = rawReport;

  if (typeof rawReport === "string") {
    try {
      report = JSON.parse(rawReport);
    } catch (err) {
      return {
        ok: false,
        errors: [`Test report is not valid JSON: ${err.message}`],
      };
    }
  }

  if (!report || typeof report !== "object" || Array.isArray(report)) {
    return {
      ok: false,
      errors: ["Test report must be a JSON object."],
    };
  }

  if (report.success !== true) {
    errors.push("Test report 'success' must be true.");
  }

  if (report.exit_code !== 0) {
    errors.push("Test report 'exit_code' must be 0.");
  }

  if (!Number.isInteger(report.total) || report.total <= 0) {
    errors.push("Test report 'total' must be a positive integer (no empty run).");
  }

  if (!Number.isInteger(report.passed) || report.passed <= 0) {
    errors.push("Test report 'passed' must be a positive integer.");
  }

  if (!Number.isInteger(report.failed) || report.failed !== 0) {
    errors.push("Test report 'failed' must be 0.");
  }

  if (!Number.isInteger(report.skipped) || report.skipped !== 0) {
    errors.push("Test report 'skipped' must be 0.");
  }

  if (
    Number.isInteger(report.total) &&
    Number.isInteger(report.passed) &&
    report.passed !== report.total
  ) {
    errors.push("Test report 'passed' must equal 'total'.");
  }

  if (Array.isArray(report.tests)) {
    if (report.tests.length === 0) {
      errors.push("Test report 'tests' array must not be empty.");
    }
    for (const testCase of report.tests) {
      const status = String(
        testCase?.outcome ?? testCase?.status ?? "",
      ).toLowerCase();
      if (
        status === "failed" ||
        status === "error" ||
        status === "skipped" ||
        status === "xfailed" ||
        status === "xpassed"
      ) {
        errors.push(
          `Test report contains disallowed test status '${status}' (${testCase?.nodeid ?? "unknown"}).`,
        );
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--pr-body" || token === "--diff" || token === "--test-report") {
      const value = argv[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error(`Missing file path value for ${token}.`);
      }
      args[token.slice(2)] = value;
      i += 1;
    } else {
      throw new Error(`Unknown CLI argument: ${token}`);
    }
  }
  return args;
}

function runCli() {
  const allErrors = [];
  let args;

  try {
    args = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  }

  const hasInput =
    Boolean(args["pr-body"]) ||
    Boolean(args.diff) ||
    Boolean(args["test-report"]);

  if (!hasInput) {
    console.error(
      "ERROR: Provide at least one of --pr-body, --diff, or --test-report.",
    );
    process.exit(1);
  }

  if (args["pr-body"]) {
    try {
      const body = fs.readFileSync(args["pr-body"], "utf8");
      const result = validatePrBody(body);
      allErrors.push(...result.errors);
    } catch (err) {
      allErrors.push(`Failed to read --pr-body file: ${err.message}`);
    }
  }

  if (args.diff) {
    try {
      const diff = fs.readFileSync(args.diff, "utf8");
      const result = validateDiff(diff);
      allErrors.push(...result.errors);
    } catch (err) {
      allErrors.push(`Failed to read --diff file: ${err.message}`);
    }
  }

  if (args["test-report"]) {
    try {
      const raw = fs.readFileSync(args["test-report"], "utf8");
      const result = validateTestReport(raw);
      allErrors.push(...result.errors);
    } catch (err) {
      allErrors.push(`Failed to read --test-report file: ${err.message}`);
    }
  }

  if (allErrors.length > 0) {
    for (const error of allErrors) {
      console.error(`FAIL: ${error}`);
    }
    process.exit(1);
  }

  console.log("PASS: All PR evidence checks succeeded.");
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  runCli();
}
