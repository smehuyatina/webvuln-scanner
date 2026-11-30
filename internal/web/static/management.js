"use strict";

const managementDoc = byId("management-document");
const managementStatus = byId("management-status");
const managementGenerate = byId("management-generate");
const managementDownload = byId("management-download");
const managementLevels = ["Critical", "High", "Medium", "Low", "Review", "Info", "Unrated"];
let management = null;
let managementRequest = null;

function managementNode(tag, text, className) {
  const element = document.createElement(tag);
  if (text != null) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function displayReportURL(raw) {
  try {
    const url = new URL(raw);
    return url.origin + url.pathname;
  } catch {
    return "Not recorded";
  }
}

function openScanManagement(result) {
  const endpoints = result.endpoints ?? [];
  const pages = endpoints.filter((row) => row.kind === "Page");
  const analyzed = pages.filter((row) => row.coverage === "Headers analyzed").length;
  const incompleteCoverage = pages.some((row) => !row.coverage);
  const metrics = [
    ["Pages discovered", pages.length],
    ["Pages with headers analyzed", incompleteCoverage ? "Not recorded in full" : analyzed],
    ["Forms identified (not submitted)", endpoints.filter((row) => row.kind === "Form").length],
  ];
  if (Number.isInteger(result.http_requests)) metrics.push(["HTTP requests made", result.http_requests]);
  openManagement({
    source: "Saved local scan",
    target: displayReportURL(result.settings.target),
    status: result.status,
    date: result.started ? new Date(result.started).toLocaleString("en-GB") : "Not recorded",
    scope: "This report summarizes HTTP configuration and any TLS connection observations on the local scan target. It does not verify exploitability or cover the entire application.",
    metrics,
    findings: result.findings ?? [],
    back: "reports",
  });
}

byId("review-management").onclick = () => openWebsiteReport(reviewResult, "header-review");
byId("recent-website-report").onclick = () => openWebsiteReport(recentWebsiteReview, "reports");

function openWebsiteReport(result, back) {
  if (!result) return;
  const publicWebsite = result.mode === "public_website";
  const localLab = !publicWebsite && Array.isArray(result.checks) && Number.isInteger(result.http_requests);
  const automated = publicWebsite || localLab;
  const checks = Array.isArray(result.checks) ? result.checks : [];
  const endpoints = publicWebsite && Array.isArray(result.endpoints) ? result.endpoints : [];
  const metrics = automated
    ? [["HTTP requests made", result.http_requests]]
    : [["HTTP responses reviewed", result.header_error ? 0 : 1]];
  if (publicWebsite) {
    metrics.push(
      ["Pages reviewed", result.pages_reviewed],
      ["Forms identified", endpoints.filter((endpoint) => endpoint.kind === "Form").length],
    );
    if (Number.isInteger(result.configuration_observations)) metrics.push(["Configuration observations", result.configuration_observations], ["Application findings", result.application_findings], ["SQLi/XSS diagnostics", result.diagnostic_status]);
  }
  if (result.protocol) {
    metrics.push(["HTTP protocol", result.protocol]);
  }
  if (Number.isFinite(result.elapsed_ms)) {
    metrics.push([automated ? "Total check time" : "Time to response headers", `${result.elapsed_ms} ms`]);
  }
  const inconclusive = automated && checks.some((check) => check.status === "Inconclusive");
  const limited = automated && checks.some((check) => check.status === "Limited");
  const completion = inconclusive ? "Completed with inconclusive checks" : (limited ? "Completed with limited coverage" : "Completed");
  const responseStatus = result.status ? "HTTP " + result.status : "Response unavailable";
  let scope = "This report covers one captured HTTP response. It does not represent the entire site or establish that any issue can be exploited.";
  if (publicWebsite) {
    scope = `${result.coverage_notice || ""} ${result.scope} Results apply only to the pages and checks listed below. This review does not cover every application vulnerability.`;
  } else if (localLab) {
    scope = `${result.scope} Results apply to this local instance and the checks listed below. They do not cover every Juice Shop vulnerability or describe the public demo.`;
  }
  openManagement({
    source: result.mode === "offline_demo" ? "Offline demo" : publicWebsite ? "Public website check" : (localLab ? "Local Juice Shop check" : (result.mode === "website_headers" || result.protocol ? "Website check" : "Browser capture")),
    target: displayReportURL(result.url),
    status: automated
      ? `${completion} · root HTTP ${result.status}`
      : result.header_error ? responseStatus + " · Headers not assessed" : responseStatus,
    date: result.started ? new Date(result.started).toLocaleString("en-GB") : null,
    scope: result.scope || scope,
    advisoryLookup: result.advisory_lookup,
    checks: automated ? checks : [],
    endpoints,
    metrics,
    findings: result.findings,
    back,
  });
}

function openManagement(input) {
  managementRequest?.abort();
  const grouped = new Map();
  const counts = new Map(managementLevels.map((label) => [label, 0]));
  for (const finding of input.findings) {
    const severity = counts.has(finding.severity) ? finding.severity : "Unrated";
    counts.set(severity, counts.get(severity) + 1);
    const key = JSON.stringify([finding.category, severity]);
    let entry = grouped.get(key);
    if (!entry) {
      entry = {
        category: finding.category, severity, impact: finding.impact,
        recommendation: finding.remediation, count: 0, findings: [],
      };
      grouped.set(key, entry);
    }
    entry.count++;
    entry.findings.push(finding);
  }
  const groups = [...grouped.values()].sort((a, b) =>
    managementLevels.indexOf(a.severity) - managementLevels.indexOf(b.severity)
    || b.count - a.count || a.category.localeCompare(b.category)
  );
  const state = { ...input, total: input.findings.length, groups, counts, draft: null };
  management = state;
  showView("management");
  byId("management-heading").focus();
  managementGenerate.hidden = true;
  managementGenerate.disabled = false;
  managementDownload.disabled = false;
  managementStatus.textContent = "";
  renderManagement(state);
  if (!state.total) return;
  request("/api/management/ai").then((response) => response.json()).then(({configured}) => {
    if (management !== state || view !== "management") return;
    managementGenerate.hidden = !configured;
    if (!configured) managementStatus.textContent = "The report is ready. Connect a local model to add an AI draft.";
  }).catch(() => {
    if (management === state && view === "management") {
      managementStatus.textContent = "The report is ready. Local AI status could not be checked.";
    }
  });
}

function renderManagement(state) {
  const content = [
    managementNode("p", state.source, "management-source"),
    managementNode("p", state.target, "management-target"),
  ];
  const metrics = managementNode("dl", null, "management-metrics");
  const facts = [["Status", state.status], ["Observations", state.total], ...state.metrics];
  if (state.date) facts.splice(1, 0, ["Scan started (local time)", state.date]);
  for (const [label, value] of facts) {
    const tile = managementNode("div");
    tile.append(managementNode("dt", label), managementNode("dd", value));
    metrics.append(tile);
  }
  content.push(metrics, managementNode("p", state.scope, "management-note"));
  if (state.advisoryLookup) content.push(advisorySection(state.advisoryLookup));
  if (state.checks?.length) {
    const coverage = managementNode("section");
    coverage.append(managementNode("h2", "Checks performed"));
    coverage.append(managementNode("p", "Not observed means the test did not demonstrate the issue. Inconclusive means it could not be assessed reliably.", "management-note"));
    const checks = managementNode("ul");
    for (const check of state.checks) {
      const item = managementNode("li");
      item.append(
        managementNode("strong", `${check.name} · ${check.status}`),
        managementNode("p", check.detail),
      );
      checks.append(item);
    }
    coverage.append(checks);
    content.push(coverage);
  }
  if (state.endpoints?.length) {
    const coverage = managementNode("details");
    coverage.open = true;
    coverage.append(managementNode("summary", "Page and form coverage"));
    const endpoints = managementNode("ul");
    for (const endpoint of state.endpoints) {
      const item = managementNode("li");
      const status = endpoint.kind === "Form" ? "Not submitted" : (endpoint.status ? `HTTP ${endpoint.status}` : "No response reviewed");
      item.append(
        managementNode("strong", `${endpoint.method || "GET"} ${displayReportURL(endpoint.url)}`),
        managementNode("p", `${endpoint.kind} · ${status} · ${endpoint.coverage || "Not recorded"}`, "management-note"),
      );
      if (endpoint.error) item.append(managementNode("p", endpoint.error));
      endpoints.append(item);
    }
    coverage.append(endpoints);
    content.push(coverage);
  }
  if (!state.total) {
    content.push(managementNode("p", "No findings were recorded within this scope. This is not a guarantee that the application has no vulnerabilities."));
    managementDoc.replaceChildren(...content);
    return;
  }

  const chart = managementNode("figure", null, "management-chart");
  chart.append(managementNode("figcaption", "Observations by severity"));
  chart.append(managementNode("p", "Each bar shows that severity’s share of the recorded observations.", "management-note"));
  for (const [level, count] of state.counts) {
    if (!count) continue;
    const row = managementNode("div", null, "management-chart-row");
    const bar = managementNode("meter");
    bar.min = 0;
    bar.max = state.total;
    bar.value = count;
    bar.setAttribute("aria-label", `${level}: ${count} of ${state.total} observations`);
    row.append(managementNode("span", level), bar, managementNode("strong", count));
    chart.append(row);
  }
  content.push(chart);
  if (state.draft) {
    const draft = managementNode("section", null, "management-draft");
    draft.append(
      managementNode("h2", "Executive summary · AI draft"),
      managementNode("p", "Review generated text before sharing. Counts and severity come from the scanner.", "management-note"),
      managementNode("p", state.draft.summary),
      managementNode("h3", "Suggested priorities"),
      managementNode("p", state.draft.priorities),
    );
    content.push(draft);
  } else {
    const first = state.groups[0];
    const summary = managementNode("section");
    summary.append(
      managementNode("h2", "Executive summary"),
      managementNode("p", `The scanner recorded ${state.total} ${state.total === 1 ? "observation" : "observations"} across ${state.groups.length} ${state.groups.length === 1 ? "category" : "categories"}.`),
      managementNode("p", `Start with ${first.category}: ${first.recommendation}`),
    );
    content.push(summary);
  }

  const details = managementNode("section");
  details.append(managementNode("h2", "What the observations mean"));
  for (const group of state.groups) {
    const entry = managementNode("section", null, "management-observation");
    entry.append(managementNode("h3", group.category));
    entry.append(managementNode("p", `${group.severity} · ${group.count} ${group.count === 1 ? "observation" : "observations"}`, "management-note"));
    entry.append(managementNode("p", group.impact || "No risk explanation was recorded for this category."));
    entry.append(managementNode("p", "Recommended action: " + group.recommendation));
    const evidence = managementNode("details");
    evidence.open = true;
    evidence.append(managementNode("summary", "Evidence and affected endpoints"));
    for (const finding of group.findings) {
      const item = managementNode("section");
      item.append(
        managementNode("p", "Endpoint: " + displayReportURL(finding.url)),
        managementNode("p", "Evidence: " + (finding.evidence || "Not recorded")),
        managementNode("p", "Confidence: " + (finding.confidence || "Not recorded"), "management-note"),
      );
      evidence.append(item);
    }
    entry.append(evidence);
    entry.append(
      managementNode("h4", "How to verify the fix"),
      managementNode("p", group.category === "Directory Listing"
        ? "Repeat the same read-only check after disabling directory indexing. Confirm that the response no longer displays a file index."
        : "After applying the recommended change, repeat the relevant check on the same endpoint. Compare the new response with the evidence above and confirm that coverage is sufficient."),
    );
    if (state.draft?.risks[group.category]) {
      entry.append(managementNode("p", "AI explanation: " + state.draft.risks[group.category], "management-note"));
    }
    details.append(entry);
  }
  content.push(details);
  managementDoc.replaceChildren(...content);
}

byId("management-back").onclick = () => {
  if (!management) return;
  managementRequest?.abort();
  showView(management.back);
  const target = management.back === "reports" ? "report-search" : "review-management";
  byId(target).focus();
};

managementGenerate.onclick = async () => {
  if (!management) return;
  const state = management;
  const controller = new AbortController();
  managementRequest = controller;
  managementGenerate.disabled = true;
  managementStatus.textContent = "Drafting explanations with the local model…";
  const observations = state.groups.map(({category, count}) => ({category, count}));
  try {
    const response = await request("/api/management/ai", {
      method: "POST", signal: controller.signal,
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(observations),
    });
    const draft = await response.json();
    if (management !== state || controller.signal.aborted) return;
    state.draft = draft;
    renderManagement(state);
    managementStatus.textContent = "Draft ready. Review the wording before sharing.";
  } catch (error) {
    if (management === state && !controller.signal.aborted) managementStatus.textContent = error.message;
  } finally {
    if (managementRequest === controller) {
      managementRequest = null;
      managementGenerate.disabled = false;
    }
  }
};

managementDownload.onclick = async () => {
  const state = management;
  const snapshot = managementDoc.cloneNode(true);
  managementDownload.disabled = true;
  try {
    const response = await request("/static/management.css");
    const css = await response.text();
    if (management !== state || view !== "management") return;
    const report = document.implementation.createHTMLDocument("WebVuln Scanner · Management report");
    report.documentElement.lang = "en";
    report.body.className = "management-export";
    const charset = report.createElement("meta");
    charset.setAttribute("charset", "utf-8");
    const viewport = report.createElement("meta");
    viewport.name = "viewport";
    viewport.content = "width=device-width, initial-scale=1";
    const policy = report.createElement("meta");
    policy.httpEquiv = "Content-Security-Policy";
    policy.content = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";
    const style = report.createElement("style");
    style.textContent = css;
    report.head.prepend(charset);
    report.head.append(viewport, policy, style);
    report.body.append(managementNode("h1", "Management report"), snapshot);
    downloadFile("<!doctype html>\n" + report.documentElement.outerHTML,
      "webvuln-management-report.html", "text/html;charset=utf-8");
  } catch (error) {
    if (management === state && view === "management") managementStatus.textContent = error.message;
  } finally {
    if (management === state) managementDownload.disabled = false;
  }
};
