"use strict";

const byId = (id) => document.getElementById(id);
const form = byId("scan-form");
const start = byId("start");
const stop = byId("stop");
const networkDemo = byId("start-network-demo");
const viewCurrentNetwork = byId("view-current-network");
const laterScan = byId("later-scan");
const earlierScan = byId("earlier-scan");
const compareScans = byId("compare-scans");
let current = null;
let historyID = null;
let displayedScan = null;
let findingEndpoint = "";
let view = "header-review";
let busy = false;
let savedReports = [];
let reportRequest = null;
let completedScans = [];
let comparisonRequest = null;

async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `Request failed (HTTP ${response.status}).`);
  }
  return response;
}

function showError(message) {
  byId("error").textContent = message;
  byId("error").hidden = !message;
}

function showView(next) {
  if (next !== "reports") reportRequest?.abort();
  view = next;
  document.querySelectorAll(".view").forEach((section) => { section.hidden = section.id !== view; });
  document.querySelectorAll("[data-view]").forEach((button) => {
    if (button.dataset.view === view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
}

function table(id, headers, rows, empty) {
  const container = byId(id);
  if (!rows.length) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = empty;
    container.replaceChildren(p);
    return;
  }
  const result = document.createElement("table");
  const header = result.createTHead().insertRow();
  for (const name of headers) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = name;
    header.append(th);
  }
  const body = result.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const value of row) {
      const td = tr.insertCell();
      if (value instanceof Node) td.append(value);
      else td.textContent = value ?? "—";
    }
  }
  container.replaceChildren(result);
}

function renderResult(data) {
  if (displayedScan?.id !== data?.id) findingEndpoint = "";
  displayedScan = data;
  const tcp = data?.tcp || [];
  const dns = data?.dns || [];
  document.querySelectorAll("[data-target]").forEach((p) => { p.textContent = data?.settings.target || ""; });
  table("tcp", ["Host", "Port", "Protocol", "Status", "Latency", "TLS", "Error"], tcp.map((row) => [
    row.host, row.port, row.protocol, row.connected ? "Connected" : "Failed",
    `${row.latency_ms.toFixed(2)} ms`,
    row.tls && [row.tls.version, row.tls.subject, row.tls.issuer, `Expires ${row.tls.expires}`].join(" · "),
    row.error || row.tls_error,
  ]), "No TCP connection results.");
  table("dns", ["Resolver", "Name", "Type", "ID", "Response", "Addresses", "Latency", "Error"], dns.map((row) => [
    row.resolver, row.name, row.type, row.id, row.code, row.addresses.join(", ") || "—",
    `${row.latency_ms.toFixed(2)} ms`, row.error,
  ]), "No UDP DNS results.");
  updateCoverageOptions(data?.endpoints || []);
  renderEndpoints();
  renderFindings();
}

function coverageLabel(endpoint) {
  return endpoint.coverage || (endpoint.kind === "Form" ? "Form only" : "Not recorded");
}

function updateCoverageOptions(endpoints) {
  const select = byId("endpoint-coverage");
  const previous = select.value;
  const labels = [...new Set(endpoints.map(coverageLabel))].sort();
  select.replaceChildren(new Option("All results", ""), ...labels.map((label) => new Option(label)));
  if (labels.includes(previous)) select.value = previous;
}

function findingLink(url, count) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = String(count);
  button.setAttribute("aria-label", `View findings for ${url} (${count})`);
  button.onclick = () => {
    findingEndpoint = url;
    renderFindings();
    showView("findings");
    byId("findings-heading").focus();
  };
  return button;
}

function renderEndpoints() {
  const endpoints = displayedScan?.endpoints || [];
  const counts = new Map();
  for (const finding of displayedScan?.findings || []) {
    counts.set(finding.url, (counts.get(finding.url) ?? 0) + 1);
  }
  const query = byId("endpoint-search").value.trim().toLowerCase();
  const coverage = byId("endpoint-coverage").value;
  const rows = endpoints.filter((endpoint) =>
    endpoint.url.toLowerCase().includes(query) && (!coverage || coverageLabel(endpoint) === coverage)
  ).map((endpoint) => {
    const count = counts.get(endpoint.url) ?? 0;
    const endpointFindings = endpoint.kind === "Page" && count
      ? findingLink(endpoint.url, count)
      : (endpoint.coverage === "Headers analyzed" ? 0 : null);
    return [
      endpoint.url, endpointFindings, endpoint.kind, endpoint.method, endpoint.parameters.join(", ") || "—",
      endpoint.depth, endpoint.status, endpoint.http_protocol, endpoint.http_protocol
        ? `${(endpoint.response_headers_ms ?? 0).toFixed(2)} ms` : null,
      coverageLabel(endpoint), endpoint.content_type, endpoint.error,
    ];
  });
  byId("endpoint-result-count").textContent = `${rows.length} of ${endpoints.length} endpoints`;
  table("endpoint-table", [
    "Endpoint", "Findings", "Kind", "Method", "Parameters", "Depth", "HTTP status", "HTTP version",
    "Time to headers", "Coverage", "Content type", "Error",
  ], rows, endpoints.length ? "No endpoints match these filters." : "No endpoints recorded.");
}

function renderFindings() {
  const findings = (displayedScan?.findings || []).filter((row) => !findingEndpoint || row.url === findingEndpoint);
  byId("finding-filter").hidden = !findingEndpoint;
  byId("finding-endpoint").textContent = findingEndpoint;
  table("finding-table", ["Category", "Severity", "Endpoint", "Observation", "Confidence", "Remediation"], findings.map((row) => [
    row.category, row.severity, row.url, row.evidence, row.confidence, row.remediation,
  ]), "No configuration findings recorded.");
}

byId("endpoint-search").addEventListener("input", renderEndpoints);
byId("endpoint-coverage").addEventListener("change", renderEndpoints);
byId("clear-finding-filter").onclick = () => {
  findingEndpoint = "";
  renderFindings();
  byId("findings-heading").focus();
};

function renderCurrent(data) {
  const previous = current;
  current = data;
  const running = data?.status === "Running";
  const statusText = data?.status || "No scan started.";
  if (byId("status").textContent !== statusText) byId("status").textContent = statusText;
  byId("stage").textContent = data?.error || (running ? data.stage : data?.settings.target || "");
  byId("progress").hidden = !running;
  start.disabled = busy || running;
  stop.disabled = busy || !running;
  if (networkDemo) networkDemo.disabled = busy || running;
  viewCurrentNetwork.hidden = !(data?.tcp?.length || data?.dns?.length);
  for (const [id, field] of Object.entries({tcp: "tcp", dns: "dns", endpoint: "endpoints", finding: "findings"})) {
    byId(`${id}-count`).textContent = data?.[field]?.length || 0;
  }
  byId("http-count").textContent = data?.http_requests == null
    ? "—" : `${data.http_requests} / ${data.settings.max_requests}`;
  if (historyID === null && (previous?.id !== data?.id || previous?.status !== data?.status ||
      previous?.tcp?.length !== data?.tcp?.length || previous?.dns?.length !== data?.dns?.length)) {
    renderResult(data);
  }
}

async function loadHistory() {
  savedReports = await (await request("/api/scans")).json();
  updateComparisonOptions(savedReports);
  renderHistory();
}

async function openReport(id, onLoad) {
  reportRequest?.abort();
  const controller = new AbortController();
  reportRequest = controller;
  showError("");
  try {
    const response = await request(`/api/scans/${id}`, {signal: controller.signal});
    const result = await response.json();
    if (!controller.signal.aborted) onLoad(result);
  } catch (err) {
    if (!controller.signal.aborted) showError(err.message);
  } finally {
    if (reportRequest === controller) reportRequest = null;
  }
}

function showSavedReport(result) {
  historyID = result.id;
  findingEndpoint = "";
  renderResult(result);
  showView("findings");
}

function loadSettings(result) {
  const settings = result.settings;
  byId("target").value = settings.target;
  byId("ports").value = (settings.ports ?? []).join(", ");
  byId("resolver").value = settings.resolver;
  byId("depth").value = settings.depth;
  byId("requests").value = settings.max_requests;
  byId("rate").value = settings.requests_per_second;
  const message = byId("loaded-settings");
  message.textContent = `Settings loaded from ${new Date(result.started).toLocaleString("en-GB")}.`;
  message.hidden = false;
  historyID = null;
  renderResult(current);
  showView("dashboard");
  byId("target").focus();
}

function renderHistory() {
  const target = byId("report-search").value.trim().toLowerCase();
  const status = byId("report-status").value;
  const reports = savedReports.filter((row) =>
    row.target.toLowerCase().includes(target) && (!status || row.status === status)
  );
  byId("report-count").textContent = `${reports.length} of ${savedReports.length} reports`;
  table("history", ["Target", "Started", "Status", "Findings", "Report"], reports.map((row) => {
    const actions = document.createElement("div");
    actions.className = "actions";
    for (const [label, onLoad] of [["View", showSavedReport], ["Management report", openScanManagement], ["Load settings", loadSettings]]) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.onclick = () => openReport(row.id, onLoad);
      actions.append(button);
    }
    for (const type of ["json", "html"]) {
      const link = document.createElement("a");
      link.className = "button";
      link.href = `/api/scans/${row.id}/${type}`;
      link.textContent = type.toUpperCase();
      actions.append(link);
    }
    return [row.target, new Date(row.started).toLocaleString("en-GB"), row.status, row.findings, actions];
  }), savedReports.length ? "No reports match these filters." : "No saved reports.");
}

byId("report-search").addEventListener("input", renderHistory);
byId("report-status").addEventListener("change", renderHistory);

function scanOptions(select, rows) {
  const previous = select.value;
  select.replaceChildren(...rows.map((row) => {
    const time = new Date(row.started).toLocaleString("en-GB");
    return new Option(`${row.target} · ${time}`, row.id);
  }));
  if (rows.some((row) => row.id === previous)) select.value = previous;
  select.disabled = rows.length === 0;
}

function resetComparison() {
  comparisonRequest?.abort();
  comparisonRequest = null;
  compareScans.disabled = !earlierScan.value;
  byId("comparison-summary").textContent = "";
  byId("comparison-downloads").hidden = true;
  const result = byId("comparison-table");
  result.hidden = true;
  result.replaceChildren();
}

function updateEarlierOptions() {
  const later = completedScans.find((row) => row.id === laterScan.value);
  const baselineOptions = completedScans.filter((row) =>
    later && row.target === later.target && row.started < later.started
  );
  scanOptions(earlierScan, baselineOptions);
}

function updateComparisonOptions(reports) {
  const previousLater = laterScan.value;
  const previousEarlier = earlierScan.value;
  completedScans = reports.filter((row) => row.status === "Completed");
  // Report history is newest first, so the last entry for a target is the earliest.
  const firstScanByTarget = new Map(completedScans.map((row) => [row.target, row.started]));
  scanOptions(laterScan, completedScans.filter((row) => row.started > firstScanByTarget.get(row.target)));
  updateEarlierOptions();
  byId("comparison-help").hidden = Boolean(earlierScan.value);
  if (previousLater !== laterScan.value || previousEarlier !== earlierScan.value) resetComparison();
}

laterScan.onchange = () => {
  updateEarlierOptions();
  resetComparison();
};
earlierScan.onchange = resetComparison;

byId("comparison-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!laterScan.value || !earlierScan.value || comparisonRequest) return;
  showError("");
  const controller = new AbortController();
  comparisonRequest = controller;
  compareScans.disabled = true;
  const params = new URLSearchParams({baseline: earlierScan.value});
  const comparisonURL = `/api/scans/${laterScan.value}/compare`;
  try {
    const response = await request(`${comparisonURL}?${params}`, {
      signal: controller.signal,
    });
    const changes = await response.json();
    if (controller.signal.aborted) return;
    const counts = new Map([
      ["Newly observed", 0], ["Still observed", 0], ["No longer observed", 0], ["Insufficient evidence", 0],
    ]);
    const rows = changes.map(({kind, finding}) => {
      counts.set(kind, (counts.get(kind) ?? 0) + 1);
      return [kind, finding.category, finding.severity, finding.url, finding.evidence];
    });
    byId("comparison-summary").textContent = [...counts]
      .map(([kind, count]) => `${count} ${kind.toLowerCase()}`).join(" · ");
    table("comparison-table", ["Change", "Category", "Severity", "Endpoint", "Observation"], rows,
      "Neither scan contained findings.");
    byId("comparison-table").hidden = false;
    byId("comparison-html").href = `${comparisonURL}/html?${params}`;
    byId("comparison-json").href = `${comparisonURL}/json?${params}`;
    byId("comparison-downloads").hidden = false;
  } catch (err) {
    if (!controller.signal.aborted) showError(err.message);
  } finally {
    if (comparisonRequest === controller) {
      comparisonRequest = null;
      compareScans.disabled = !earlierScan.value;
    }
  }
});

document.querySelectorAll("[data-view]").forEach((button) => {
  button.onclick = () => {
    showError("");
    showView(button.dataset.view);
    if (view === "dashboard") {
      historyID = null;
      renderResult(current);
    }
    if (view === "reports") loadHistory().catch((err) => showError(err.message));
  };
});

form.addEventListener("input", () => { byId("loaded-settings").hidden = true; });
byId("demo-settings").addEventListener("click", () => {
  form.reset();
  byId("resolver").value = "127.0.0.1:53535";
  byId("loaded-settings").hidden = true;
  byId("target").focus();
});
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy || current?.status === "Running") return;
  showError("");
  const ports = byId("ports").value.trim();
  const rawPorts = ports ? ports.split(",").map((port) => port.trim()) : [];
  if (rawPorts.some((port) => !/^\d{1,5}$/.test(port))) {
    showError("Enter additional TCP ports as comma-separated numbers.");
    return;
  }
  const settings = {
    target: byId("target").value.trim(), ports: rawPorts.map(Number), resolver: byId("resolver").value.trim(),
    depth: byId("depth").valueAsNumber, max_requests: byId("requests").valueAsNumber,
    requests_per_second: byId("rate").valueAsNumber,
  };
  busy = true;
  renderCurrent(current);
  try {
    const result = await (await request("/api/scans", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(settings),
    })).json();
    historyID = null;
    byId("loaded-settings").hidden = true;
    renderCurrent(result);
  } catch (err) { showError(err.message); }
  finally { busy = false; renderCurrent(current); }
});

stop.onclick = async () => {
  const id = current?.id;
  if (!id) return;
  showError("");
  busy = true;
  renderCurrent(current);
  try {
    await request(`/api/scans/${id}/cancel`, {method: "POST"});
  } catch (err) { showError(err.message); }
  finally { busy = false; renderCurrent(current); }
};

function openNetworkDemo() {
  if (!networkDemo) {
    showError("The bundled network demo is available in the macOS app or with the scanner started in desktop mode.");
    return;
  }
  showError("");
  byId("developer-tools").open = true;
  historyID = null;
  renderResult(current);
  showView("dashboard");
  byId("local-scan-heading").focus();
}

byId("open-network-demo")?.addEventListener("click", openNetworkDemo);
viewCurrentNetwork.onclick = () => {
  historyID = null;
  renderResult(current);
  showView("network");
  byId("network-heading").focus();
};

if (networkDemo) networkDemo.onclick = async () => {
  if (busy || current?.status === "Running") return;
  showError("");
  busy = true;
  renderCurrent(current);
  try {
    const settings = await (await request("/api/demo-settings")).json();
    byId("target").value = settings.target;
    byId("resolver").value = settings.resolver;
    byId("ports").value = "";
    byId("depth").value = 2;
    byId("requests").value = 20;
    byId("rate").value = 4;
  } catch (err) {
    showError(err.message);
    return;
  } finally {
    busy = false;
    renderCurrent(current);
  }
  form.requestSubmit();
};

async function poll() {
  try {
    if (!busy) {
      const before = current;
      const result = await (await request("/api/current")).json();
      if (!busy && current === before) {
        const finished = before?.status === "Running" && result?.status !== "Running";
        renderCurrent(result);
        if (finished && view === "reports") await loadHistory();
      }
    }
  } catch (err) { showError(err.message); }
  finally { setTimeout(poll, 750); }
}

const reviewForm = byId("header-review-form");
const reviewSubmit = byId("review-submit");
const reviewFetch = byId("review-fetch");
const websiteCheckForm = byId("website-check-form");
const reviewBrowserCapture = byId("review-browser-capture");
const reviewFetched = byId("review-fetched");
const reviewHeaderPreview = byId("review-header-preview");
const reviewSummary = byId("review-summary");
const reviewFindings = byId("review-findings");
const reviewURL = byId("review-url");
const reviewPeriod = byId("review-period");
const reviewHeaders = byId("review-headers");
const reviewStatus = byId("review-status");
const reviewStatusNote = byId("review-status-note");
let reviewRequest = null;
const reviewDownloads = byId("review-downloads");
const reviewDetails = byId("review-details");
let reviewResult = null;
let recentWebsiteReview = null;
function resetReviewResult() {
  reviewResult = null;
  reviewFindings.hidden = true;
  byId("review-coverage").hidden = true;
  reviewDownloads.hidden = true;
  reviewDetails.hidden = true;
  reviewDetails.open = false;
  reviewFetched.hidden = true;
  reviewFetched.open = false;
  reviewHeaderPreview.textContent = "";
  byId("review-advisories").hidden = true;
  byId("review-advisories").replaceChildren();
}

const advisoryExampleSites = [
  {
    site: "OWASP Juice Shop demo",
    url: "https://juice-shop.herokuapp.com/",
    product: "MultiJuicer",
    id: "CVE-2026-48518",
    description: "A login CSRF flaw could switch a user into the wrong team session.",
    score: 4.3, severity: "Medium", publisher: "GitHub",
  },
  {
    site: "Moodle Mount Orange demo",
    url: "https://school.moodledemo.net/",
    product: "Moodle",
    id: "CVE-2025-3638",
    description: "A Moodle accessibility analysis action lacked CSRF protection.",
    score: 8.8, severity: "High", publisher: "CISA-ADP",
  },
  {
    site: "WordPress.org",
    url: "https://wordpress.org/",
    product: "WordPress",
    id: "CVE-2024-31210",
    description: "The plugin installer could accept a file type it should reject.",
    score: 7.7, severity: "High", publisher: "GitHub",
  },
  {
    site: "Jenkins",
    url: "https://www.jenkins.io/",
    product: "Jenkins",
    id: "CVE-2024-23897",
    description: "A command-line parser could disclose files from the Jenkins controller.",
    score: 9.8, severity: "Critical", publisher: "CISA-ADP",
  },
  {
    site: "GitLab",
    url: "https://about.gitlab.com/",
    product: "GitLab CE/EE",
    id: "CVE-2024-0402",
    description: "A path traversal flaw could write files outside the intended directory.",
    score: 9.9, severity: "Critical", publisher: "GitLab",
  },
  {
    site: "Django",
    url: "https://www.djangoproject.com/",
    product: "Django",
    id: "CVE-2024-53908",
    description: "A JSON field lookup could lead to SQL injection on Oracle.",
    score: 9.8, severity: "Critical", publisher: "CISA-ADP",
  },
  {
    site: "Express",
    url: "https://expressjs.com/",
    product: "Express.js",
    id: "CVE-2024-29041",
    description: "Malformed URLs could allow an open redirect.",
    score: 6.1, severity: "Medium", publisher: "GitHub",
  },
  {
    site: "phpMyAdmin",
    url: "https://www.phpmyadmin.net/",
    product: "phpMyAdmin",
    id: "CVE-2023-25727",
    description: "A file import feature could expose signed-in users to cross-site scripting.",
    score: 5.4, severity: "Medium", publisher: "CISA-ADP",
  },
  {
    site: "curl",
    url: "https://curl.se/",
    product: "curl and libcurl",
    id: "CVE-2023-38545",
    description: "A buffer overflow could occur while negotiating a SOCKS5 proxy connection.",
    score: 8.8, severity: "High", publisher: "CISA-ADP",
  },
  {
    site: "Go",
    url: "https://go.dev/",
    product: "Go net/netip",
    id: "CVE-2024-24790",
    description: "An IP address classifier could misidentify some addresses as public.",
    score: 9.8, severity: "Critical", publisher: "CISA-ADP",
  },
];

const advisoryExamples = {
  status: "examples",
  records: advisoryExampleSites.map(example => ({
    id: example.id,
    description: example.description,
    website: {name: example.site, url: example.url},
    source_url: "https://nvd.nist.gov/vuln/detail/" + example.id,
    cvss_source_url: "https://www.cve.org/CVERecord?id=" + example.id,
    affected_products: [example.product],
    cvss: {score: example.score, severity: example.severity, version: "3.1", publisher: example.publisher},
  })),
};

function advisorySection(lookup) {
  const section = document.createElement("section");
  const heading = document.createElement("h2");
  const examples = lookup.status === "examples";
  heading.textContent = examples ? "Published advisory examples" : "Published security reports";
  section.append(heading);
  const periods = {"month": "Past month", "half-year": "Past six months", "year": "Past year", "all": "All time"};
  if (periods[lookup.period]) section.append(document.createTextNode(periods[lookup.period]));
  const note = document.createElement("p");
  note.textContent = lookup.status === "complete"
    ? `NIST NVD searched for “${lookup.term}” (${lookup.basis.toLowerCase()}). Up to five recent matches are shown. Verify the deployed product and version.`
    : examples ? "Ten published CVE examples. Project links are for the presentation. Each advisory applies to the listed product and versions in the source."
    : lookup.status === "partial" ? "Part of the NIST NVD search was unavailable. Results may be incomplete."
    : lookup.status === "skipped"
      ? "Advisory search requires a public DNS hostname."
      : "NIST NVD lookup was unavailable. Try again later.";
  section.append(note);
  const records = [...(lookup.records ?? [])].sort((a, b) => (b.cvss?.score ?? -1) - (a.cvss?.score ?? -1));
  if (!records.length && lookup.status === "complete") {
    const empty = document.createElement("p");
    empty.textContent = "No published CVE records matched this keyword in NVD.";
    section.append(empty);
  }
  const list = document.createElement("ul");
  list.className = "advisory-list";
  for (const record of records) {
    const row = document.createElement("li");
    const rating = document.createElement("strong");
    rating.textContent = record.cvss
      ? `${record.cvss.severity} · ${record.cvss.score.toFixed(1)} CVSS ${record.cvss.version}`
      : "CVSS not published";
    const source = document.createElement("a");
    source.href = record.source_url;
    source.target = "_blank";
    source.rel = "noopener noreferrer";
    source.textContent = `Source: NIST NVD · ${record.id}`;
    if (record.website) {
      const site = document.createElement("a");
      site.href = record.website.url;
      site.target = "_blank";
      site.rel = "noopener noreferrer";
      site.textContent = record.website.name;
      const label = document.createElement("div");
      label.append(site);
      row.append(label);
    }
    row.append(rating);
    if (record.cvss?.publisher) row.append(document.createTextNode(` · Score by ${record.cvss.publisher}`));
    row.append(document.createTextNode(" — " + record.description + " "), source);
    if (record.cvss_source_url) {
      const scoreSource = document.createElement("a");
      scoreSource.href = record.cvss_source_url;
      scoreSource.target = "_blank";
      scoreSource.rel = "noopener noreferrer";
      scoreSource.textContent = "CVSS source record";
      row.append(document.createTextNode(" · "), scoreSource);
    }
    if (record.affected_products?.length) {
      const products = document.createElement("div");
      products.textContent = "Affected products in the advisory: " + record.affected_products.join(", ");
      row.append(products);
    }
    if (record.published) {
      const date = document.createElement("div");
      date.textContent = "Published: " + record.published;
      row.append(date);
    }
    if (record.known_exploited_since) {
      const known = document.createElement("div");
      known.textContent = "CISA Known Exploited Vulnerabilities catalog: " + record.known_exploited_since + ". The catalog does not identify this website as a victim.";
      row.append(known);
    }
    list.append(row);
  }
  if (records.length) section.append(list);
  if (lookup.incident_status || lookup.incident_references?.length || lookup.incident_references_outside_period) {
    const title = document.createElement("h3");
    title.textContent = "Incident publications";
    const info = document.createElement("p");
    const incidents = lookup.incidents ?? [];
    info.textContent = lookup.incident_status === "not_configured"
      ? "Live incident search requires a Brave Search key."
      : lookup.incident_status === "unavailable" ? "The incident search could not be completed."
      : incidents.length ? "Brave Search returned these headlines on the checked domain or its subdomains. Open the source to verify what happened and who was affected."
      : "No matching incident headlines were returned for this domain and period.";
    section.append(title);
    if (lookup.incident_references?.length) {
      const label = document.createElement("p");
      label.textContent = "Official references included with the app. These describe past incidents reported by the organization.";
      section.append(label);
      for (const reference of lookup.incident_references) {
        const item = document.createElement("p");
        const source = document.createElement("a");
        source.href = reference.source_url;
        source.target = "_blank";
        source.rel = "noopener noreferrer";
        source.textContent = reference.title;
        item.append(source, " · Published: " + reference.published, document.createElement("br"), reference.summary);
        section.append(item);
      }
    } else if (lookup.incident_references_outside_period) {
      const hint = document.createElement("p");
      hint.textContent = "A bundled official reference is outside this period. Choose All time and check again to see it.";
      section.append(hint);
    }
    if (lookup.incident_status) section.append(info);
    for (const incident of incidents) {
      const item = document.createElement("p");
      const source = document.createElement("a");
      source.href = incident.source_url;
      source.target = "_blank";
      source.rel = "noopener noreferrer";
      source.textContent = incident.title;
      item.append(source);
      if (incident.page_date) item.append(" · Indexed page date: " + incident.page_date);
      section.append(item);
    }
  }
  if (lookup.ai_status) {
    const explanation = document.createElement("p");
    explanation.textContent = lookup.ai_explanation ? "AI explanation (draft): " + lookup.ai_explanation
      : lookup.ai_status === "not_configured" ? "Local AI is not configured. Use the source links for details."
      : "Local AI could not explain these publications. The source links are available.";
    section.append(explanation);
  }
  return section;
}

function downloadFile(content, filename, type) {
  const nativeSave = window.webkit?.messageHandlers?.saveReport;
  if (nativeSave) {
    nativeSave.postMessage({filename, content});
    return;
  }
  const file = URL.createObjectURL(new Blob([content], {type}));
  const link = document.createElement("a");
  link.href = file;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(file), 5000);
}

byId("review-download-json").onclick = () => {
  if (reviewResult) downloadFile(JSON.stringify(reviewResult, null, 2) + "\n", "webvuln-website-check.json", "application/json");
};

byId("review-download-html").onclick = () => {
  if (!reviewResult) return;
  const report = document.implementation.createHTMLDocument("WebVuln Scanner · Website Check");
  report.documentElement.lang = "en";
  const charset = report.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  report.head.prepend(charset);
  const heading = report.createElement("h1");
  heading.textContent = report.title;
  const summary = report.createElement("p");
  summary.textContent = reviewSummary.textContent;
  report.body.append(heading, summary, ...[...reviewFindings.children].map((node) => node.cloneNode(true)));
  report.body.insertBefore(byId("review-coverage").cloneNode(true), report.body.children[2] || null);
  if (reviewResult.advisory_lookup) report.body.append(advisorySection(reviewResult.advisory_lookup));
  downloadFile("<!doctype html>\n" + report.documentElement.outerHTML, "webvuln-website-check.html", "text/html;charset=utf-8");
};

function updateStatusNote() {
  const firstLine = reviewHeaders.value.replace(/^[\r\n]+/, "").split("\n", 1)[0];
  const statusLine = /^(?:HTTP\/\S+\s+|:status:\s*)(\d{3})(?:\s|$)/.exec(firstLine);
  const pastedStatus = statusLine ? Number(statusLine[1]) : null;
  const enteredStatus = reviewStatus.valueAsNumber;
  let message = "";
  if (pastedStatus !== null) {
    if (pastedStatus < 200 || pastedStatus >= 300) {
      message = `Found HTTP ${pastedStatus}. Choose a successful 2xx response in Network.`;
    } else if (Number.isFinite(enteredStatus) && enteredStatus !== pastedStatus) {
      message = `The headers show HTTP ${pastedStatus}. Clear the status field or enter ${pastedStatus}.`;
    } else {
      message = `Found HTTP ${pastedStatus} in the pasted headers. You can leave the status field blank.`;
    }
  } else if (reviewHeaders.value.trim() && !Number.isFinite(enteredStatus)) {
    message = "Enter the status shown for this response in Network.";
  }
  if (reviewStatusNote.textContent !== message) reviewStatusNote.textContent = message;
  reviewStatusNote.hidden = !message;
}

byId("review-sample").onclick = () => {
  reviewURL.value = "http://demo.invalid/";
  reviewHeaders.value = "HTTP/1.1 200 OK\nContent-Type: text/html";
  reviewStatus.value = "";
  byId("review-har-response").value = "";
  reviewURL.dispatchEvent(new Event("input", {bubbles: true}));
  reviewSummary.textContent = "Sample headers loaded. Select Review headers to see the example findings.";
  reviewSubmit.focus();
};

function clearWebsiteCheck() {
  reviewRequest?.abort();
  reviewSummary.textContent = "";
  resetReviewResult();
  updateStatusNote();
}

reviewForm.addEventListener("input", clearWebsiteCheck);
reviewURL.addEventListener("input", clearWebsiteCheck);

function showReviewResult(result, summary) {
  reviewSummary.textContent = summary;
  const levels = ["Critical", "High", "Medium", "Low", "Review", "Info"];
  const sorted = [...result.findings].sort((a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity));
  table("review-findings", ["Category", "Severity", "Endpoint", "Observation", "Confidence", "Remediation"], sorted.map((finding) => [
    finding.category, finding.severity, finding.url, finding.evidence, finding.confidence, finding.remediation,
  ]), result.header_error ? "No HTTP response headers were assessed." : "No security header or cookie issues were observed in this response.");
  reviewFindings.hidden = false;
  byId("review-coverage").hidden = false;
  byId("review-coverage").textContent = "Scope: " + (result.scope || "response headers and cookies from one HTTP response. Application behavior, API routes, login and business logic require separate review.");
  if (result.advisory_lookup) {
    byId("review-advisories").replaceChildren(advisorySection(result.advisory_lookup));
    byId("review-advisories").hidden = false;
  }
  reviewResult = result;
  recentWebsiteReview = result;
  byId("recent-website-summary").textContent = summary;
  byId("recent-website-review").hidden = false;
  reviewDownloads.hidden = false;
  reviewDetails.hidden = false;
}

async function runHeaderReview(automatic, demo = false) {
  reviewRequest?.abort();
  const controller = new AbortController();
  reviewRequest = controller;
  reviewSubmit.disabled = true;
  reviewFetch.disabled = true;
  reviewPeriod.disabled = true;
  byId("review-cancel").hidden = false;
  resetReviewResult();
  reviewSummary.textContent = automatic ? "Checking response headers and public sources…" : "Reviewing response headers…";
  showError("");
  const snapshot = demo ? {
    url: "https://demo.example/",
    headers: "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: session=sample; Path=/",
  } : {url: reviewURL.value.trim()};
  const period = reviewPeriod.value;
  if (!automatic && !demo) {
    snapshot.status = reviewStatus.valueAsNumber || 0;
    snapshot.headers = reviewHeaders.value;
  }
  try {
    const endpoint = automatic ? "/api/header-review/fetch" : "/api/header-review";
    const post = (path, body) => request(path, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body), signal: controller.signal,
    }).then(response => response.json());
    const target = automatic ? new URL(snapshot.url) : null;
    const [headers, advisory] = await Promise.allSettled([
      post(endpoint, snapshot),
      target ? post("/api/advisories", {host: target.hostname, period}) : null,
    ]);
    if (controller.signal.aborted) return;
    const lookup = advisory.status === "fulfilled" ? advisory.value : {status: "unavailable", period};
    if (headers.status === "rejected") {
      if (!target) throw headers.reason;
      showReviewResult({
        url: target.origin + target.pathname, mode: "website_headers", findings: [], header_error: headers.reason.message,
        scope: "HTTP response headers could not be assessed.", advisory_lookup: lookup,
      }, headers.reason.message);
      return;
    }
    const {header_preview, ...result} = headers.value;
    if (lookup) result.advisory_lookup = lookup;
    const metrics = automatic ? ` · ${result.protocol} · ${result.elapsed_ms} ms to headers` : "";
    const summary = `${demo ? "Offline demo · " : ""}${result.url} · HTTP ${result.status}${metrics}`;
    if (demo) {
      result.mode = "offline_demo";
      result.scope = "Bundled sample response. No website was contacted.";
      result.advisory_lookup = advisoryExamples;
    }
    if (automatic) {
      result.mode = "website_headers";
      reviewHeaderPreview.textContent = (header_preview || []).join("\n");
      reviewFetched.hidden = !header_preview;
      if (result.status < 200 || result.status >= 300) {
        const next = result.status >= 300 && result.status < 400
          ? "Open the page in your browser and paste its final URL."
          : "For a successful response, try a browser capture.";
        result.header_error = `HTTP ${result.status} is outside header review coverage.`;
        result.scope = "Header assessment requires a successful HTTP response.";
        showReviewResult(result, `${summary}. ${next}`);
        return;
      }
    }
    const count = result.findings.length;
    showReviewResult(result, `${count} ${count === 1 ? "observation" : "observations"} · ${summary}`);
  } catch (err) {
    if (!controller.signal.aborted) reviewSummary.textContent = err.message;
  } finally {
    if (reviewRequest === controller) {
      reviewRequest = null;
      reviewSubmit.disabled = false;
      reviewFetch.disabled = false;
      reviewPeriod.disabled = false;
      byId("review-cancel").hidden = true;
    }
  }
}

byId("review-offline-demo").onclick = () => runHeaderReview(false, true);

function normalizedReviewURL(value, automatic) {
  const raw = value.trim();
  if (!raw || raw.length > 2048 || /\s/.test(raw)) return null;
  const full = /^https?:\/\//i.test(raw);
  const bareIPv6 = /^[a-f\d:.]+$/i.test(raw) && raw.split(":").length >= 3;
  const hostInput = bareIPv6 ? "[" + raw + "]" : raw;
  const local = !full && /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?::\d+)?(?:[/?#]|$)/i.test(hostInput);
  const bracketedIPv6 = /^\[[a-f\d:.]+\](?::\d+)?(?:[/?#]|$)/i.test(hostInput);
  if (!full && (!automatic || (!local && !bracketedIPv6 && !/^[^/:?#@]+\.[^/:?#@]+(?::\d+)?(?:[/?#]|$)/u.test(raw)))) return null;
  try {
    const url = new URL(full ? raw : `${local ? "http" : "https"}://${hostInput}`);
    if (!url.hostname || url.username || url.password || url.href.length > 2048) return null;
    return url.href;
  } catch {
    return null;
  }
}

function startWebsiteCheck(url) {
  reviewURL.value = url;
  reviewURL.dispatchEvent(new Event("input", {bubbles: true}));
  reviewBrowserCapture.open = false;
  runHeaderReview(true);
}

byId("review-cancel").onclick = () => {
  reviewRequest?.abort();
  reviewSummary.textContent = "Check cancelled. Enter a website URL to start another check.";
};

websiteCheckForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const url = normalizedReviewURL(reviewURL.value, true);
  if (url) startWebsiteCheck(url);
  else reviewSummary.textContent = "Enter a website address such as https://example.com.";
});

reviewURL.addEventListener("paste", (event) => {
  if (reviewBrowserCapture.open) return;
  const url = normalizedReviewURL(event.clipboardData?.getData("text") || "", true);
  if (!url) return;
  event.preventDefault();
  startWebsiteCheck(url);
});

reviewForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (normalizedReviewURL(reviewURL.value, false)) runHeaderReview(false);
  else {
    reviewSummary.textContent = "Enter the full HTTP or HTTPS URL for the captured response.";
    reviewURL.focus();
  }
});

renderResult(null);
poll();
const demoView = new URLSearchParams(location.search).get("demo");
if (demoView === "advisories") {
  runHeaderReview(false, true);
} else if (demoView === "network") {
  openNetworkDemo();
}

