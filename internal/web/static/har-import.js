"use strict";

{
  const fileInput = document.getElementById("review-har");
  const responseSelect = document.getElementById("review-har-response");
  const status = document.getElementById("review-har-summary");
  const urlInput = document.getElementById("review-url");
  const openPage = document.getElementById("review-open-page");
  const maxBytes = 12 * 1024 * 1024;
  const maxResponses = 1000;
  const maxHeadersBytes = 64 * 1024;
  const monitoredHeaders = new Set([
    "content-type", "content-security-policy", "referrer-policy", "strict-transport-security",
    "x-content-type-options", "set-cookie", "server", "x-powered-by", "x-aspnet-version", "x-runtime",
  ]);
  let responses = [];
  let revision = 0;

  function parseWebURL(raw) {
    if (typeof raw !== "string" || raw.length > 2048) return null;
    try {
      const url = new URL(raw);
      if (["http:", "https:"].includes(url.protocol) && !url.username && !url.password) return url;
    } catch {
      return null;
    }
    return null;
  }

  function cookieAttributes(value) {
    const separator = value.indexOf(";");
    const pair = separator === -1 ? value : value.slice(0, separator);
    const equals = pair.indexOf("=");
    if (equals < 1) return "";
    const name = pair.slice(0, equals).trim();
    const attributes = separator === -1 ? "" : value.slice(separator);
    return name + "=redacted" + attributes;
  }

  function importedResponse(entry) {
    const url = parseWebURL(entry?.request?.url);
    const response = entry?.response;
    if (!url || !Number.isInteger(response?.status) || response.status < 200 || response.status >= 300 ||
        !Array.isArray(response.headers)) return null;
    url.search = "";
    url.hash = "";
    const lines = [];
    for (const field of response.headers) {
      if (typeof field?.name !== "string" || typeof field.value !== "string" || /[\r\n\u0000]/.test(field.value)) continue;
      const name = field.name.toLowerCase();
      if (monitoredHeaders.has(name)) {
        const value = name === "set-cookie" ? cookieAttributes(field.value) : field.value.trim();
        if (value) lines.push(name + ": " + value);
      }
    }
    const headers = lines.join("\n");
    if (!headers || new TextEncoder().encode(headers).length > maxHeadersBytes) return null;
    return {url: url.href, status: response.status, headers};
  }

  function resetOptions() {
    responses = [];
    responseSelect.replaceChildren(new Option("Choose a response", ""));
    responseSelect.disabled = true;
  }

  fileInput.addEventListener("change", async () => {
    const version = ++revision;
    resetOptions();
    status.textContent = "";
    const file = fileInput.files[0];
    if (!file) return;
    if (file.size > maxBytes) {
      status.textContent = "Choose a HAR file of 12 MiB or less.";
      return;
    }
    status.textContent = "Reading HAR…";
    try {
      const entries = JSON.parse(await file.text()).log?.entries;
      if (version !== revision) return;
      if (!Array.isArray(entries)) throw new Error("Missing HAR entries");
      for (const entry of entries) {
        const snapshot = importedResponse(entry);
        if (snapshot) responses.push(snapshot);
        if (responses.length === maxResponses) break;
      }
      for (const [index, response] of responses.entries()) {
        responseSelect.add(new Option(`${index + 1}. HTTP ${response.status} · ${response.url}`, String(index)));
      }
      responseSelect.disabled = responses.length === 0;
      status.textContent = responses.length
        ? `${responses.length === maxResponses ? "Showing up to " : ""}${responses.length} eligible responses. Choose one to fill the form.`
        : "No successful HTTP responses with supported headers were found.";
    } catch {
      if (version === revision) status.textContent = "This file could not be read as a HAR archive.";
    }
  });

  responseSelect.addEventListener("change", () => {
    if (!responseSelect.value) return;
    const response = responses[Number(responseSelect.value)];
    urlInput.value = response.url;
    document.getElementById("review-status").value = response.status;
    document.getElementById("review-headers").value = response.headers;
    urlInput.dispatchEvent(new Event("input", {bubbles: true}));
  });

  function updateOpenPage() {
    const url = parseWebURL(urlInput.value);
    if (url) openPage.href = url.href;
    else openPage.removeAttribute("href");
    openPage.hidden = !url;
  }

  urlInput.addEventListener("input", updateOpenPage);
  updateOpenPage();
}
