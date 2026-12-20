const state = {
  token: null,
  identity: null,
};

const PROMPT_CHIPS = [
  { label: "Idempotency Error Code", q: "What triggers ERR_IDEMPOTENCY_CONFLICT and what HTTP status does it return?" },
  { label: "PgBouncer Pool Exhaustion", q: "Why did PgBouncer cause ERR_PGBOUNCER_WAIT_TIMEOUT during batch reconciliation?" },
  { label: "etcd Quorum Recovery", q: "How do we recover Kubernetes etcd quorum loss and ERR_ETCD_MVCC_SPACE_EXCEEDED?" },
  { label: "Restricted Vault Ceremony", q: "What quorum and break-glass token are required for the PCI HSM root key rotation ceremony?" },
];

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const ch of children) {
    if (typeof ch === "string") node.appendChild(document.createTextNode(ch));
    else if (ch) node.appendChild(ch);
  }
  return node;
}

async function api(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  const resp = await fetch(path, Object.assign({}, options, { headers }));
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || "HTTP " + resp.status);
  return data;
}

function showWorkspace(identity) {
  state.identity = identity;
  document.getElementById("loginSection").classList.add("hidden");
  document.getElementById("appShell").classList.remove("hidden");
  document.getElementById("identityBar").classList.remove("hidden");
  document.getElementById("identityLabel").textContent = `${identity.display_name} (${identity.email})`;
  const roleBadge = document.getElementById("roleBadge");
  roleBadge.textContent = `${identity.tenant_slug} · ${identity.role}`;
  roleBadge.className = "badge " + (identity.role === "admin" ? "green" : identity.role === "engineer" ? "blue" : "amber");
}

function resetWorkspaceDom() {
  document.getElementById("loginPassword").value = "";
  document.getElementById("loginError").textContent = "";
  document.getElementById("questionInput").value = "";
  document.getElementById("serviceFilter").value = "";
  document.getElementById("docTypeFilter").value = "";
  const stats = document.getElementById("askStatsBadge");
  stats.textContent = "ready";
  stats.className = "badge";
  const ansBox = document.getElementById("answerContainer");
  ansBox.className = "answer-box muted";
  ansBox.textContent = "Enter an engineering question to run tenant-isolated hybrid retrieval with PII masking and grounded citations.";
  document.getElementById("evidenceCountBadge").textContent = "0 chunks";
  document.getElementById("chunksContainer").textContent = "No chunks retrieved yet.";
  document.getElementById("docsTableBody").innerHTML = "";
  document.getElementById("docChunksPreview").innerHTML = "";
  document.getElementById("ingestForm").reset();
  document.getElementById("ingestStatus").textContent = "";
  document.getElementById("rlsCards").innerHTML = "";
  document.getElementById("rlsTablesBody").innerHTML = "";
  document.getElementById("auditLogsContainer").textContent = "Requires admin role.";
  document.getElementById("evalReportContainer").textContent = "Requires admin role.";
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === "copilot"));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-copilot"));
}

async function signOut() {
  if (state.token) {
    await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
  }
  state.token = null;
  state.identity = null;
  resetWorkspaceDom();
  document.getElementById("appShell").classList.add("hidden");
  document.getElementById("identityBar").classList.add("hidden");
  document.getElementById("loginSection").classList.remove("hidden");
}

function renderChunks(chunks) {
  const container = document.getElementById("chunksContainer");
  const badge = document.getElementById("evidenceCountBadge");
  badge.textContent = `${chunks.length} chunks`;
  container.innerHTML = "";
  if (!chunks.length) {
    container.appendChild(el("div", { class: "muted", text: "No authorized chunks matched inside the current tenant/role scope." }));
    return;
  }
  chunks.forEach((c, idx) => {
    const meta = el("div", { class: "chunk-meta" }, [
      el("span", { class: "badge blue", text: `S${idx + 1}` }),
      el("strong", { text: c.title }),
      el("span", { class: "badge", text: c.service }),
      el("span", { class: "badge " + (c.visibility_tier === "restricted" ? "red" : c.visibility_tier === "public" ? "green" : "amber"), text: c.visibility_tier }),
      el("span", { class: "badge", text: `rrf:${c.rrf_score.toFixed(4)} vec:${c.vector_score.toFixed(3)} lex:${c.lexical_score.toFixed(3)}` }),
    ]);
    const sec = el("div", { class: "muted mb-6", text: `Section: ${c.section_path}` });
    const body = el("div", { class: "chunk-text", text: c.content });
    container.appendChild(el("div", { class: "chunk-card" }, [meta, sec, body]));
  });
}

async function runAsk() {
  const question = document.getElementById("questionInput").value.trim();
  if (!question) return;
  const mode = document.getElementById("modeSelect").value;
  const service = document.getElementById("serviceFilter").value.trim() || null;
  const docType = document.getElementById("docTypeFilter").value || null;
  const statsBadge = document.getElementById("askStatsBadge");
  const box = document.getElementById("answerContainer");
  statsBadge.textContent = "running...";
  box.className = "answer-box muted";
  box.textContent = "Executing RLS-scoped hybrid search and grounded synthesis...";

  try {
    const res = await api("/api/v1/ask", {
      method: "POST",
      body: JSON.stringify({ question, mode, service, doc_type: docType, top_k: 6 }),
    });
    statsBadge.textContent = `${res.mode} · ${res.latency_ms} ms · ${res.model_used}`;
    statsBadge.className = "badge " + (res.abstained ? "amber" : "green");
    box.className = "answer-box" + (res.abstained ? " abstained" : "");
    box.textContent = res.answer;
    renderChunks(res.retrieved_chunks || []);
  } catch (err) {
    statsBadge.textContent = "error";
    statsBadge.className = "badge red";
    box.textContent = "Error: " + err.message;
  }
}

async function runSearchOnly() {
  const query = document.getElementById("questionInput").value.trim();
  if (!query) return;
  const mode = document.getElementById("modeSelect").value;
  const service = document.getElementById("serviceFilter").value.trim() || null;
  const docType = document.getElementById("docTypeFilter").value || null;
  const statsBadge = document.getElementById("askStatsBadge");
  const box = document.getElementById("answerContainer");
  try {
    const res = await api("/api/v1/search", {
      method: "POST",
      body: JSON.stringify({ query, mode, service, doc_type: docType, top_k: 6 }),
    });
    statsBadge.textContent = `search (${res.mode}) · ${res.latency_ms} ms`;
    box.className = "answer-box";
    box.textContent = `Retrieved ${res.results.length} RLS-scoped chunks for tenant ${state.identity.tenant_slug} (role=${res.role}).`;
    renderChunks(res.results);
  } catch (err) {
    box.textContent = "Search error: " + err.message;
  }
}

async function loadDocuments() {
  const tbody = document.getElementById("docsTableBody");
  tbody.innerHTML = "";
  try {
    const docs = await api("/api/v1/documents");
    for (const d of docs) {
      const inspectBtn = el("button", { class: "ghost", text: "Chunks" });
      inspectBtn.addEventListener("click", () => previewDocChunks(d.id, d.title));
      const row = el("tr", {}, [
        el("td", { text: d.title }),
        el("td", { text: d.service }),
        el("td", { text: d.doc_type }),
        el("td", {}, [el("span", { class: "badge " + (d.visibility_tier === "restricted" ? "red" : d.visibility_tier === "public" ? "green" : "amber"), text: d.visibility_tier })]),
        el("td", { text: String(d.chunk_count) }),
        el("td", {}, [inspectBtn]),
      ]);
      tbody.appendChild(row);
    }
  } catch (err) {
    tbody.appendChild(el("tr", {}, [el("td", { colspan: "6", text: err.message })]));
  }
}

async function previewDocChunks(docId, title) {
  const box = document.getElementById("docChunksPreview");
  box.innerHTML = "";
  try {
    const res = await api(`/api/v1/documents/${docId}/chunks`);
    box.appendChild(el("h3", { text: `Chunks for: ${title}` }));
    for (const ch of res.chunks) {
      box.appendChild(el("div", { class: "chunk-card" }, [
        el("div", { class: "muted", text: `#${ch.chunk_index} · ${ch.section_path} (${ch.token_count} tok)` }),
        el("div", { class: "chunk-text", text: ch.content }),
      ]));
    }
  } catch (err) {
    box.appendChild(el("div", { class: "muted", text: err.message }));
  }
}

async function loadRlsStatus() {
  const cards = document.getElementById("rlsCards");
  const tbody = document.getElementById("rlsTablesBody");
  cards.innerHTML = "";
  tbody.innerHTML = "";
  if (!state.identity || state.identity.role !== "admin") {
    cards.appendChild(el("div", { class: "card" }, [
      el("div", { class: "stat-lbl", text: "RLS Diagnostics" }),
      el("div", { class: "muted", text: "Requires admin role." }),
    ]));
    return;
  }
  try {
    const data = await api("/api/v1/security/rls-status");
    const items = [
      ["DB Role", `${data.role_privileges.role_name} (super=${data.role_privileges.is_superuser})`],
      ["Unset Context Rows", `${data.fail_closed_without_context.visible_documents} docs / ${data.fail_closed_without_context.visible_chunks} chunks`],
      ["Scoped Tenant Rows", `${data.scoped_with_rls.visible_documents} docs / ${data.scoped_with_rls.visible_chunks} chunks`],
      ["Active Identity", `${data.active_tenant_slug} (${data.active_role})`],
    ];
    for (const [k, v] of items) {
      cards.appendChild(el("div", { class: "card" }, [
        el("div", { class: "stat-lbl", text: k }),
        el("div", { class: "stat-val", text: v }),
      ]));
    }
    for (const t of data.tables) {
      tbody.appendChild(el("tr", {}, [
        el("td", { text: t.tablename }),
        el("td", { text: t.relrowsecurity ? "YES" : "NO" }),
        el("td", { text: t.relforcerowsecurity ? "YES (FORCED)" : "NO" }),
      ]));
    }
  } catch (err) {
    cards.textContent = err.message;
  }
}

async function loadAuditLogs() {
  const container = document.getElementById("auditLogsContainer");
  container.innerHTML = "";
  if (!state.identity || state.identity.role !== "admin") {
    container.textContent = "Audit log endpoint requires admin role (enforced by RBAC + Postgres RLS).";
    return;
  }
  try {
    const logs = await api("/api/v1/audit-logs");
    const tbl = el("table", {}, [
      el("thead", {}, [el("tr", {}, [
        el("th", { text: "Action" }),
        el("th", { text: "Role" }),
        el("th", { text: "Status" }),
        el("th", { text: "Resource" }),
      ])]),
      el("tbody", {}, logs.slice(0, 12).map((l) => el("tr", {}, [
        el("td", { text: l.action }),
        el("td", { text: l.user_role }),
        el("td", { text: l.status }),
        el("td", { text: `${l.resource_type}:${String(l.resource_id).slice(0, 8)}` }),
      ]))),
    ]);
    container.appendChild(tbl);
  } catch (err) {
    container.textContent = err.message;
  }
}

async function loadEvalReport() {
  const box = document.getElementById("evalReportContainer");
  box.innerHTML = "";
  if (!state.identity || state.identity.role !== "admin") {
    box.textContent = "Evaluation report endpoint requires admin role.";
    return;
  }
  try {
    const res = await api("/api/v1/evals/latest");
    if (!res.available) {
      box.textContent = res.message;
      return;
    }
    const rep = res.report;
    const tbl = el("table", {}, [
      el("thead", {}, [el("tr", {}, [
        el("th", { text: "Configuration" }),
        el("th", { text: "Hit Rate@5" }),
        el("th", { text: "MRR" }),
        el("th", { text: "nDCG@5" }),
        el("th", { text: "Leakage" }),
        el("th", { text: "Abstain Acc" }),
        el("th", { text: "Cite Valid" }),
      ])]),
      el("tbody", {}, Object.entries(rep.modes).map(([mode, m]) => el("tr", {}, [
        el("td", { text: mode }),
        el("td", { text: ((m.hit_rate_at_k ?? m.recall_at_k) * 100).toFixed(1) + "%" }),
        el("td", { text: m.mrr.toFixed(3) }),
        el("td", { text: m.ndcg_at_k.toFixed(3) }),
        el("td", { text: (m.cross_tenant_leakage_rate * 100).toFixed(1) + "%" }),
        el("td", { text: (m.abstention_accuracy * 100).toFixed(1) + "%" }),
        el("td", { text: (m.citation_validity_rate * 100).toFixed(1) + "%" }),
      ]))),
    ]);
    box.appendChild(el("div", { class: "muted mb-10", text: `Evaluated ${rep.total_cases} RAG cases at ${rep.generated_at}` }));
    box.appendChild(tbl);

    if (rep.security_eval && rep.security_eval.checks) {
      const sec = rep.security_eval;
      box.appendChild(el("h3", { class: "mt-16", text: `Security & Privacy Controls (${sec.passed_checks}/${sec.total_checks} passed)` }));
      const secTbl = el("table", {}, [
        el("thead", {}, [el("tr", {}, [
          el("th", { text: "Security Check" }),
          el("th", { text: "Status" }),
        ])]),
        el("tbody", {}, Object.entries(sec.checks).map(([chk, d]) => el("tr", {}, [
          el("td", { text: chk }),
          el("td", {}, [el("span", { class: "badge " + (d.passed ? "green" : "red"), text: d.passed ? "PASS" : "FAIL" })]),
        ]))),
      ]);
      box.appendChild(secTbl);
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("loginError");
  errEl.textContent = "";
  try {
    const res = await api("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        tenant_slug: document.getElementById("loginTenant").value.trim(),
        email: document.getElementById("loginEmail").value.trim(),
        password: document.getElementById("loginPassword").value,
      }),
    });
    state.token = res.access_token;
    showWorkspace(res);
    await Promise.all([loadDocuments(), loadRlsStatus(), loadAuditLogs(), loadEvalReport()]);
  } catch (err) {
    errEl.textContent = err.message;
  }
});

document.getElementById("logoutBtn").addEventListener("click", signOut);

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

const chipsEl = document.getElementById("promptChips");
for (const c of PROMPT_CHIPS) {
  const chip = el("button", { class: "chip", text: c.label });
  chip.addEventListener("click", () => {
    document.getElementById("questionInput").value = c.q;
    runAsk();
  });
  chipsEl.appendChild(chip);
}

document.getElementById("askBtn").addEventListener("click", runAsk);
document.getElementById("searchOnlyBtn").addEventListener("click", runSearchOnly);
document.getElementById("questionInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") runAsk();
});
document.getElementById("refreshDocsBtn").addEventListener("click", loadDocuments);
document.getElementById("refreshRlsBtn").addEventListener("click", () => { loadRlsStatus(); loadAuditLogs(); });
document.getElementById("refreshEvalBtn").addEventListener("click", loadEvalReport);

document.getElementById("ingestForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("ingestStatus");
  const fileInput = document.getElementById("docFile");
  const selectedFile = fileInput && fileInput.files && fileInput.files[0];
  const rawContent = document.getElementById("docContent").value;

  if (!selectedFile && !rawContent.trim()) {
    statusEl.textContent = "Failed: select a file (.md/.txt/.pdf/.docx) or enter Markdown content.";
    return;
  }

  statusEl.textContent = "Extracting text, masking PII, chunking, embedding, and indexing with RLS...";
  try {
    let res;
    if (selectedFile) {
      const formData = new FormData();
      formData.append("file", selectedFile);
      formData.append("external_id", document.getElementById("docExtId").value.trim());
      formData.append("title", document.getElementById("docTitle").value.trim());
      formData.append("service", document.getElementById("docService").value.trim());
      formData.append("doc_type", document.getElementById("docType").value);
      formData.append("visibility_tier", document.getElementById("docTier").value);
      const headers = state.token ? { Authorization: "Bearer " + state.token } : {};
      const resp = await fetch("/api/v1/documents/upload", { method: "POST", headers, body: formData });
      res = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(res.detail || "HTTP " + resp.status);
    } else {
      res = await api("/api/v1/documents", {
        method: "POST",
        body: JSON.stringify({
          external_id: document.getElementById("docExtId").value.trim(),
          title: document.getElementById("docTitle").value.trim(),
          service: document.getElementById("docService").value.trim(),
          doc_type: document.getElementById("docType").value,
          visibility_tier: document.getElementById("docTier").value,
          raw_content: rawContent,
        }),
      });
    }
    const red = res.pii_redactions && Object.keys(res.pii_redactions).length
      ? ` | PII redacted: ${JSON.stringify(res.pii_redactions)}`
      : "";
    statusEl.textContent = `Status: ${res.status} (${res.chunk_count} chunks indexed${red})`;
    if (fileInput) fileInput.value = "";
    await loadDocuments();
  } catch (err) {
    statusEl.textContent = "Failed: " + err.message;
  }
});
