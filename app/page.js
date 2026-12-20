(() => {
  const VISITS = "/whos-hacking-me/api/visits", FACETS = "/whos-hacking-me/api/facets";
  const POLL_MS = 3000, PAGE_SIZE = 500;   // PAGE_SIZE: most new rows one update can add
  const VISIBLE_ROWS = 20, BATCH = 100;     // rows shown at once, and rows loaded per scroll
  const $ = id => document.getElementById(id);
  const rows = $("rows"), hideFailed = $("hide-failed"), box = $("table-box"), moreNote = $("more-note"), statusEl = $("status");

  // { column: { mode: "in" | "not", values: Set } }. "not" with no values means no filter.
  const filters = {};
  let dates = { from: "", to: "" };
  let sort = null;
  let lastId = null, oldest = null, loaded = 0;
  let generation = 0, hasOlder = false, loadingOlder = false;

  const when = iso => new Date(iso).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit"
  });

  function makeRow(v, fresh) {
    const tr = document.createElement("tr");
    if (fresh) tr.className = "fresh";
    const cells = [
      ["when", when(v.ts)], ["ip", v.ip], ["where", v.location], ["hacking " + String(v.hacking_me).toLowerCase(), v.hacking_me], ["category", v.category],
      ["after", v.after_what], ["page", v.path], ["result" + (v.status >= 400 || v.status === 0 ? "" : " ok"), v.result]
    ];
    for (const [cls, text] of cells) {
      const td = document.createElement("td");
      if (cls) td.className = cls;
      if (cls === "ip" && v.hacking_me === "Yes" && text !== "Hidden") {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ip-link";
        btn.textContent = text;
        btn.setAttribute("aria-label", "Profile of " + text);
        btn.onclick = () => openProfile(text);
        td.appendChild(btn);
      } else {
        td.textContent = text;
        if (cls === "where" || cls === "after" || cls === "page") td.title = text;   // may be cut short
      }
      tr.appendChild(td);
    }
    return tr;
  }

  /* ---------- Attacker profile ----------
     Every value comes from attackers or public registries, so it is only ever set as text. */
  const profile = $("profile"), profileBody = $("profile-body");
  let profileToken = 0;

  const dayTime = iso => iso ? when(iso) : "unknown";
  const plural = (n, word) => n.toLocaleString() + " " + word + (n === 1 ? "" : "s");

  function section(title, ...kids) {
    return el("section", {}, el("h3", { textContent: title }), ...kids);
  }

  function facts(pairs) {
    const dl = el("dl");
    for (const [term, value] of pairs) {
      if (value === "" || value === null || value === undefined) continue;
      dl.append(el("dt", { textContent: term }), el("dd", {}, value));
    }
    return dl;
  }

  function chips(values, link) {
    if (!values || !values.length) return "none listed";
    const box = el("span", { className: "chips" });
    for (const v of values) {
      box.append(link
        ? el("a", { href: link(v), textContent: v, target: "_blank", rel: "noopener noreferrer" })
        : el("span", { textContent: String(v) }));
    }
    return box;
  }

  function counted(rows) {
    const ol = el("ol", { className: "counted" });
    for (const r of rows) ol.append(el("li", {}, el("span", { textContent: r.value }), el("small", { textContent: r.n.toLocaleString() })));
    return ol;
  }

  function renderProfile(d) {
    const a = d.attempts, x = d.lookups;
    const parts = [
      el("p", { className: "caveat", textContent: "An IP address is not a person. Many attacks come from hijacked devices, rented cloud servers or VPNs, so this shows the network, not who is behind it." }),
      section("What it did here",
        facts([
          ["Attempts", plural(a.total, "attempt") + " (" + a.ssh.toLocaleString() + " SSH, " + a.web.toLocaleString() + " web)"],
          ["First seen", dayTime(a.first_seen)],
          ["Last seen", dayTime(a.last_seen)],
          ["Guessed location", d.location],
        ]),
        a.categories.length ? el("p", { className: "sub", textContent: "Kinds of attack" }) : "",
        a.categories.length ? counted(a.categories) : "",
        a.paths.length ? el("p", { className: "sub", textContent: "Pages it asked for most" }) : "",
        a.paths.length ? counted(a.paths) : ""),
    ];
    if (!x) {
      parts.push(el("p", { className: "note", textContent: "Public records for this IP haven't been looked up yet. They are fetched in the background, usually within a few minutes. Check back soon." }));
    } else {
      const reg = x.registry || {}, sh = x.shodan || {};
      const asn = x.asn ? el("a", { href: "https://bgp.tools/as/" + Number(x.asn), textContent: "AS" + Number(x.asn), target: "_blank", rel: "noopener noreferrer" }) : "";
      parts.push(section("Who runs the network",
        facts([
          ["Network (ASN)", x.asn ? el("span", {}, asn, " " + (x.as_org || "")) : "unknown"],
          ["Registered to", reg.org],
          ["Network name", reg.name],
          ["Address range", reg.range],
          ["Registry country", reg.country],
          ["Reverse DNS", x.ptr || "none"],
          ["Tor exit node", x.tor ? "Yes" : "No"],
        ]),
        reg.abuse ? el("p", {}, el("a", {
          className: "report",
          href: "mailto:" + reg.abuse + "?subject=" + encodeURIComponent("Abuse report: attacks from " + d.ip),
          textContent: "Report abuse to " + reg.abuse,
        })) : ""));
      parts.push(section("What Shodan has seen on it",
        facts([
          ["Open ports", chips(sh.ports)],
          ["Tags", chips(sh.tags)],
          ["Hostnames", chips(sh.hostnames)],
          ["Known vulnerabilities", chips(sh.vulns, id => "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id))],
        ])));
      const failed = x.failed.length ? " Couldn't reach: " + x.failed.join(", ") + "; will retry." : "";
      parts.push(el("p", { className: "note", textContent: "Public records checked " + dayTime(x.checked_at) + "." + failed }));
    }
    profileBody.replaceChildren(...parts.filter(Boolean));
  }

  async function openProfile(ip) {
    const mine = ++profileToken;
    $("profile-title").textContent = ip;
    profileBody.replaceChildren(el("p", { className: "note", textContent: "Loading…" }));
    if (!profile.open) profile.showModal();
    try {
      const res = await fetch("/whos-hacking-me/api/ip/" + encodeURIComponent(ip), { cache: "no-store" });
      if (!res.ok) throw new Error(res.status);
      const d = await res.json();
      if (mine === profileToken) renderProfile(d);
    } catch (e) {
      if (mine === profileToken) profileBody.replaceChildren(el("p", { className: "note", textContent: "Couldn't load this profile. Try again in a moment." }));
    }
  }

  $("profile-close").addEventListener("click", () => profile.close());
  profile.addEventListener("click", e => { if (e.target === profile) profile.close(); });

  const isActive = f => !(f.mode === "not" && f.values.size === 0);

  // Dates are picked in the viewer's time zone and sent as UTC; the end date is inclusive.
  function dayToUtc(day, addDays) {
    const [y, m, d] = day.split("-").map(Number);
    return new Date(y, m - 1, d + addDays).toISOString().slice(0, 19);
  }

  function criteria(skipColumn) {
    const out = { filters: {}, hide_failed: hideFailed.checked };
    for (const [col, f] of Object.entries(filters)) {
      if (col !== skipColumn) out.filters[col] = { mode: f.mode, values: [...f.values] };
    }
    if (dates.from) out.from = dayToUtc(dates.from, 0);
    if (dates.to) out.to = dayToUtc(dates.to, 1);
    return out;
  }

  async function post(url, body) {
    const res = await fetch(url, {
      method: "POST", cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error(res.status);
    return res.json();
  }

  // "Logging now · last hit 11:19:30 AM": the newest visit of all, whatever the table is filtered to.
  let live = false, hitId = null, hitTs = null;
  const clock = iso => {
    const d = new Date(iso), today = d.toDateString() === new Date().toDateString();
    return d.toLocaleString(undefined, today
      ? { hour: "numeric", minute: "2-digit", second: "2-digit" }
      : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
  };
  function paintStatus() {
    const hit = hitTs ? " · Last hit " + clock(hitTs) : "";
    statusEl.textContent = !live ? "Reconnecting"
      : "Logging now" + hit + (sort ? " · new rows paused while sorted" : "");
    statusEl.classList.toggle("is-off", !live);
  }
  function setLive(on) {
    live = on;
    paintStatus();
  }
  // max_id is the newest visit overall. If it isn't among the rows just loaded (filters or sorting
  // left it out), one unfiltered row is fetched to read its time.
  async function noteHit(d) {
    if (!d.max_id || d.max_id === hitId) return;
    hitId = d.max_id;
    let v = d.visits.find(r => r.id === d.max_id);
    if (!v) {
      try { v = (await post(VISITS, { limit: 1 })).visits[0]; } catch (e) { return; }
    }
    if (v && v.id >= hitId) { hitTs = v.ts; paintStatus(); }
  }

  const filtering = () => Object.keys(filters).length > 0 || dates.from || dates.to || hideFailed.checked;

  function showCounts(d) {
    if (d.total === undefined) return;
    $("total").textContent = filtering()
      ? d.matching.toLocaleString() + " of " + d.total.toLocaleString()
      : d.total.toLocaleString();
    $("total-label").textContent = d.total === 1 ? "visit" : "visits";
    $("ips").textContent = d.ips.toLocaleString();
    for (const el of document.querySelectorAll('[data-r="visits"]')) el.textContent = d.total.toLocaleString();
  }

  function paintHeaders() {
    for (const th of document.querySelectorAll("th[data-col]")) {
      const col = th.dataset.col;
      const on = col === "ts" ? Boolean(dates.from || dates.to) : Boolean(filters[col]);
      const btn = th.querySelector(".th-btn");
      btn.classList.toggle("active", on);
      btn.querySelector(".mark").textContent = sort && sort.col === col ? (sort.dir === "asc" ? " ↑" : " ↓") : "";
      btn.setAttribute("aria-label", th.dataset.label + (on ? ", filtered" : "") + ". Open filter and sort menu");
    }
    $("clear-all").hidden = !filtering() && !sort;
  }

  async function reload() {
    const gen = ++generation;
    paintHeaders();
    try {
      const d = await post(VISITS, { ...criteria(), sort, limit: BATCH, counts: true });
      if (gen !== generation) return;
      rows.replaceChildren(...d.visits.map(v => makeRow(v, false)));
      lastId = d.max_id;
      loaded = d.visits.length;
      oldest = loaded ? d.visits[loaded - 1].id : null;
      hasOlder = loaded === BATCH;
      $("empty").hidden = loaded > 0;
      box.scrollTop = 0;
      fitTable();
      showCounts(d);
      setLive(true);
      noteHit(d);
    } catch (e) {
      if (gen === generation) setLive(false);
    }
  }

  async function poll() {
    if (lastId === null) return;
    const gen = generation;
    try {
      const d = await post(VISITS, { ...criteria(), sort, after: lastId, limit: PAGE_SIZE });
      if (gen !== generation) return;
      lastId = d.max_id;
      if (!sort && d.visits.length) {
        // Someone reading further down keeps their place; at the top, new rows push in.
        const reading = box.scrollTop > 0, before = box.scrollHeight;
        rows.prepend(...d.visits.map(v => makeRow(v, true)));
        loaded += d.visits.length;
        $("empty").hidden = true;
        if (reading) box.scrollTop += box.scrollHeight - before;
        fitTable();
      }
      showCounts(d);
      setLive(true);
      noteHit(d);
      loadOlder();   // picks up again if an earlier load failed at the bottom
    } catch (e) {
      if (gen === generation) setLive(false);
    }
  }

  // Make the box exactly as tall as its first 20 rows. Small screens get less, so the page
  // around the table can still be scrolled.
  function fitTable() {
    const next = rows.children[VISIBLE_ROWS];
    const bar = box.offsetHeight - box.clientHeight;   // borders and any sideways scroll bar
    const tall = next ? next.offsetTop + bar : 0;
    const cap = innerWidth <= 700 ? innerHeight * 0.75 : Infinity;
    box.style.maxHeight = next ? Math.min(tall, cap) + "px" : "none";
    moreNote.hidden = !next;
    moreNote.textContent = sort ? "Scroll the table to see more."
      : "Newest " + VISIBLE_ROWS + " first. Scroll the table to see older visits.";
  }

  // Load the next rows shortly before the reader reaches the end of the table.
  async function loadOlder() {
    if (!hasOlder || loadingOlder || box.scrollHeight - box.scrollTop - box.clientHeight > 900) return;
    const gen = generation;
    const page = sort ? { offset: loaded } : { before: oldest };
    loadingOlder = true;
    try {
      const d = await post(VISITS, { ...criteria(), sort, limit: BATCH, ...page });
      if (gen !== generation) return;
      rows.append(...d.visits.map(v => makeRow(v, false)));
      loaded += d.visits.length;
      if (d.visits.length) oldest = d.visits[d.visits.length - 1].id;
      hasOlder = d.visits.length === BATCH;
    } catch (e) {
      if (gen === generation) setLive(false);
    } finally {
      loadingOlder = false;
    }
  }

  rows.addEventListener("click", e => {
    const tr = e.target.closest("tr");
    if (tr && !e.target.closest("button") && !String(getSelection())) tr.classList.toggle("open");
  });

  box.addEventListener("scroll", loadOlder, { passive: true });
  addEventListener("resize", fitTable);
  if (document.fonts) document.fonts.ready.then(fitTable);

  /* ---------- Excel-style column menus ---------- */
  let pop = null, popButton = null;

  function closePop() {
    if (!pop) return;
    pop.remove();
    pop = null;
    document.removeEventListener("mousedown", outsideClick);
    if (popButton) popButton.focus();
    popButton = null;
  }

  function outsideClick(e) {
    if (pop && !pop.contains(e.target) && !popButton.contains(e.target)) closePop();
  }

  function el(tag, props, ...kids) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids);
    return node;
  }

  function placePop(button) {
    const r = button.getBoundingClientRect();
    const left = Math.max(16, Math.min(r.left, innerWidth - pop.offsetWidth - 16));
    const top = Math.max(16, Math.min(r.bottom + 4, innerHeight - pop.offsetHeight - 16));
    pop.style.left = left + "px";
    pop.style.top = top + "px";
  }

  function sortButtons(col) {
    const labels = col === "ts" ? ["Oldest first", "Newest first"] : ["Sort A to Z", "Sort Z to A"];
    const apply = dir => () => {
      // Newest first is the default order, and the only one that shows rows live.
      sort = col === "ts" && dir === "desc" ? null : { col, dir };
      closePop();
      reload();
    };
    return el("div", { className: "row" },
      el("button", { type: "button", className: "mini", textContent: labels[0], onclick: apply("asc") }),
      el("button", { type: "button", className: "mini", textContent: labels[1], onclick: apply("desc") }));
  }

  function actionRow(onApply, onClear) {
    const apply = el("button", { type: "button", className: "mini primary", textContent: "Apply", onclick: onApply });
    const row = el("div", { className: "row" },
      el("button", { type: "button", className: "mini", textContent: "Clear", onclick: onClear }),
      el("button", { type: "button", className: "mini", textContent: "Cancel", onclick: closePop }),
      apply);
    return { row, apply };
  }

  function openDateMenu(col) {
    const from = el("input", { type: "date", id: "pop-from", value: dates.from });
    const to = el("input", { type: "date", id: "pop-to", value: dates.to });
    const { row } = actionRow(
      () => { dates = { from: from.value, to: to.value }; closePop(); reload(); },
      () => { dates = { from: "", to: "" }; closePop(); reload(); }
    );
    pop.append(
      sortButtons(col),
      el("div", { className: "row" },
        el("label", { className: "field", htmlFor: "pop-from" }, "From", from),
        el("label", { className: "field", htmlFor: "pop-to" }, "To", to)),
      row);
  }

  function openValueMenu(col) {
    const saved = filters[col];
    const draft = saved ? { mode: saved.mode, values: new Set(saved.values) } : { mode: "not", values: new Set() };
    const ticked = v => (draft.mode === "not") !== draft.values.has(v);
    const setTick = (v, on) => {
      if ((draft.mode === "not") === on) draft.values.delete(v); else draft.values.add(v);
    };

    const search = el("input", { type: "search", id: "pop-search", placeholder: "Search", autocomplete: "off" });
    const list = el("div", { className: "list" });
    const note = el("p", { className: "note" });
    const { row, apply } = actionRow(
      () => {
        if (isActive(draft)) filters[col] = draft; else delete filters[col];
        closePop();
        reload();
      },
      () => { delete filters[col]; closePop(); reload(); }
    );

    let shown = [], token = 0;
    const refreshApply = () => { apply.disabled = draft.mode === "in" && draft.values.size === 0; };

    function render() {
      list.replaceChildren();
      const allOn = shown.length > 0 && shown.every(v => ticked(v.value));
      const all = el("input", { type: "checkbox", id: "pop-all", checked: allOn });
      all.onchange = () => {
        if (search.value.trim()) {
          shown.forEach(v => setTick(v.value, all.checked));
        } else {
          draft.mode = all.checked ? "not" : "in";
          draft.values.clear();
        }
        render();
      };
      list.append(el("label", { className: "opt", htmlFor: "pop-all" }, all,
        el("span", { textContent: search.value.trim() ? "(Select all results)" : "(Select all)" })));
      shown.forEach((v, i) => {
        const id = "pop-opt-" + i;
        const box = el("input", { type: "checkbox", id, checked: ticked(v.value) });
        box.onchange = () => { setTick(v.value, box.checked); render(); };
        list.append(el("label", { className: "opt", htmlFor: id }, box,
          el("span", { textContent: v.value === null ? "(blank)" : v.value }),
          el("small", { textContent: v.n.toLocaleString() })));
      });
      refreshApply();
    }

    async function load() {
      const mine = ++token;
      try {
        const d = await post(FACETS, { ...criteria(col), col, q: search.value });
        if (mine !== token || !pop) return;
        shown = d.values;
        note.textContent = d.distinct > shown.length
          ? "Showing the " + shown.length + " most common of " + d.distinct.toLocaleString() + ". Search to find others."
          : d.distinct === 0 ? "Nothing matches." : "";
        render();
      } catch (e) {
        if (mine === token && pop) note.textContent = "Couldn't load the list. Close this menu and try again.";
      }
    }

    let timer;
    search.oninput = () => { clearTimeout(timer); timer = setTimeout(load, 200); };
    search.onkeydown = e => { if (e.key === "Enter" && !apply.disabled) { e.preventDefault(); apply.click(); } };
    pop.append(sortButtons(col), search, list, note, row);
    load();
    setTimeout(() => search.focus(), 0);
  }

  function openMenu(col, button) {
    const reopening = popButton === button;
    closePop();
    if (reopening) return;
    pop = el("div", { id: "pop", role: "dialog" });
    pop.setAttribute("aria-label", "Filter and sort");
    pop.onkeydown = e => { if (e.key === "Escape") closePop(); };
    popButton = button;
    document.body.append(pop);
    if (col === "ts") openDateMenu(col); else openValueMenu(col);
    placePop(button);
    document.addEventListener("mousedown", outsideClick);
  }

  for (const th of document.querySelectorAll("th[data-col]")) {
    th.dataset.label = th.textContent;
    const btn = el("button", { type: "button", className: "th-btn" },
      el("span", { textContent: th.textContent }),
      el("span", { className: "mark" }),
      el("span", { className: "caret", textContent: "▾" }));
    btn.setAttribute("aria-haspopup", "dialog");
    btn.onclick = () => openMenu(th.dataset.col, btn);
    th.replaceChildren(btn);
  }

  $("clear-all").addEventListener("click", () => {
    for (const col of Object.keys(filters)) delete filters[col];
    dates = { from: "", to: "" };
    sort = null;
    hideFailed.checked = false;
    reload();
  });
  hideFailed.addEventListener("change", reload);

  reload();
  setInterval(() => { if (!document.hidden) poll(); }, POLL_MS);

  // Deep link from AI CVE Watch: /whos-hacking-me/?ip=1.2.3.4 opens that attacker's profile.
  const linked = new URLSearchParams(location.search).get("ip");
  if (linked && /^[0-9A-Fa-f:.]{3,45}$/.test(linked)) openProfile(linked);
})();
