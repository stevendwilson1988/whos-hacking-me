// The Attacks page's charts and drive bays. Pink is web attacks, gray is SSH; countries are tan because they mix
// both. Labels are only ever set as text, so nothing an attacker typed can become HTML.
import { lab, onChange } from "/assets/lab.js?v=20261223";
import { Px, C, bays } from "/assets/pixels.js?v=20261223";

const $ = id => document.getElementById(id), num = n => n.toLocaleString("en-US");
const PINK = C.pink, SSH = "#B9B49E", PAPER = "#EFE8D3";

const face = $("face");
onChange(() => bays(new Px(face.firstElementChild, face.getBoundingClientRect(), innerWidth <= 1000 ? 2 : 3), lab));

// ---------------------------------------------------------------- charts, from the page's own feed
const short = s => s.length > 34 ? s.slice(0, 33) + "…" : s;
const share = (n, total) => (n / total * 100).toFixed(1) + "%";
const make = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls || "", textContent: text ?? "" });
const caption = (id, lines) => $(id).replaceChildren(...lines.map(t => make("span", "", t)));

// "Other" is a pile of everything left over, so it gets a number but no bar.
function bars(id, slices, total, kind) {
  const max = Math.max(1, ...slices.filter(s => s.label !== "Other").map(s => s.count));
  $("bars-" + id).replaceChildren(...slices.map(s => {
    const li = make("li", s.label === "Other" ? "rest" : typeof kind === "function" ? kind(s) : kind);
    li.append(make("span", "", s.label === "Other" ? "Everything else" : s.label), make("span", "n", num(s.count)));
    li.title = `${s.label}: ${num(s.count)} attempts, ${share(s.count, total)}`;
    if (s.label !== "Other") { const b = make("div", "bar"), f = make("i"); f.style.width = s.count / max * 100 + "%"; b.append(f); li.append(b); }
    return li;
  }));
}
const TICK = { "24h": { hour: "numeric" }, "7d": { weekday: "short", hour: "numeric" }, all: { month: "short", day: "numeric" } };
const FULL = { hour: { weekday: "short", month: "short", day: "numeric", hour: "numeric" }, day: { weekday: "short", month: "short", day: "numeric", year: "numeric" } };
const when = (t, o) => new Date(t).toLocaleString(undefined, o);
const font = { family: "Overpass, Arial, sans-serif", size: 14, weight: 500 };
const series = (label, color) => ({ label, data: [], backgroundColor: color, borderRadius: 0, barPercentage: 1, categoryPercentage: .8 });
const time = new Chart($("chart-time"), {
  type: "bar",
  data: { labels: [], datasets: [series("Web (HTTP)", PINK), series("SSH", SSH)] },
  options: {
    responsive: true, maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
    scales: {
      x: { stacked: true, ticks: { color: PAPER, font, maxTicksLimit: 7, maxRotation: 0 }, grid: { display: false }, border: { color: "#77745F" } },
      y: { stacked: true, beginAtZero: true, ticks: { color: PAPER, font, precision: 0, maxTicksLimit: 6 }, grid: { color: "#3C3A36" }, border: { display: false } },
    },
    plugins: { legend: { display: false }, tooltip: { backgroundColor: PAPER, titleColor: C.ink, bodyColor: C.ink, titleFont: { ...font, weight: 700 }, bodyFont: font, cornerRadius: 0, padding: 10, callbacks: { title: i => time.full[i[0].dataIndex] } } },
  },
});
let current = "all", asked = 0;
function show(d) {
  const { how, asns, categories: cats, countries: places, usernames: names, timeline: t } = d;
  const count = l => how.slices.find(s => s.label === l)?.count || 0, web = count("Web (HTTP)"), ssh = count("SSH");
  $("r-ips").textContent = num(asns.total_ips); $("r-ips-sub").textContent = `Across ${num(asns.networks)} networks`;
  for (const [id, n] of [["r-web", web], ["r-ssh", ssh]]) {
    $(id).textContent = num(n); $(id + "-sub").textContent = how.total ? share(n, how.total) + " of attempts" : "No attempts in this period";
  }
  bars("how", [{ label: "Web (HTTP)", count: web }, { label: "SSH", count: ssh }], how.total || 1, s => s.label === "SSH" ? "ssh" : "web");
  caption("how-total", [how.total ? `Total: ${num(how.total)} attempts` : "No attempts in this period."]);
  bars("cats", cats.slices, cats.total, "web");
  caption("cats-total", [cats.total ? `Total: ${num(cats.total)} web attempts` : "No web attempts in this period."]);
  bars("places", places.slices, places.total, "both");
  caption("places-total", places.total ? [`Total: ${num(places.total)} attempts`, "Based on IP address. VPNs and rented servers show the server's country, not the attacker's."] : ["No attempts in this period."]);
  bars("names", names.slices, names.total, "ssh");
  caption("names-total", names.shown ? [`Top ${names.shown} of about ${num(names.names_tried)} usernames tried`, "Attempts in the last hour aren't included."] : ["No usernames to show for this period."]);
  $("asn-table").replaceChildren(...asns.rows.map((r, i) => {
    const tr = make("tr"), net = make("td", "net"), a = make("a", "", "AS" + Number(r.asn));
    Object.assign(a, { href: "https://bgp.tools/as/" + Number(r.asn), target: "_blank", rel: "noopener noreferrer", title: r.org });
    net.append(a, short(r.org || ""));
    tr.append(make("td", "rank", i + 1), net, make("td", "n", num(r.ips)), make("td", "n", num(r.attempts)));
    return tr;
  }));
  caption("asn-total", asns.rows.length ? [`Unique attacker IPs in this period: ${num(asns.total_ips)}, across ${num(asns.networks)} networks`, "Mostly rented cloud servers and VPNs, not home connections."] : ["No attacks in this period."]);
  const pts = t.points, unit = t.step === "hour" ? "hour" : "day", sum = p => p.ssh + p.web;
  const top = pts.reduce((b, p) => sum(p) > sum(b) ? p : b, pts[0]);
  time.full = pts.map(p => when(p.t, FULL[t.step]));
  time.data.labels = pts.map(p => when(p.t, TICK[current]));
  time.data.datasets[0].data = pts.map(p => p.web); time.data.datasets[1].data = pts.map(p => p.ssh);
  time.update();
  const peak = sum(top) ? `Busiest ${unit}: ${when(top.t, FULL[t.step])}, ${num(sum(top))} attempts` : "No attempts in this period.";
  caption("time-total", [peak, `Each bar is one ${unit}. SSH: ${num(ssh)}, web: ${num(web)}.`]);
  $("chart-time").setAttribute("aria-label", `SSH and web attempts over time, one bar per ${unit}. SSH total ${num(ssh)}, web total ${num(web)}. ${peak}`);
}
async function load() {
  const mine = ++asked;
  try {
    let r;
    for (let n = 0; n < 5; n++) { r = await fetch("/whos-hacking-me/api/charts?window=" + current, { cache: "no-store" }); if (r.status !== 429) break; await new Promise(d => setTimeout(d, 2500)); }
    if (!r.ok) throw new Error(r.status);
    const d = await r.json();
    if (mine === asked) show(d);
  } catch (e) { console.info("charts:", e.message); if (mine === asked) caption("cats-total", ["Couldn't load the charts. They'll try again in a minute."]); }
}
for (const b of document.querySelectorAll("[data-window]")) b.addEventListener("click", () => {
  current = b.dataset.window;
  for (const o of document.querySelectorAll("[data-window]")) o.setAttribute("aria-pressed", o === b);
  load();
});
document.fonts?.ready.then(() => time.update());
load();
setInterval(() => { if (!document.hidden) load(); }, 60000);
