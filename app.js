/* 인사총무 인수인계 — encrypted static handbook
 * All content lives in vault.json (AES-256-GCM, key unwrapped by PBKDF2 from each user's password)
 * and media/*.bin (AES-256-GCM). Nothing readable is stored in the repository. */
'use strict';
if (window.top !== window.self) { document.documentElement.innerHTML = ''; throw new Error('framed'); }

// ───────────── crypto ─────────────
const enc = new TextEncoder(), dec = new TextDecoder();
const subtle = crypto.subtle;
const b64 = {
  to(buf) { const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); },
  from(s) { const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; },
};
const rand = n => crypto.getRandomValues(new Uint8Array(n));
async function sha256b64(str) { return b64.to(await subtle.digest('SHA-256', enc.encode(str))); }
const userHash = id => sha256b64('hrv-id:' + id.trim().toLowerCase());
async function deriveKek(pw, salt, iter) {
  const base = await subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const importDek = raw => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function aesEnc(key, data, aad) { const iv = rand(12); const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, data); return { iv, ct: new Uint8Array(ct) }; }
async function aesDec(key, iv, ct, aad) { return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, ct)); }
async function gzip(u8) { return new Uint8Array(await new Response(new Blob([u8]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer()); }
async function gunzip(u8) { return new Uint8Array(await new Response(new Blob([u8]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()); }
const ITER = 600000;
async function wrapForUserKey(h, pw, dekRaw, token) {
  const salt = rand(16); const kek = await deriveKek(pw, salt, ITER);
  const { iv, ct } = await aesEnc(kek, dekRaw, 'hrv-user:' + h);
  const e = { h, salt: b64.to(salt), iter: ITER, iv: b64.to(iv), wk: b64.to(ct) };
  if (token) { const t = await aesEnc(kek, enc.encode(token), 'hrv-token:' + h); e.tk = { iv: b64.to(t.iv), ct: b64.to(t.ct) }; }
  return e;
}
async function unlockUser(u, pw) { // returns {raw, kek, token}
  const kek = await deriveKek(pw, b64.from(u.salt), u.iter || ITER);
  const raw = await aesDec(kek, b64.from(u.iv), b64.from(u.wk), 'hrv-user:' + u.h);
  let token = '';
  if (u.tk) { try { token = dec.decode(await aesDec(kek, b64.from(u.tk.iv), b64.from(u.tk.ct), 'hrv-token:' + u.h)); } catch {} }
  return { raw, kek, token };
}
async function encryptDataWith(key, obj) { const { iv, ct } = await aesEnc(key, await gzip(enc.encode(JSON.stringify(obj))), 'hrv-data'); return { iv: b64.to(iv), ct: b64.to(ct) }; }
async function encryptMediaWith(key, id, bytes) { const { iv, ct } = await aesEnc(key, bytes, 'hrv-media:' + id); const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out; }
// Key set: d = full data key (admins/editors), g = guest data key (redacted copy), m = media key.
// Legacy vaults (before the guest split) wrap a bare 32-byte data key that also locks media.
function parseKeys(raw) {
  if (raw.length === 32) return { d: raw, legacy: true };
  const o = JSON.parse(dec.decode(raw)); const k = {};
  for (const x of ['d', 'g', 'm', 'h']) if (o[x]) k[x] = b64.from(o[x]);
  return k;
}
function keyBytesFor(k, role) {
  if (k.legacy) return k.d;
  const o = { g: b64.to(k.g), m: b64.to(k.m) };
  if (role !== 'viewer') o.d = b64.to(k.d);                        // 실무자·편집자·관리자: 계정 비밀번호 포함 원본
  if ((role === 'admin' || role === 'editor') && k.h) o.h = b64.to(k.h); // 변경 이력: 관리자·편집자만
  return enc.encode(JSON.stringify(o));
}
async function setKeys(raw) {
  const k = parseKeys(raw);
  S.keyRaw = raw; S.keySet = k;
  S.dek = k.d ? await importDek(k.d) : null;
  S.gk = k.g ? await importDek(k.g) : null;
  S.mk = k.m ? await importDek(k.m) : S.dek;
  S.hk = k.h ? await importDek(k.h) : null;
}
const keysFor = role => keyBytesFor(S.keySet, role);
function redact(data) { // the copy guests (열람자) receive: no account passwords, no settings
  const c = JSON.parse(JSON.stringify(data));
  for (const sh of c.sheets) for (const sec of sh.sections) sec.secrets = (sec.secrets || []).map(k => ({ ...k, pw: k.pw ? '' : '', hidden: !!k.pw }));
  c.history = []; delete c.shares; delete c.books; delete c.att; delete c.leaves; delete c.inbox; // 근태·휴가 자료는 열람자에게 주지 않는다
  c.settings = { github: { owner: (c.settings.github || {}).owner, repo: (c.settings.github || {}).repo, branch: (c.settings.github || {}).branch } };
  return c;
}
async function readData(v) {
  const d = S.dek ? await decryptData(v.data, S.dek) : await decryptData(v.gdata, S.gk);
  if (S.hk && v.hist) d.history = await decryptData(v.hist, S.hk);   // history lives in its own blob, locked with the history key
  return d;
}
async function sealVault(base) { // data without history (원본), history (이력 키), redacted copy (열람자)
  const v = { ...base, updatedAt: nowIso() };
  if (S.hk) { v.data = await encryptDataWith(S.dek, { ...S.data, history: [] }); v.hist = await encryptDataWith(S.hk, S.data.history || []); }
  else v.data = await encryptData(S.data);
  if (S.gk) v.gdata = await encryptDataWith(S.gk, redact(S.data));
  return v;
}
async function encryptData(obj) { const { iv, ct } = await aesEnc(S.dek, await gzip(enc.encode(JSON.stringify(obj))), 'hrv-data'); return { iv: b64.to(iv), ct: b64.to(ct) }; }
async function decryptData(d, key = S.dek) { if (!d || !key) throw new Error('nokey'); return JSON.parse(dec.decode(await gunzip(await aesDec(key, b64.from(d.iv), b64.from(d.ct), 'hrv-data')))); }
async function encryptMedia(id, bytes) { const { iv, ct } = await aesEnc(S.mk, bytes, 'hrv-media:' + id); const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out; }
async function decryptMedia(id, file) { return aesDec(S.mk, file.subarray(0, 12), file.subarray(12), 'hrv-media:' + id); }

// ───────────── state ─────────────
const S = {
  vault: null, vaultSha: null, dek: null, token: '', dekRaw: null, data: null, saved: null, me: null,
  dirty: false, pendingMedia: new Map(), mediaUrl: new Map(), editMode: false, editing: null, lastActive: Date.now(),
};
const IDLE_MS = 30 * 60 * 1000, SKEY = 'hrv-session', DKEY = 'hrv-draft';
const $ = (s, el = document) => el.querySelector(s), $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => [...rand(5)].map(b => b.toString(16).padStart(2, '0')).join('');
const canEdit = () => S.me && (S.me.role === 'admin' || S.me.role === 'editor');
const isAdmin = () => S.me && S.me.role === 'admin';
const nowIso = () => new Date().toISOString();
const fmtDate = iso => { const d = new Date(iso); return isNaN(d) ? iso : d.toLocaleString('ko-KR', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }); };
const ROLE = { admin: '관리자', editor: '편집자', practitioner: '실무자', viewer: '열람자' };
const canOpenSettings = () => S.me && (S.me.role === 'admin' || S.me.role === 'editor'); // 열람자·실무자는 설정 화면 없음
const canSeeHistory = () => S.me && (S.me.role === 'admin' || S.me.role === 'editor');
const isLegacy = () => !S.keySet || S.keySet.legacy;

function toast(msg, err) { const t = $('#toast'); t.textContent = msg; t.className = 'toast' + (err ? ' err' : ''); t.hidden = false; clearTimeout(t._h); t._h = setTimeout(() => t.hidden = true, err ? 5000 : 2400); }

// ───────────── markdown (escape-first, safe subset) ─────────────
function inline(s) {
  s = esc(s);
  const codes = [];
  s = s.replace(/`([^`]+)`/g, (_, c) => { codes.push(c); return '\u0000' + (codes.length - 1) + '\u0000'; });
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[^*])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>');
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+|mailto:[^\s)]+)\)/g, (_, t, u) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${t}</a>`);
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (_, p, u) => `${p}<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
  s = s.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[i]}</code>`);
  return s;
}
function md(src) {
  const lines = String(src || '').replace(/\r/g, '').split('\n');
  let out = '', i = 0;
  const isList = l => /^\s*([-*]|\d+[.)])\s+/.test(l);
  while (i < lines.length) {
    const l = lines[i];
    if (/^```/.test(l)) {
      const buf = []; i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++; out += `<pre><button class="btn small copy-pre" data-copy-pre>복사</button><code>${esc(buf.join('\n'))}</code></pre>`; continue;
    }
    if (/^\s*\|/.test(l) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
      const row = r => r.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
      const head = row(l); i += 2; const rows = [];
      while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(row(lines[i++]));
      out += `<div class="tbl"><table><thead><tr>${head.map(h => `<th>${inline(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${head.map((_, k) => `<td>${inline(r[k] || '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
      continue;
    }
    let m;
    if ((m = l.match(/^(#{1,4})\s+(.*)/))) { const lv = Math.min(4, m[1].length + 2); out += `<h${lv}>${inline(m[2])}</h${lv}>`; i++; continue; }
    if (/^>\s?/.test(l)) { const buf = []; while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, '')); out += `<div class="callout">${md(buf.join('\n'))}</div>`; continue; }
    if (isList(l)) {
      const buf = [];
      while (i < lines.length && (isList(lines[i]) || (/^\s{2,}\S/.test(lines[i]) && buf.length))) buf.push(lines[i++]);
      out += renderList(buf); continue;
    }
    if (!l.trim()) { i++; continue; }
    const buf = [];
    while (i < lines.length && lines[i].trim() && !isList(lines[i]) && !/^(```|#{1,4}\s|>)/.test(lines[i]) && !/^\s*\|/.test(lines[i])) buf.push(lines[i++]);
    if (!buf.length) { buf.push(lines[i++]); }
    out += `<p>${buf.map(inline).join('<br>')}</p>`;
  }
  return out;
}
function renderList(lines) {
  const ind = l => l.match(/^\s*/)[0].length;
  const base = ind(lines[0]);
  const ordered = /^\s*\d+[.)]/.test(lines[0]);
  const items = [];
  for (const l of lines) {
    if (ind(l) <= base && /^\s*([-*]|\d+[.)])\s+/.test(l)) items.push({ head: l.replace(/^\s*([-*]|\d+[.)])\s+/, ''), sub: [], n: (l.match(/^\s*(\d+)/) || [])[1] });
    else if (items.length) items[items.length - 1].sub.push(l);
  }
  const start = ordered && items[0].n && items[0].n !== '1' ? ` start="${+items[0].n}"` : '';
  return `<${ordered ? 'ol' : 'ul'}${start}>${items.map(it => {
    const subList = it.sub.filter(x => x.trim());
    let inner = inline(it.head);
    if (subList.length) inner += /^\s*([-*]|\d+[.)])\s+/.test(subList[0]) ? renderList(subList) : '<br>' + subList.map(x => inline(x.trim())).join('<br>');
    return `<li>${inner}</li>`;
  }).join('')}</${ordered ? 'ol' : 'ul'}>`;
}
const plain = s => String(s || '').replace(/[`*|>#]/g, ' ').replace(/\s+/g, ' ');

// ───────────── storage (GitHub Pages + API) ─────────────
const gh = () => ({ ...((S.data && S.data.settings && S.data.settings.github) || {}), token: S.token });
const ghReady = () => { const g = gh(); return !!(g.owner && g.repo && g.token); };
function guessRepo() {
  const m = location.hostname.match(/^([^.]+)\.github\.io$/);
  return m ? { owner: m[1], repo: (location.pathname.split('/').filter(Boolean)[0]) || `${m[1]}.github.io` } : {};
}
async function ghApi(path, opts = {}) {
  const g = gh();
  const res = await fetch(`https://api.github.com/repos/${encodeURIComponent(g.owner)}/${encodeURIComponent(g.repo)}${path}`, {
    ...opts, cache: 'no-store',
    headers: { Authorization: `Bearer ${g.token}`, Accept: opts.raw ? 'application/vnd.github.raw' : 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(opts.headers || {}) },
  });
  return res;
}
async function ghGetFile(path) {
  const r = await ghApi(`/contents/${path}?ref=${encodeURIComponent(gh().branch || 'main')}`);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`GitHub ${r.status}`);
  return r.json();
}
async function ghPut(path, bytes, sha, message) {
  const body = { message, content: b64.to(bytes), branch: gh().branch || 'main' };
  if (sha) body.sha = sha;
  const r = await ghApi(`/contents/${path}`, { method: 'PUT', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
  if (!r.ok) { const e = new Error(`GitHub ${r.status}`); e.status = r.status; e.detail = await r.text(); throw e; }
  return r.json();
}
async function loadVaultPublic() {
  const r = await fetch('vault.json?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('vault.json을 불러오지 못했습니다');
  return r.json();
}
async function fetchMediaBytes(id) {
  if (S.pendingMedia.has(id)) return S.pendingMedia.get(id);
  if (S.shareId) { const r = await fetch(`share/${S.shareId}-${id}.bin`, { cache: 'force-cache' }); if (!r.ok) throw new Error('media ' + r.status); return new Uint8Array(await r.arrayBuffer()); }
  let r = await fetch(`media/${id}.bin?v=${(S.vault && S.vault.kv) || 0}`, { cache: 'force-cache' });
  if (!r.ok && ghReady()) r = await ghApi(`/contents/media/${id}.bin?ref=${encodeURIComponent(gh().branch || 'main')}`, { raw: true });
  if (!r.ok) throw new Error('media ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}
async function mediaUrl(id) {
  if (S.mediaUrl.has(id)) return S.mediaUrl.get(id);
  const p = (async () => {
    let raw;
    try { raw = await decryptMedia(id, await fetchMediaBytes(id)); }
    catch (e) { // right after a key rotation GitHub Pages can still serve the old file for a minute or two
      if (!ghReady() || S.pendingMedia.has(id)) throw e;
      const r = await ghApi(`/contents/media/${id}.bin?ref=${encodeURIComponent(gh().branch || 'main')}`, { raw: true });
      if (!r.ok) throw e;
      raw = await decryptMedia(id, new Uint8Array(await r.arrayBuffer()));
    }
    return URL.createObjectURL(new Blob([raw], { type: sniffType(raw) }));
  })();
  S.mediaUrl.set(id, p); p.catch(() => S.mediaUrl.delete(id));
  return p;
}
function sniffType(u) { if (u[0] === 0x89) return 'image/png'; if (u[0] === 0xff) return 'image/jpeg'; if (u[8] === 0x57 && u[9] === 0x45) return 'image/webp'; return 'image/*'; }

// ───────────── session ─────────────
async function login(id, pw) {
  const h = await userHash(id);
  const u = S.vault.users.find(x => x.h === h);
  await new Promise(r => setTimeout(r, 250));
  if (!u) throw new Error('bad');
  let un;
  try { un = await unlockUser(u, pw); } catch { throw new Error('bad'); }
  S.token = un.token;
  await openWith(un.raw, h);
  if (S.pendingRemote) { // the published copy is behind a key rotation: unlock the newest copy instead
    const remote = S.pendingRemote; S.pendingRemote = null;
    const u2 = remote.users.find(x => x.h === h); if (!u2) throw new Error('bad');
    try { un = await unlockUser(u2, pw); } catch { throw new Error('bad'); }
    S.vault = remote; S.token = un.token || S.token; await openWith(un.raw, h);
  }
  // migrate: a token kept in the shared (all-users) data moves into this admin's own password-locked slot
  const shared = S.data.settings && S.data.settings.github && S.data.settings.github.token;
  if (shared && S.me.role === 'admin') {
    if (!S.token) S.token = shared;
    S.vault.users = await Promise.all(S.vault.users.map(async x => x.h === h ? await wrapForUserKey(h, pw, un.raw, S.token) : x));
    delete S.data.settings.github.token;
    S.migrated = true;
  }
  if (S.me.role === 'admin' && !S.keySet.legacy && !S.keySet.h) {
    S.keySet.h = rand(32); S.hk = await importDek(S.keySet.h);
    const bytes = keyBytesFor(S.keySet, 'admin'); S.keyRaw = bytes;
    S.vault.users = await Promise.all(S.vault.users.map(async x => x.h === h ? await wrapForUserKey(h, pw, bytes, S.token) : x));
    persistSession(); S.migrated = true;
  }
}
function persistSession() { if (S.keyRaw && S.me) sessionStorage.setItem(SKEY, JSON.stringify({ k: b64.to(S.keyRaw), h: S.me.h, tok: S.token, g: (S.data.settings || {}).github, t: Date.now() })); }
async function openWith(raw, h) {
  await setKeys(raw);
  S.data = await readData(S.vault);
  S.saved = JSON.stringify(S.data);
  const meta = (S.data.users || []).find(x => x.h === h) || { h, id: '?', name: '사용자', role: 'viewer' };
  S.me = S.dek ? meta : { ...meta, role: 'viewer' };
  if (!canSeeHistory()) S.data.history = [];
  persistSession();
  // freshness: GitHub Pages can lag a minute behind a save — prefer the API copy if connected
  if (ghReady()) {
    try {
      const f = await ghGetFile('vault.json');
      if (f) {
        S.vaultSha = f.sha;
        const remote = JSON.parse(dec.decode(b64.from(f.content.replace(/\n/g, ''))));
        if (remote.data.iv !== S.vault.data.iv) {
          let fresh; try { fresh = await readData(remote); } catch { S.pendingRemote = remote; }
          if (fresh) { S.vault = remote; S.data = fresh; S.saved = JSON.stringify(S.data); const mm = (S.data.users || []).find(x => x.h === h); if (mm) S.me = S.dek ? mm : { ...mm, role: 'viewer' }; }
        }
      }
    } catch (e) { console.warn(e); }
  }
}
function logout(reason) {
  sessionStorage.removeItem(SKEY);
  S.mediaUrl.forEach(p => p.then(u => URL.revokeObjectURL(u)).catch(() => {}));
  location.hash = '';
  location.reload();
  if (reason) console.info(reason);
}
let lastPersist = 0;
['click', 'keydown', 'scroll', 'touchstart'].forEach(ev => addEventListener(ev, () => { S.lastActive = Date.now(); if (S.lastActive - lastPersist > 30000) { lastPersist = S.lastActive; persistSession(); } }, { passive: true, capture: true }));
setInterval(() => {
  if (S.me && !S.shareId && Date.now() - S.lastActive > IDLE_MS) { if (S.dirty) saveDraft(); logout('idle'); }
}, 30000);

// drafts (encrypted, text only)
async function saveDraft() {
  if (!S.dek) return;
  try { const d = await encryptData(S.data); localStorage.setItem(DKEY, JSON.stringify({ base: S.vault.data.iv, ...d, at: nowIso() })); } catch (e) { console.warn(e); }
}
let draftTimer;
function markDirty(action) {
  if (action) { S.data.history = S.data.history || []; S.data.history.unshift({ at: nowIso(), user: S.me.name || S.me.id, action }); S.data.history = S.data.history.slice(0, 300); }
  S.dirty = JSON.stringify(S.data) !== S.saved || S.pendingMedia.size > 0;
  $('#savebar').hidden = !S.dirty;
  clearTimeout(draftTimer); draftTimer = setTimeout(saveDraft, 800);
  if (S.dirty && ghReady()) scheduleAutosave();
}
// changes outside the section editor (order, delete, checklist…) are saved automatically shortly after the last change
let autoTimer, saving = false;
function scheduleAutosave(ms = 2500) {
  clearTimeout(autoTimer);
  autoTimer = setTimeout(async () => {
    if (!S.dirty || !ghReady()) return;
    if (S.editing || saving || !$('#modal').hidden) return scheduleAutosave(2000);
    await saveAll();
  }, ms);
}
addEventListener('beforeunload', e => { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } });

// ───────────── save ─────────────
async function saveAll() {
  if (!ghReady()) { openGithubHelp(); return false; }
  if (saving) return false;
  saving = true; clearTimeout(autoTimer);
  const btn = $('#saveBtn'); btn.disabled = true; btn.textContent = '저장 중…'; $('#saveMsg').textContent = 'GitHub에 저장하는 중…';
  try {
    const cur = await ghGetFile('vault.json');
    if (cur) {
      const remote = JSON.parse(dec.decode(b64.from(cur.content.replace(/\n/g, ''))));
      if ((remote.kv || '') !== (S.vault.kv || '')) { // someone rotated the key: never write old-key data over it
        await confirmModal('보안 키가 교체되었습니다', '다른 곳에서 보안 키가 교체되어 이 창의 내용은 저장할 수 없습니다. 다시 로그인해 주세요.', '다시 로그인');
        S.dirty = false; logout('rotated'); return false;
      }
      if (remote.data.iv !== S.vault.data.iv) {
        const ok = await confirmModal('다른 곳에서 먼저 저장된 내용이 있습니다', '그 사이 다른 사용자(또는 다른 기기)가 저장했습니다. 지금 저장하면 그 변경을 덮어씁니다. 덮어쓰시겠어요? (취소하면 새로고침 후 다시 편집하세요)', '덮어쓰기', true);
        if (!ok) return false;
      }
    }
    for (const [id, bytes] of S.pendingMedia) {
      await ghPut(`media/${id}.bin`, bytes, null, `media: ${id}`);
    }
    if (S.dek && (S.data.shares || []).length) await syncShares(JSON.parse(S.saved || '{}'));
    const vault = await sealVault(S.vault);
    const res = await ghPut('vault.json', enc.encode(JSON.stringify(vault)), cur && cur.sha, `update by ${S.me.id} · ${new Date().toLocaleString('ko-KR')}`);
    S.vault = vault; S.vaultSha = res.content.sha; S.saved = JSON.stringify(S.data); S.pendingMedia.clear();
    localStorage.removeItem(DKEY);
    markDirty();
    toast('저장했습니다. 다른 기기에는 1~2분 뒤 반영됩니다.');
    return true;
  } catch (e) {
    console.error(e);
    toast(e.status === 401 || e.status === 403 ? 'GitHub 토큰 권한을 확인하세요 (설정)' : '저장 실패: ' + e.message, true);
    return false;
  } finally { saving = false; btn.disabled = false; btn.textContent = 'GitHub에 저장'; $('#saveMsg').textContent = '저장되지 않은 변경이 있습니다'; }
}
async function saveVaultOnly(msg) { // used for user/password changes — same path
  markDirty(msg); return saveAll();
}

// ───────────── modal helpers ─────────────
function modal(html, onMount) {
  const back = $('#modal'), box = $('.modal', back); box.innerHTML = html; back.hidden = false;
  const close = () => { back.hidden = true; box.innerHTML = ''; };
  back.onclick = e => { if (e.target === back) close(); };
  onMount && onMount(box, close);
  const f = box.querySelector('input,button'); f && f.focus();
  return close;
}
function confirmModal(title, body, okText = '확인', danger) {
  return new Promise(res => modal(`<h2>${esc(title)}</h2><p>${esc(body)}</p><div class="actions"><button class="btn" data-x>취소</button><button class="btn ${danger ? 'danger' : 'primary'}" data-ok>${esc(okText)}</button></div>`,
    (box, close) => { box.querySelector('[data-x]').onclick = () => { close(); res(false); }; box.querySelector('[data-ok]').onclick = () => { close(); res(true); }; }));
}
function openGithubHelp() {
  modal(`<h2>GitHub 연결이 필요합니다</h2><p>변경 내용을 저장하려면 관리자가 <b>설정 → GitHub 연결</b>에서 저장소 쓰기 토큰을 등록해야 합니다. 그 전까지 변경 내용은 이 브라우저에 암호화된 임시본으로만 보관됩니다.</p>
  <div class="actions"><button class="btn" data-x>닫기</button>${isAdmin() ? '<a class="btn primary" href="#/settings" data-x>설정으로</a>' : ''}</div>`,
    (box, close) => $$('[data-x]', box).forEach(b => b.onclick = close));
}

// ───────────── layout ─────────────
function sheetById(id) { return S.data.sheets.find(s => s.id === id); }
function renderSidebar() {
  const groups = ['인사', '총무'];
  const route = location.hash;
  let h = `<nav class="nav nav-home"><a href="#/" class="${route === '' || route === '#/' ? 'active' : ''}"><span>홈 · 월간 흐름</span></a>${canSeeBooks() ? `<a href="#/att" class="${route.startsWith('#/att') ? 'active' : ''}"><span>월 근태현황</span></a><a href="#/ledger" class="${route.startsWith('#/ledger') ? 'active' : ''}"><span>연차사용대장</span><i class="nbadge" id="ibxN" ${inboxCount() ? '' : 'hidden'}>${inboxCount() || ''}</i></a>` : ''}</nav>`;
  for (const g of groups) {
    const list = S.data.sheets.filter(s => s.group === g);
    h += `<div class="nav-group"><div class="nav-head"><span><i class="dot" style="background:${g === '인사' ? 'var(--hr)' : 'var(--ga)'}"></i>${g}</span>${S.editMode ? `<button class="btn small" data-add-sheet="${g}">+ 추가</button>` : `<span>${list.length}</span>`}</div><nav class="nav">`;
    h += list.map(s => `<a href="#/s/${esc(s.id)}" class="${route === '#/s/' + s.id ? 'active' : ''}"><span>${esc(s.title)}</span><small>${esc(s.cycle || '')}</small></a>`).join('');
    h += `</nav></div>`;
  }
  $('#sidebar').innerHTML = h;
  $$('[data-add-sheet]').forEach(b => b.onclick = () => addSheet(b.dataset.addSheet));
}
function renderUser() {
  $('#userBtn').textContent = `${S.me.name || S.me.id} · ${ROLE[S.me.role] || ''}`;
  $('#editToggleWrap').hidden = !canEdit();
  $('#historyLink').hidden = !canSeeHistory();
  $('#settingsLink').hidden = !canOpenSettings();
  $('#editToggle').checked = S.editMode;
}

// ───────────── views ─────────────
function route() {
  const hash = location.hash.replace(/^#/, '') || '/';
  S.editing = null;
  renderSidebar();
  $('#sidebar').classList.remove('open');
  const v = $('#view');
  let m;
  if ((m = hash.match(/^\/s\/([^/?#]+)(?:\/(.+))?/))) renderSheet(decodeURIComponent(m[1]), m[2]);
  else if (hash.startsWith('/search')) renderSearch(decodeURIComponent((hash.split('q=')[1] || '')));
  else if (hash === '/att') { const ms = attMonths(), now = isoD(new Date()).slice(0, 7), to = ms.includes(now) ? now : ms.filter(x => x < now).pop() || ms[0]; canSeeBooks() && to ? location.replace('#/att/' + to) : canSeeBooks() ? location.replace('#/s/attendance') : denyBooks(); }
  else if ((m = hash.match(/^\/att\/(\d{4}-\d{2})(?:\/(\d{1,2}))?$/))) { renderAtt(m[1], m[2]); m = null; }
  else if ((m = hash.match(/^\/ledger(?:\/(\d{4})(?:\/(\d{1,2}))?)?$/))) { renderLedger(m[1], m[2]); m = null; }
  else if (hash === '/history') canSeeHistory() ? renderHistory() : ($('#view').innerHTML = '<div class="wrap"><div class="page-head"><h1>접근 권한이 없습니다</h1><p class="summary">변경 이력은 관리자·편집자만 볼 수 있습니다. <a href="#/">홈으로</a></p></div></div>');
  else if (hash === '/settings') canOpenSettings() ? renderSettings() : ($('#view').innerHTML = '<div class="wrap"><div class="page-head"><h1>접근 권한이 없습니다</h1><p class="summary">설정은 관리자·편집자만 열 수 있습니다. 비밀번호 변경은 관리자에게 요청해 주세요. <a href="#/">홈으로</a></p></div></div>');
  else renderHome();
  if (!m || !m[2]) v.scrollTop = 0;
  // keep the caret in the search box while typing; elsewhere move focus to the page for keyboard users
  if (document.activeElement !== $('#searchInput')) v.focus({ preventScroll: true });
}

function contractExpiries() {
  const c = sheetById('contracts'); if (!c) return [];
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const out = [];
  for (const sec of c.sections) for (const line of (sec.body || '').split('\n')) {
    if (!/^\s*\|/.test(line)) continue;
    const m = line.match(/(\d{4}-\d{2}-\d{2})\s*~\s*(\d{4}-\d{2}-\d{2})/); if (!m) continue;
    const cells = line.trim().replace(/^\||\|$/g, '').split('|').map(x => x.trim());
    const end = new Date(m[2] + 'T00:00:00'); const days = Math.round((end - today) / 864e5);
    const note = cells[4] || '';
    out.push({ name: cells[1], what: cells[2], end: m[2], days, note });
  }
  return out.filter(x => x.days <= 90 && !/1개월씩/.test(x.note)).sort((a, b) => a.days - b.days);
}

function renderHome() {
  const d = S.data;
  const today = new Date();
  const periods = [...new Set(d.schedule.map(x => x.period))];
  const exp = contractExpiries();
  const done = d.checklist.filter(x => x.done).length;
  const pct = d.checklist.length ? Math.round(done / d.checklist.length * 100) : 0;
  const tile = s => `<a class="tile ${s.group === '총무' ? 'ga' : ''}" href="#/s/${esc(s.id)}"><b>${esc(s.title)}</b><small>${esc(s.cycle || '')}</small></a>`;
  const mustChange = S.me.mustChange;
  $('#view').innerHTML = `<div class="wrap">
    ${mustChange && isAdmin() ? `<div class="warn-banner">초기 비밀번호를 사용 중입니다. <a href="#/settings">설정에서 비밀번호를 변경</a>해 주세요.${isAdmin() && !ghReady() ? ' (변경 내용 저장을 위해 GitHub 연결을 먼저 해 주세요.)' : ''}</div>` : ''}
    ${isAdmin() && !d.keyRotatedAt ? '<div class="warn-banner"><b>보안 조치 필요:</b> 저장소의 이전 기록 때문에 초기 비밀번호로 지금 내용이 열릴 수 있습니다. <a href="#/settings">설정 → 보안 키 교체</a>를 실행해 주세요.</div>' : ''}
    ${S.editMode ? `<div class="edit-banner">편집 모드 — ${ghReady() ? '섹션 편집 후 <b>저장</b>을 누르면 바로 반영되고, 순서 변경·삭제·체크리스트는 자동 저장됩니다.' : '아직 GitHub 연결 전이라 변경 내용이 이 기기에만 보관됩니다. 설정에서 연결해 주세요.'}</div>` : ''}
    <section class="hero"><div class="date">${today.toLocaleDateString('ko-KR', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' })}</div>
      <h1>${esc(d.title || '인사총무 인수인계')}</h1><div class="md">${md(d.intro)}</div>
      ${S.editMode ? '<p><button class="btn small" id="editIntro">소개 편집</button></p>' : ''}</section>
    ${inboxHtml()}
    <div class="grid2">
      <div class="card"><h2>월간 업무 흐름 <span class="count">${d.schedule.length}건</span>${S.editMode ? '<button class="btn small" id="editSched">편집</button>' : ''}</h2>
        <ul class="timeline">${periods.map(p => d.schedule.filter(x => x.period === p).map((x, i) => `<li><span class="when">${i ? '' : esc(p)}</span><a href="#/s/${esc(x.sheet)}">${esc(x.task)}</a></li>`).join('')).join('')}</ul></div>
      <div>
        <div class="card expiry" style="margin-bottom:14px"><h2>계약 만료 90일 이내 <span class="count">${exp.length}건</span></h2>
          ${exp.length ? `<ul>${exp.map(x => `<li><div>${esc(x.name)}<small>${esc(x.what)} · ${esc(x.end)}</small></div><span class="d ${x.days < 0 ? 'over' : x.days <= 30 ? 'soon' : ''}">${x.days < 0 ? `만료 ${-x.days}일 경과` : x.days === 0 ? '오늘 만료' : `D-${x.days}`}</span></li>`).join('')}</ul>` : '<p class="muted">90일 이내 만료 예정인 계약이 없습니다.</p>'}
          <p class="fine" style="margin:8px 0 0"><a href="#/s/contracts">계약연장 페이지</a>의 표에서 자동으로 계산합니다.</p></div>
        <div class="card"><h2>인수인계 체크리스트 <span class="count">${done}/${d.checklist.length}</span>${S.editMode ? '<button class="btn small" id="addCheck">+ 항목</button>' : ''}</h2>
          <div class="progress"><i style="width:${pct}%"></i></div>
          <ul class="checklist">${d.checklist.map(c => `<li class="${c.done ? 'done' : ''}"><input type="checkbox" data-check="${esc(c.id)}" ${c.done ? 'checked' : ''} ${canEdit() ? '' : 'disabled'} aria-label="완료"><span>${esc(c.text)}</span>${S.editMode ? `<button class="icon-btn rm" data-rmcheck="${esc(c.id)}" aria-label="삭제">✕</button>` : ''}</li>`).join('')}</ul></div>
      </div>
    </div>
    <div class="home-sec-title">인사</div><div class="tiles">${d.sheets.filter(s => s.group === '인사').map(tile).join('')}</div>
    <div class="home-sec-title">총무</div><div class="tiles">${d.sheets.filter(s => s.group === '총무').map(tile).join('')}</div>
  </div>`;
  drawInbox();
  $$('[data-check]').forEach(cb => cb.onchange = () => { const c = d.checklist.find(x => x.id === cb.dataset.check); c.done = cb.checked; markDirty(`체크리스트 ${cb.checked ? '완료' : '해제'}: ${c.text}`); renderHome(); });
  $$('[data-rmcheck]').forEach(b => b.onclick = () => { const c = d.checklist.find(x => x.id === b.dataset.rmcheck); d.checklist = d.checklist.filter(x => x !== c); markDirty(`체크리스트 삭제: ${c.text}`); renderHome(); });
  const ac = $('#addCheck'); if (ac) ac.onclick = () => promptModal('체크리스트 항목 추가', '할 일', '', v => { d.checklist.push({ id: uid(), text: v, done: false }); markDirty(`체크리스트 추가: ${v}`); renderHome(); });
  const ei = $('#editIntro'); if (ei) ei.onclick = () => textModal('홈 소개 편집', d.intro, v => { d.intro = v; markDirty('홈 소개 수정'); renderHome(); });
  const es = $('#editSched'); if (es) es.onclick = editSchedule;
}

function promptModal(title, label, val, cb) {
  modal(`<h2>${esc(title)}</h2><label>${esc(label)}<input id="pmv" value="${esc(val)}"></label><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>확인</button></div>`, (box, close) => {
    box.querySelector('[data-x]').onclick = close;
    const ok = () => { const v = $('#pmv', box).value.trim(); if (v) { close(); cb(v); } };
    box.querySelector('[data-ok]').onclick = ok; $('#pmv', box).onkeydown = e => { if (e.key === 'Enter') ok(); };
  });
}
function textModal(title, val, cb) {
  modal(`<h2>${esc(title)}</h2><textarea id="tmv" rows="12" style="font-family:var(--mono);font-size:13.5px">${esc(val)}</textarea><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>적용</button></div>`, (box, close) => {
    box.querySelector('[data-x]').onclick = close; box.querySelector('[data-ok]').onclick = () => { cb($('#tmv', box).value); close(); };
  });
  $('#modal .modal').style.maxWidth = '720px';
}
function editSchedule() {
  const d = S.data;
  const opts = d.sheets.map(s => `<option value="${esc(s.id)}">${esc(s.group)} · ${esc(s.title)}</option>`).join('');
  const rowHtml = x => `<div class="srow" style="grid-template-columns:1fr 2fr 1.2fr auto"><input data-f="period" value="${esc(x.period)}" placeholder="시기"><input data-f="task" value="${esc(x.task)}" placeholder="할 일"><select data-f="sheet">${opts}</select><button class="icon-btn" data-rm>✕</button></div>`;
  modal(`<h2>월간 업무 흐름 편집</h2><p class="fine">같은 '시기' 이름끼리 묶여 표시됩니다. 위에서부터 순서대로 보입니다.</p><div class="sec-rows" id="schedRows">${d.schedule.map(rowHtml).join('')}</div><button class="btn small" id="schedAdd">+ 행 추가</button><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>적용</button></div>`, (box, close) => {
    $('#modal .modal').style.maxWidth = '760px';
    const rows = $('#schedRows', box);
    $$('.srow', rows).forEach((r, i) => { $('select', r).value = d.schedule[i].sheet; });
    rows.onclick = e => { if (e.target.matches('[data-rm]')) e.target.closest('.srow').remove(); };
    $('#schedAdd', box).onclick = () => rows.insertAdjacentHTML('beforeend', rowHtml({ period: '', task: '', sheet: d.sheets[0].id }));
    box.querySelector('[data-x]').onclick = close;
    box.querySelector('[data-ok]').onclick = () => {
      d.schedule = $$('.srow', rows).map(r => ({ period: $('[data-f=period]', r).value.trim(), task: $('[data-f=task]', r).value.trim(), sheet: $('[data-f=sheet]', r).value })).filter(x => x.task);
      markDirty('월간 업무 흐름 수정'); close(); renderHome();
    };
  });
}

function sectionHtml(s, sec, idx) {
  const editable = S.editMode;
  const tools = editable ? `<span class="sec-tools"><button class="icon-btn" data-act="up" title="위로">↑</button><button class="icon-btn" data-act="down" title="아래로">↓</button><button class="btn small" data-act="edit">편집</button><button class="icon-btn" data-act="del" title="삭제">🗑</button></span>` : '';
  const num = sec.kind === 'step' ? `<span class="num">${String(idx + 1).padStart(2, '0')}</span>` : '';
  return `<section class="section ${sec.kind}" id="sec-${esc(sec.id)}" data-sec="${esc(sec.id)}">
    <h2>${num}${esc(sec.title)}${tools}</h2>
    <div class="md">${md(sec.body)}</div>
    ${secretsHtml(sec.secrets)}
    ${sec.images && sec.images.length ? `<div class="gallery">${sec.images.map(id => `<figure data-img="${esc(id)}"><span class="ph">불러오는 중…</span></figure>`).join('')}</div>` : ''}
  </section>`;
}
function secretsHtml(list) {
  if (!list || !list.length) return '';
  return `<div class="secrets"><div class="secrets-head">🔒 계정 정보 <span style="font-weight:400">— ${S.me && S.me.role === 'viewer' ? '열람자 계정에는 비밀번호가 공개되지 않습니다' : '비밀번호는 눈 아이콘으로 표시'}</span></div>${list.map((k, i) => `
    <div class="secret"><div class="svc">${esc(k.service)}${k.url ? `<a href="${esc(/^https?:\/\//.test(k.url) ? k.url : 'http://' + k.url)}" target="_blank" rel="noopener noreferrer">${esc(k.url)}</a>` : ''}${k.note ? `<small>${esc(k.note)}</small>` : ''}</div>
      <div class="field">${k.id ? `<span class="lbl">ID</span><code>${esc(k.id)}</code><button class="icon-btn" data-copy="${esc(k.id)}" title="복사">⧉</button>` : ''}</div>
      <div class="field">${k.hidden || (k.pw && S.me && S.me.role === 'viewer') ? `<span class="lbl">PW</span><code class="pw-hidden">🔒 비공개</code>` : k.pw ? `<span class="lbl">PW</span><code data-pw="${esc(k.pw)}">••••••••</code><button class="icon-btn" data-reveal title="보기">👁</button><button class="icon-btn" data-copy="${esc(k.pw)}" title="복사">⧉</button>` : ''}</div>
    </div>`).join('')}</div>`;
}
function wireCommon(root) {
  $$('[data-copy]', root).forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText(b.dataset.copy); toast('복사했습니다'); } catch { toast('복사 실패', true); } });
  $$('[data-copy-pre]', root).forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText(b.nextElementSibling.textContent); toast('복사했습니다'); } catch { toast('복사 실패', true); } });
  $$('[data-reveal]', root).forEach(b => b.onclick = () => { const c = b.previousElementSibling; const shown = c.textContent !== '••••••••'; c.textContent = shown ? '••••••••' : c.dataset.pw; if (!shown) setTimeout(() => { c.textContent = '••••••••'; }, 15000); });
  $$('[data-img]', root).forEach(async fig => {
    try { const url = await mediaUrl(fig.dataset.img); fig.innerHTML = `<img src="${url}" alt="" loading="lazy">` + (fig.dataset.rm != null ? '<button class="rm">삭제</button>' : ''); }
    catch (e) { fig.innerHTML = '<span class="ph">이미지를 불러오지 못했습니다</span>'; }
    fig.onclick = e => { if (e.target.closest('.rm')) return; const img = $('img', fig); if (img) openLightbox(img.src); };
  });
}
function openLightbox(src) { const lb = $('#lightbox'); $('img', lb).src = src; lb.hidden = false; lb.onclick = () => lb.hidden = true; }

function renderSheet(id, anchor) {
  const s = sheetById(id);
  if (!s) { $('#view').innerHTML = '<div class="wrap"><p>페이지를 찾을 수 없습니다. <a href="#/">홈으로</a></p></div>'; return; }
  let stepIdx = 0;
  const secs = s.sections.map(sec => sectionHtml(s, sec, sec.kind === 'step' ? stepIdx++ : 0)).join('');
  $('#view').innerHTML = `<div class="wrap">
    ${S.shareId ? '<div class="edit-banner share-banner">공유 링크로 보는 화면입니다. 계정 비밀번호는 표시되지 않습니다.</div>' : `<div class="crumbs"><a href="#/">홈</a> / ${esc(s.group)}</div>`}
    ${S.editMode ? `<div class="edit-banner">편집 모드 — ${ghReady() ? '섹션 편집 후 <b>저장</b>을 누르면 바로 반영되고, 순서 변경·삭제는 자동 저장됩니다.' : '아직 GitHub 연결 전이라 변경 내용이 이 기기에만 보관됩니다. 설정에서 연결해 주세요.'}</div>` : ''}
    <div class="page-head"><h1>${esc(s.title)}${isAdmin() && !S.shareId && SHAREABLE.includes(s.id) && !S.editMode ? `<span class="head-actions"><button class="btn small" id="shareBtn">🔗 공유 링크</button></span>` : ''}${S.editMode ? `<span class="head-actions"><button class="btn small" id="metaEdit">정보 편집</button><button class="btn small danger" id="sheetDel">페이지 삭제</button></span>` : ''}</h1>
      ${s.summary ? `<p class="summary">${esc(s.summary)}</p>` : ''}
      <div class="chips"><span class="chip ${s.group === '총무' ? 'ga' : ''}">${esc(s.group)}</span>${s.cycle ? `<span class="chip cycle">🗓 ${esc(s.cycle)}</span>` : ''}</div></div>
    ${s.sections.length > 2 ? `<nav class="toc">${s.sections.map(x => `<a href="#/s/${esc(s.id)}/${esc(x.id)}" class="${x.kind === 'memo' ? 'memo' : ''}">${esc(x.title)}</a>`).join('')}</nav>` : ''}
    ${s.id === 'attendance' ? booksPanel() + attendanceCalcHtml() : ''}
    ${s.id === 'leave' && canSeeBooks() ? '<p><a class="btn small" href="#/ledger">연차사용대장 열기 →</a></p>' : ''}
    ${s.id === 'leave' ? leaveCalcHtml() : ''}
    <div id="secs">${secs}</div>
    ${S.editMode ? `<div class="add-sec"><button class="btn" data-add="step">+ 절차 섹션</button><button class="btn" data-add="info">+ 참고 섹션</button><button class="btn" data-add="memo">+ 메모 섹션</button></div>` : ''}
  </div>`;
  wireCommon($('#view'));
  if (s.id === 'attendance') { wireBooksPanel(); wireAttendanceCalc(); }
  if (s.id === 'leave') wireLeaveCalc();
  if (anchor) { const el = document.getElementById('sec-' + anchor); el && el.scrollIntoView({ block: 'start' }); }
  $$('#view .toc a').forEach(a => a.onclick = e => { e.preventDefault(); const el = document.getElementById('sec-' + a.getAttribute('href').split('/').pop()); el && el.scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  if ($('#shareBtn')) $('#shareBtn').onclick = () => shareModal(s);
  if (!S.editMode) return;
  $$('.section [data-act]').forEach(b => b.onclick = () => {
    const secId = b.closest('[data-sec]').dataset.sec, i = s.sections.findIndex(x => x.id === secId), sec = s.sections[i];
    const act = b.dataset.act;
    if (act === 'edit') return openEditor(s, sec);
    if (act === 'up' && i > 0) { [s.sections[i - 1], s.sections[i]] = [s.sections[i], s.sections[i - 1]]; markDirty(`${s.title}: 섹션 순서 변경`); }
    if (act === 'down' && i < s.sections.length - 1) { [s.sections[i + 1], s.sections[i]] = [s.sections[i], s.sections[i + 1]]; markDirty(`${s.title}: 섹션 순서 변경`); }
    if (act === 'del') return confirmModal('섹션 삭제', `"${sec.title}" 섹션을 삭제할까요? 저장 전에는 되돌리기로 복구할 수 있습니다.`, '삭제', true).then(ok => { if (ok) { s.sections.splice(i, 1); markDirty(`${s.title}: "${sec.title}" 섹션 삭제`); renderSheet(s.id); } });
    renderSheet(s.id);
  });
  $$('[data-add]').forEach(b => b.onclick = () => {
    const kind = b.dataset.add;
    const sec = { id: uid(), title: kind === 'memo' ? '메모' : '새 섹션', kind, body: '', images: [], secrets: [] };
    s.sections.push(sec); openEditor(s, sec, true);
  });
  $('#metaEdit').onclick = () => editMeta(s);
  $('#sheetDel').onclick = () => confirmModal('페이지 삭제', `"${s.title}" 페이지 전체를 삭제할까요?`, '삭제', true).then(ok => { if (ok) { S.data.sheets = S.data.sheets.filter(x => x !== s); markDirty(`"${s.title}" 페이지 삭제`); location.hash = '#/'; } });
}

function editMeta(s, isNew) {
  modal(`<h2>${isNew ? '새 업무 페이지' : '페이지 정보 편집'}</h2>
    <label>업무명<input id="mTitle" value="${esc(s.title)}"></label>
    <label>분류<select id="mGroup"><option>인사</option><option>총무</option></select></label>
    <label>주기 · 시기<input id="mCycle" value="${esc(s.cycle || '')}" placeholder="예: 익월 5일까지 기안"></label>
    <label>한 줄 요약<textarea id="mSum" rows="3">${esc(s.summary || '')}</textarea></label>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>적용</button></div>`, (box, close) => {
    $('#mGroup', box).value = s.group;
    box.querySelector('[data-x]').onclick = () => { close(); if (isNew) { S.data.sheets = S.data.sheets.filter(x => x !== s); } };
    box.querySelector('[data-ok]').onclick = () => {
      const t = $('#mTitle', box).value.trim(); if (!t) return;
      Object.assign(s, { title: t, group: $('#mGroup', box).value, cycle: $('#mCycle', box).value.trim(), summary: $('#mSum', box).value.trim() });
      markDirty(isNew ? `"${t}" 페이지 추가` : `"${t}" 페이지 정보 수정`); close();
      if (isNew) location.hash = '#/s/' + s.id; else route();
    };
  });
}
function addSheet(group) {
  const s = { id: 'p-' + uid(), title: '', group, cycle: '', summary: '', sections: [] };
  S.data.sheets.push(s); editMeta(s, true);
}

// section editor
function openEditor(sheet, sec, isNew) {
  const el = document.getElementById('sec-' + sec.id);
  const draft = { title: sec.title, kind: sec.kind, body: sec.body, secrets: (sec.secrets || []).map(x => ({ ...x })), images: [...(sec.images || [])] };
  const box = document.createElement('div'); box.className = 'editor'; box.id = 'sec-' + sec.id;
  const secRow = k => `<div class="srow"><input data-f="service" value="${esc(k.service)}" placeholder="서비스명"><input data-f="id" value="${esc(k.id)}" placeholder="ID"><input data-f="pw" value="${esc(k.pw)}" placeholder="비밀번호" type="password" autocomplete="new-password"><input data-f="url" value="${esc(k.url)}" placeholder="URL"><input data-f="note" value="${esc(k.note)}" placeholder="메모"><button class="icon-btn" data-rm>✕</button></div>`;
  box.innerHTML = `
    <div class="row"><label>섹션 제목<input id="eTitle" value="${esc(draft.title)}"></label>
      <label style="flex:0 0 160px">유형<select id="eKind"><option value="step">절차</option><option value="info">참고</option><option value="memo">회의 메모</option></select></label></div>
    <div class="tabs"><button class="btn small on" data-tab="write">작성</button><button class="btn small" data-tab="preview">미리보기</button>
      <span class="hint">- 목록 · 1. 번호 · **굵게** · &gt; 강조 · | 표 | · \`\`\` 양식 블록</span></div>
    <textarea id="eBody" spellcheck="false">${esc(draft.body)}</textarea><div class="preview md" hidden></div>
    <h3>🔒 계정 정보 (비밀번호는 화면에서 가려지고, 저장 시 암호화)</h3>
    <div class="sec-rows" id="eSecrets">${draft.secrets.map(secRow).join('')}</div>
    <button class="btn small" id="eAddSecret">+ 계정 추가</button>
    <h3>이미지</h3>
    <div class="gallery" id="eImgs"></div>
    <div class="dropzone" id="eDrop">이미지를 끌어다 놓거나, 클립보드 스크린샷을 <b>Ctrl+V</b>로 붙여넣거나, <label style="display:inline;color:var(--accent-2);cursor:pointer;font-size:13px">파일 선택<input type="file" id="eFile" accept="image/*" multiple hidden></label></div>
    <div class="actions"><button class="btn" data-cancel>취소</button><button class="btn primary" data-apply>${ghReady() ? '저장' : '적용'}</button></div>`;
  el.replaceWith(box);
  $('#eKind', box).value = draft.kind;
  box.scrollIntoView({ block: 'start', behavior: 'smooth' });
  const drawImgs = () => {
    const g = $('#eImgs', box);
    g.innerHTML = draft.images.map(id => `<figure data-img="${esc(id)}" data-rm><span class="ph">…</span></figure>`).join('') || '<span class="fine">이미지 없음</span>';
    wireCommon(g);
    g.onclick = e => { const b = e.target.closest('.rm'); if (b) { const id = b.closest('figure').dataset.img; draft.images = draft.images.filter(x => x !== id); drawImgs(); } };
  };
  drawImgs();
  $$('[data-tab]', box).forEach(t => t.onclick = () => {
    $$('[data-tab]', box).forEach(x => x.classList.toggle('on', x === t));
    const pv = t.dataset.tab === 'preview'; $('#eBody', box).hidden = pv; const p = $('.preview', box); p.hidden = !pv; if (pv) p.innerHTML = md($('#eBody', box).value);
  });
  $('#eAddSecret', box).onclick = () => $('#eSecrets', box).insertAdjacentHTML('beforeend', secRow({}));
  $('#eSecrets', box).onclick = e => { if (e.target.matches('[data-rm]')) e.target.closest('.srow').remove(); };
  const addFiles = async files => {
    for (const f of files) {
      if (!f.type.startsWith('image/')) continue;
      try { const id = 'u' + uid(); const bytes = await shrinkImage(f); S.pendingMedia.set(id, await encryptMedia(id, bytes)); draft.images.push(id); }
      catch (e) { toast('이미지 처리 실패: ' + e.message, true); }
    }
    drawImgs();
  };
  $('#eFile', box).onchange = e => addFiles([...e.target.files]);
  const dz = $('#eDrop', box);
  dz.ondragover = e => { e.preventDefault(); dz.classList.add('over'); };
  dz.ondragleave = () => dz.classList.remove('over');
  dz.ondrop = e => { e.preventDefault(); dz.classList.remove('over'); addFiles([...e.dataTransfer.files]); };
  box.onpaste = e => { const files = [...(e.clipboardData?.files || [])].filter(f => f.type.startsWith('image/')); if (files.length) { e.preventDefault(); addFiles(files); } };
  S.editing = sec.id;
  box.querySelector('[data-cancel]').onclick = () => { if (isNew) sheet.sections = sheet.sections.filter(x => x !== sec); S.editing = null; renderSheet(sheet.id); };
  box.querySelector('[data-apply]').onclick = async () => {
    sec.title = $('#eTitle', box).value.trim() || '제목 없음';
    sec.kind = $('#eKind', box).value;
    sec.body = $('#eBody', box).value;
    sec.secrets = $$('#eSecrets .srow', box).map(r => Object.fromEntries($$('input', r).map(i => [i.dataset.f, i.value.trim()]))).filter(k => k.service || k.id || k.pw);
    sec.images = draft.images;
    S.editing = null;
    clearTimeout(autoTimer);
    markDirty(`${sheet.title}: "${sec.title}" ${isNew ? '추가' : '수정'}`);
    renderSheet(sheet.id, sec.id);
    if (ghReady()) await saveAll();
  };
  $('#eTitle', box).focus();
}
async function shrinkImage(file) {
  const bmp = await createImageBitmap(file);
  const max = 1600, sc = Math.min(1, max / bmp.width);
  const c = document.createElement('canvas'); c.width = Math.round(bmp.width * sc); c.height = Math.round(bmp.height * sc);
  c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
  let blob = await new Promise(r => c.toBlob(r, 'image/webp', 0.8));
  if (!blob || blob.type !== 'image/webp') blob = await new Promise(r => c.toBlob(r, 'image/jpeg', 0.85));
  return new Uint8Array(await blob.arrayBuffer());
}

// ───────────── 근무시간 계산기 (근태 페이지) ─────────────
function attendanceCalcHtml() {
  return `<section class="section calc" id="sec-calc"><h2>근무시간 계산기</h2>
    <p class="fine" style="margin:0 0 10px">세콤 기록을 그대로 붙여넣으세요. 한 줄에 출근·퇴근 시각이 하나씩 있으면 됩니다. 여러 날을 한 번에 넣어도 됩니다. 입력값은 저장되지 않습니다.</p>
    <textarea id="calcIn" rows="3" spellcheck="false" placeholder="출근시간 : 2026-12-08 08:13:00    퇴근시간 : 2026-12-08 18:05:00"></textarea>
    <div class="calc-opts"><label>휴게시간<select id="calcBreak"><option value="0">없음</option><option value="30">30분</option><option value="60" selected>1시간</option><option value="90">1시간 30분</option></select></label>
      <label>기준 근무<select id="calcStd"><option value="480" selected>8시간</option><option value="240">4시간(반차)</option></select></label></div>
    <div id="calcOut"></div></section>`;
}
const hm = m => { const neg = m < 0; m = Math.abs(Math.round(m)); const h = Math.floor(m / 60), mm = m % 60; const t = h ? `${h}시간${mm ? ' ' + mm + '분' : ''}` : `${mm}분`; return (neg ? '-' : '') + t; };
function parseShifts(text) {
  const re = /(\d{4})[-.\/](\d{1,2})[-.\/](\d{1,2})[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?/g;
  const out = [];
  for (const line of text.split(/\n/)) {
    const ts = [...line.matchAll(re)].map(m => new Date(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
    if (ts.length >= 2) out.push({ in: ts[0], out: ts[ts.length - 1] });
  }
  if (!out.length) { // 줄 구분 없이 붙여넣은 경우: 시각을 두 개씩 묶음
    const ts = [...text.matchAll(re)].map(m => new Date(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
    for (let i = 0; i + 1 < ts.length; i += 2) out.push({ in: ts[i], out: ts[i + 1] });
  }
  return out;
}
function nightMinutes(a, b) { // 22:00~06:00 사이 근무(분)
  let n = 0;
  for (let t = new Date(a); t < b; t = new Date(t.getTime() + 60000)) { const h = t.getHours(); if (h >= 22 || h < 6) n++; }
  return n;
}
function wireAttendanceCalc() {
  const run = () => {
    const rows = parseShifts($('#calcIn').value), brk = +$('#calcBreak').value, std = +$('#calcStd').value;
    const out = $('#calcOut');
    if (!rows.length) { out.innerHTML = $('#calcIn').value.trim() ? '<p class="fine">날짜와 시각(예: 2026-12-08 08:13:00)을 두 개 찾지 못했습니다.</p>' : ''; return; }
    const fmt = d => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    const days = ['일', '월', '화', '수', '목', '금', '토'];
    let totStay = 0, totWork = 0;
    const body = rows.map(r => {
      if (r.out <= r.in) return `<tr><td colspan="7">퇴근 시각이 출근보다 빠릅니다: ${esc(r.in.toLocaleString('ko-KR'))}</td></tr>`;
      const stay = (r.out - r.in) / 60000, work = Math.max(0, stay - brk), diff = work - std, night = nightMinutes(r.in, r.out);
      totStay += stay; totWork += work;
      return `<tr><td>${r.in.getMonth() + 1}/${r.in.getDate()}(${days[r.in.getDay()]})</td><td>${fmt(r.in)}</td><td>${fmt(r.out)}${r.out.getDate() !== r.in.getDate() ? ' <small>(다음날)</small>' : ''}</td><td>${hm(stay)}</td><td><b>${hm(work)}</b></td><td class="${diff > 0 ? 'plus' : diff < 0 ? 'minus' : ''}">${diff === 0 ? '±0' : (diff > 0 ? '+' : '') + hm(diff)}</td><td>${night ? hm(night) : '-'}</td></tr>`;
    }).join('');
    const weekWarn = totWork > 52 * 60 ? `<p class="calc-warn">합계 근무시간이 주 52시간(${hm(52 * 60)})을 넘습니다. 연장근로 신청서 대상인지 확인하세요.</p>` : '';
    out.innerHTML = `${rows.length === 1 && rows[0].out > rows[0].in ? `<p class="calc-big">총 근무시간 <b>${hm(totWork)}</b> <span class="fine">(체류 ${hm(totStay)} − 휴게 ${hm(brk)})</span></p>` : ''}
      <div class="tbl md"><table><thead><tr><th>날짜</th><th>출근</th><th>퇴근</th><th>체류</th><th>근무</th><th>기준 대비</th><th>야간(22시~)</th></tr></thead><tbody>${body}</tbody>
      ${rows.length > 1 ? `<tfoot><tr><th colspan="3">합계 ${rows.length}일</th><th>${hm(totStay)}</th><th>${hm(totWork)}</th><th></th><th></th></tr></tfoot>` : ''}</table></div>${weekWarn}`;
  };
  ['input', 'change'].forEach(ev => { $('#calcIn').addEventListener(ev, run); $('#calcBreak').addEventListener(ev, run); $('#calcStd').addEventListener(ev, run); });
}

// ───────────── 연차 계산기 (연차 페이지) ─────────────
// 회사 기준(회계연도): 1년 미만은 1개월 만근 시 월차 1개(최대 11개, 입사 1년 내 사용).
// 입사 1주년이 되는 해에는 1주년부터 12/31까지 남은 기간에 비례해 15일 × 남은일수/연일수를 0.5일 단위로 올림, 그다음 해부터 1월 1일에 기본 15일(+근속 가산).
const D = (y, m, d) => new Date(y, m, d);
const addDays = (dt, n) => D(dt.getFullYear(), dt.getMonth(), dt.getDate() + n);
function addMonths(dt, n) { const y = dt.getFullYear(), m = dt.getMonth() + n, last = D(y, m + 1, 0).getDate(); return D(y, m, Math.min(dt.getDate(), last)); }
const ymd = dt => `${dt.getFullYear()}.${String(dt.getMonth() + 1).padStart(2, '0')}.${String(dt.getDate()).padStart(2, '0')}`;
const dayDiff = (a, b) => Math.round((b - a) / 864e5);
function leavePlan(hire, round) {
  const monthly = []; for (let k = 1; k <= 11; k++) monthly.push(addMonths(hire, k));
  const anniv = addMonths(hire, 12), expiry = addDays(anniv, -1);
  const yearLen = y => dayDiff(D(y, 0, 1), D(y + 1, 0, 1));
  const ay = anniv.getFullYear();
  const remain = dayDiff(anniv, D(ay, 11, 31)) + 1;
  const raw = 15 * remain / yearLen(ay);
  const prorated = Math.min(15, round === 'half-ceil' ? Math.ceil(raw * 2 - 1e-9) / 2 : round === 'ceil' ? Math.ceil(raw - 1e-9) : Math.round(raw));
  const byYear = y => {
    const mon = monthly.filter(d => d.getFullYear() === y);
    let annual = 0, note = '';
    if (y === ay) { annual = prorated; note = `${ymd(anniv)} 1주년 → 12/31까지 ${remain}일 비례 (15 × ${remain}/${yearLen(ay)} = ${raw.toFixed(1)})`; }
    else if (y > ay) { const yrs = y - ay; const extra = Math.min(10, Math.floor(Math.max(0, yrs - 1) / 2)); annual = 15 + extra; note = `1월 1일 기본 15일${extra ? ` + 근속 가산 ${extra}일` : ''}`; }
    const monNote = mon.length ? `월차 ${ymd(mon[0]).slice(5)}${mon.length > 1 ? `~${ymd(mon[mon.length - 1]).slice(5)}` : ''} 매월 1개` : '';
    return { y, mon: y < hire.getFullYear() ? 0 : mon.length, annual: y < hire.getFullYear() ? 0 : annual, note: [monNote, note].filter(Boolean).join(' · ') || (y < hire.getFullYear() ? '입사 전' : '-') };
  };
  // 1년 미만 연차 사용촉진 (근로기준법 제61조 제2항)
  const m3 = addMonths(expiry, -3), m1 = addMonths(expiry, -1);
  const promo = [
    ['입사일', ymd(hire), '-'],
    ['월차 사용기한', ymd(expiry), '총 11개'],
    ['1차 촉진', `${ymd(addDays(m3, 1))} ~ ${ymd(addDays(m3, 10))}`, `최초 9개 중 미사용분 (사용기한 3개월 전 기준 10일 이내 통보)`],
    ['2차 촉진', `${ymd(m1)}까지`, `최초 9개 중 사용계획 미제출분 (사용기한 1개월 전까지 사용시기 지정)`],
    ['추가분 1차 촉진', `${ymd(addDays(m1, 1))} ~ ${ymd(addDays(m1, 5))}`, `추가 2개 중 미사용분 (사용기한 1개월 전 기준 5일 이내 통보)`],
    ['추가분 2차 촉진', `${ymd(addDays(expiry, -10))}까지`, `추가 2개 중 사용계획 미제출분 (사용기한 10일 전까지 사용시기 지정)`],
    ['월차 소멸', `${ymd(anniv)} 00:00`, `남은 월차 전부 소멸 (${ymd(expiry)} 24:00까지 사용 가능). 촉진을 모두 했으면 미사용 수당 없음, 안 했으면 수당 지급 대상`],
  ];
  return { monthly, anniv, expiry, byYear, promo, nineAt: monthly[8], prorated };
}
function leaveCalcHtml() {
  const y = new Date().getFullYear();
  return `<section class="section calc" id="sec-leavecalc"><h2>입사일로 연차·촉진 일정 계산</h2>
    <p class="fine" style="margin:0 0 10px">입사일을 넣으면 연도별 월차·연차 개수와 1년 미만 연차 촉진 일정을 계산합니다. 회사 기준(회계연도)에 맞췄고, 입력값은 저장되지 않습니다.</p>
    <div class="calc-opts"><label>입사일<input type="date" id="lvHire" style="width:auto"></label>
      <label>기준 연도<input type="number" id="lvYear" value="${y}" min="2000" max="2100" style="width:96px"></label>
      <label>비례 연차 소수점<select id="lvRound"><option value="half-ceil" selected>0.5일 단위 올림 (회사 기준)</option><option value="round">정수 반올림</option><option value="ceil">정수 올림</option></select></label></div>
    <div id="lvOut"></div></section>`;
}
function wireLeaveCalc() {
  const run = () => {
    const out = $('#lvOut'), v = $('#lvHire').value, by = +$('#lvYear').value || new Date().getFullYear();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) { out.innerHTML = ''; return; }
    const [a, b, c] = v.split('-').map(Number), hire = D(a, b - 1, c);
    const P = leavePlan(hire, $('#lvRound').value);
    const row = r => `<tr><td><b>${r.y}년</b></td><td>${r.mon}개</td><td>${r.annual}개</td><td><b>${r.mon + r.annual}개</b></td><td class="fine">${esc(r.note)}</td></tr>`;
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const promoRows = P.promo.map(([k, d, t]) => {
      const m = d.match(/(\d{4}\.\d{2}\.\d{2})(?:까지| 00:00)?$/); const end = m ? new Date(m[1].replace(/\./g, '-') + 'T00:00:00') : null;
      const past = end && end < today && k !== '입사일';
      return `<tr class="${past ? 'past' : ''}${k === '월차 소멸' ? ' expire' : ''}"><td>${k}</td><td>${d}</td><td>${esc(t)}</td></tr>`;
    }).join('');
    const under1 = P.expiry >= today;
    out.innerHTML = `
      <p class="calc-expire">월차 소멸 일시 <b>${ymd(P.anniv)} 00:00</b> <span class="fine">— ${ymd(P.expiry)}까지 사용 가능, 11개 모두 같은 날 소멸${P.anniv < new Date() ? ' (이미 지남)' : ` (D-${Math.max(0, Math.ceil((P.anniv - new Date()) / 864e5))})`}</span></p>
      <p class="calc-big">${by}년 <b>${(r => r.mon + r.annual)(P.byYear(by))}개</b> · ${by + 1}년 <b>${(r => r.mon + r.annual)(P.byYear(by + 1))}개</b></p>
      <div class="tbl md"><table><thead><tr><th>연도</th><th>월차(1년 미만)</th><th>연차</th><th>합계</th><th>근거</th></tr></thead><tbody>${row(P.byYear(by))}${row(P.byYear(by + 1))}</tbody></table></div>
      <h3 class="calc-h">1년 미만 연차 사용촉진 일정 ${under1 ? '' : '<span class="fine">(이미 지난 일정)</span>'}</h3>
      <div class="tbl md"><table><thead><tr><th>구분</th><th>일정</th><th>대상 연차</th></tr></thead><tbody>${promoRows}</tbody></table></div>
      <p class="fine">월차 발생일: ${P.monthly.map(d => ymd(d).slice(5)).join(', ')} (9번째 ${ymd(P.nineAt)}까지 발생분이 '최초 9개'). 1주년(${ymd(P.anniv)}) 이후의 비례 연차와 다음 해 기본 연차는 다른 직원과 같이 7월 초 1차·10월 2차 촉진 대상입니다.</p>`;
  };
  ['input', 'change'].forEach(ev => ['#lvHire', '#lvYear', '#lvRound'].forEach(id => $(id).addEventListener(ev, run)));
}

// ───────────── 엑셀 엔진: 원본 .xlsx를 열어 값만 채우고, 수식을 계산해 화면에 같은 모양으로 그린 뒤 다시 저장 ─────────────
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = u => { let c = 0xffffffff; for (let i = 0; i < u.length; i++) c = CRC[(c ^ u[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const pipeBytes = async (u, s) => new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(s)).arrayBuffer());
function zipOpen(u) {
  const v = new DataView(u.buffer, u.byteOffset, u.byteLength); let e = u.length - 22;
  while (e >= 0 && v.getUint32(e, true) !== 0x06054b50) e--;
  if (e < 0) throw new Error(u[0] === 0xd0 && u[1] === 0xcf ? '암호가 걸려 있거나 옛 형식(.xls)인 파일입니다. 암호를 풀거나 .xlsx 또는 .xlsb로 저장한 뒤 올려 주세요' : '엑셀 파일이 아닙니다. .xlsx 또는 .xlsb 파일을 올려 주세요');
  let p = v.getUint32(e + 16, true); const n = v.getUint16(e + 10, true), list = [];
  for (let i = 0; i < n; i++) {
    if (v.getUint32(p, true) !== 0x02014b50) throw new Error('엑셀 파일이 손상되었습니다');
    const nl = v.getUint16(p + 28, true), xl = v.getUint16(p + 30, true), cl = v.getUint16(p + 32, true), lo = v.getUint32(p + 42, true), cs = v.getUint32(p + 20, true);
    const start = lo + 30 + v.getUint16(lo + 26, true) + v.getUint16(lo + 28, true);
    list.push({ name: dec.decode(u.subarray(p + 46, p + 46 + nl)), method: v.getUint16(p + 10, true), time: v.getUint32(p + 12, true), crc: v.getUint32(p + 16, true), size: v.getUint32(p + 24, true), raw: u.subarray(start, start + cs) });
    p += 46 + nl + xl + cl;
  }
  return list;
}
async function zipBytes(list, name) { const f = list.find(x => x.name === name); if (!f) return null; return f.method === 8 ? pipeBytes(f.raw, new DecompressionStream('deflate-raw')) : f.raw; }
async function zipText(list, name) { const b = await zipBytes(list, name); return b && dec.decode(b); }
async function zipSet(list, name, text) { const i = list.findIndex(x => x.name === name), b = typeof text === 'string' ? enc.encode(text) : text; list[i] = { ...list[i], crc: crc32(b), size: b.length, method: 8, raw: await pipeBytes(b, new CompressionStream('deflate-raw')) }; }
function zipSave(list, mime = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet') {
  const parts = [], cds = []; let off = 0;
  for (const f of list) {
    const nm = enc.encode(f.name), h = new DataView(new ArrayBuffer(30)), c = new DataView(new ArrayBuffer(46));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x800, true); h.setUint16(8, f.method, true); h.setUint32(10, f.time, true); h.setUint32(14, f.crc, true); h.setUint32(18, f.raw.length, true); h.setUint32(22, f.size, true); h.setUint16(26, nm.length, true);
    c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x800, true); c.setUint16(10, f.method, true); c.setUint32(12, f.time, true); c.setUint32(16, f.crc, true); c.setUint32(20, f.raw.length, true); c.setUint32(24, f.size, true); c.setUint16(28, nm.length, true); c.setUint32(42, off, true);
    parts.push(new Uint8Array(h.buffer), nm, f.raw); cds.push(new Uint8Array(c.buffer), nm); off += 30 + nm.length + f.raw.length;
  }
  const cdLen = cds.reduce((a, x) => a + x.length, 0), e = new DataView(new ArrayBuffer(22));
  e.setUint32(0, 0x06054b50, true); e.setUint16(8, list.length, true); e.setUint16(10, list.length, true); e.setUint32(12, cdLen, true); e.setUint32(16, off, true);
  return new Blob([...parts, ...cds, new Uint8Array(e.buffer)], { type: mime });
}

const quoteName = s => `'${s.replace(/'/g, "''")}'!`;
const colNum = c => { let a = 0; for (const x of c) a = a * 26 + x.charCodeAt(0) - 64; return a; };
const colName = n => { let s = ''; while (n > 0) { const r = (n - 1) % 26; s = String.fromCharCode(65 + r) + s; n = (n - 1 - r) / 26; } return s; };
const splitRef = ref => { const m = ref.match(/^([A-Z]+)(\d+)$/); return [+m[2], colNum(m[1])]; };
const unxml = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/g, '&');
const toXml = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const serialOf = (y, m, d) => Math.round(Date.UTC(y, m - 1, d) / 864e5) + 25569;
const serialDate = n => new Date(Math.round((n - 25569) * 86400) * 1000); // UTC 기준으로 읽는다
const serialIso = n => serialDate(Math.floor(n)).toISOString().slice(0, 10);
class XErr { constructor(c) { this.c = c; } }
const isErr = v => v instanceof XErr;

// ── 수식 해석
const FCACHE = new Map();
function parseFormula(src) {
  if (FCACHE.has(src)) return FCACHE.get(src);
  const re = /\s*(?:("(?:[^"]|"")*")|((?:'(?:[^']|'')+'|[A-Za-z0-9_.가-힣]+)!)?(\$?[A-Z]{1,3}\$?\d+(?::\$?[A-Z]{1,3}\$?\d+)?|\$?[A-Z]{1,3}:\$?[A-Z]{1,3})(?![A-Za-z0-9_(])|(\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+)|(#[A-Z0-9\/]+[!?]?)|((?:_xlfn\.)?[A-Z][A-Z0-9.]*)\s*(\()|(TRUE|FALSE)|(<=|>=|<>|[-+*\/^&=<>(),%]))/y;
  const tk = []; let i = 0; const s = src.trim();
  while (i < s.length) { re.lastIndex = i; const m = re.exec(s); if (!m) throw new Error('지원하지 않는 수식: ' + src); i = re.lastIndex; if (m[1] != null) tk.push({ k: 's', v: m[1].slice(1, -1).replace(/""/g, '"') }); else if (m[3]) tk.push({ k: 'r', sh: m[2] ? m[2].slice(0, -1).replace(/^'|'$/g, '').replace(/''/g, "'") : null, v: m[3] }); else if (m[4]) tk.push({ k: 'n', v: +m[4] }); else if (m[5]) tk.push({ k: 'e', v: m[5] }); else if (m[6]) tk.push({ k: 'f', v: m[6].replace('_xlfn.', '') }); else if (m[8]) tk.push({ k: 'b', v: m[8] === 'TRUE' }); else tk.push({ k: 'o', v: m[9] }); if (/^\s*$/.test(s.slice(i))) break; }
  let p = 0; const op = v => tk[p] && tk[p].k === 'o' && tk[p].v === v;
  const bin = (next, ops) => () => { let a = next(); while (tk[p] && tk[p].k === 'o' && ops.includes(tk[p].v)) { const o = tk[p++].v; a = { t: 'bin', o, a, b: next() }; } return a; };
  const prim = () => {
    const t = tk[p++]; if (!t) throw new Error('수식 오류: ' + src);
    let n;
    if (t.k === 's' || t.k === 'n' || t.k === 'b') n = { t: 'v', v: t.v }; else if (t.k === 'e') n = { t: 'v', v: new XErr(t.v) };
    else if (t.k === 'r') { const one = x => { const m = x.match(/^(\$?)([A-Z]+)?(\$?)(\d+)?$/); return { ca: !!m[1], c: colNum(m[2]), ra: !!m[3], r: m[4] ? +m[4] : 0 }; }; const [a, b] = t.v.split(':'); n = { t: 'ref', sh: t.sh, a: one(a), b: b ? one(b) : null }; }
    else if (t.k === 'f') { const args = []; if (op(')')) p++; else for (;;) { args.push(op(',') || op(')') ? { t: 'v', v: null } : cmp()); if (op(',')) { p++; continue; } if (op(')')) { p++; break; } throw new Error('수식 오류: ' + src); } n = { t: 'fn', f: t.v, args }; }
    else if (t.v === '(') { n = cmp(); if (!op(')')) throw new Error('수식 오류: ' + src); p++; }
    else if (t.v === '-' || t.v === '+') return { t: 'neg', s: t.v === '-' ? -1 : 1, a: prim() };
    else throw new Error('수식 오류: ' + src);
    while (op('%')) { p++; n = { t: 'bin', o: '/', a: n, b: { t: 'v', v: 100 } }; }
    return n;
  };
  const pow = bin(prim, ['^']), mul = bin(pow, ['*', '/']), add = bin(mul, ['+', '-']), cat = bin(add, ['&']), cmp = bin(cat, ['=', '<', '>', '<=', '>=', '<>']);
  const r = cmp(); if (p < tk.length) throw new Error('수식 오류: ' + src);
  FCACHE.set(src, r); return r;
}
function textNum(s) { // 엑셀처럼 "09:13", "2024-01-01" 같은 글자를 숫자로
  s = String(s).trim(); let m;
  if (/^[-+]?(\d+\.?\d*|\.\d+)$/.test(s)) return +s;
  if ((m = s.match(/^(\d+):(\d{2})(?::(\d{2}))?$/))) return (+m[1] * 3600 + +m[2] * 60 + +(m[3] || 0)) / 86400;
  if ((m = s.match(/^(\d{4})[-\/.](\d{1,2})[-\/.](\d{1,2})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/))) return serialOf(+m[1], +m[2], +m[3]) + (+(m[4] || 0) * 3600 + +(m[5] || 0) * 60 + +(m[6] || 0)) / 86400;
  return NaN;
}
const N = v => { if (isErr(v)) throw v; if (v == null || v === '') { if (v === '') throw new XErr('#VALUE!'); return 0; } if (typeof v === 'number') return v; if (typeof v === 'boolean') return +v; const n = textNum(v); if (isNaN(n)) throw new XErr('#VALUE!'); return n; };
const T = v => { if (isErr(v)) throw v; return v == null ? '' : typeof v === 'boolean' ? (v ? 'TRUE' : 'FALSE') : String(typeof v === 'number' ? +v.toPrecision(15) : v); };
function criteria(c) { // COUNTIF·SUMIF 조건
  if (typeof c === 'number') return v => typeof v === 'number' && Math.abs(v - c) < 1e-12;
  const m = String(c ?? '').match(/^(<=|>=|<>|=|<|>)?([\s\S]*)$/), o = m[1] || '=', n = m[2] === '' ? NaN : textNum(m[2]);
  if (!isNaN(n)) return v => { const x = typeof v === 'number' ? v : NaN; if (isNaN(x)) return o === '<>'; const d = Math.abs(x - n) < 1e-12; return o === '=' ? d : o === '<>' ? !d : o === '<' ? x < n && !d : o === '>' ? x > n && !d : o === '<=' ? x < n || d : x > n || d; };
  const re = new RegExp('^' + m[2].replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[\\s\\S]*').replace(/\?/g, '[\\s\\S]') + '$', 'i');
  return v => { const hit = typeof v === 'string' && re.test(v); return o === '<>' ? !hit : hit; };
}
class Book {
  static async open(bytes) {
    const zip = zipOpen(bytes); if (zip.some(f => f.name === 'xl/workbook.bin')) return BinBook.openBin(zip); const b = new Book(); b.zip = zip; b.sheets = {}; b.order = []; b.edits = new Map(); b.memo = new Map();
    const P = s => new DOMParser().parseFromString(s, 'application/xml');
    const wbt = await zipText(b.zip, 'xl/workbook.xml'); if (!wbt) throw new Error('엑셀 파일이 아닙니다');
    const rel = {}; for (const r of P(await zipText(b.zip, 'xl/_rels/workbook.xml.rels')).getElementsByTagName('Relationship')) rel[r.getAttribute('Id')] = r.getAttribute('Target').replace(/^\/xl\/|^\//, '');
    const st = await zipText(b.zip, 'xl/sharedStrings.xml');
    b.sst = st ? [...P(st).getElementsByTagName('si')].map(si => [...si.getElementsByTagName('t')].filter(t => t.parentNode.nodeName !== 'rPh').map(t => t.textContent).join('')) : [];
    b.sstIdx = new Map(); b.sst.forEach((s, i) => b.sstIdx.has(s) || b.sstIdx.set(s, i));
    for (const s of P(wbt).getElementsByTagName('sheet')) { const path = 'xl/' + rel[s.getAttribute('r:id')], xml = await zipText(b.zip, path); if (!xml || !/<sheetData/.test(xml)) continue; const name = s.getAttribute('name'); b.allNames = b.allNames || [...P(wbt).getElementsByTagName('sheet')].map(q => q.getAttribute('name')); b.sheets[name] = { name, path, xml, ...b.parseCells(xml) }; b.order.push(name); }
    b.stylesXml = await zipText(b.zip, 'xl/styles.xml'); b.themeXml = await zipText(b.zip, 'xl/theme/theme1.xml');
    return b;
  }
  parseCells(xml) {
    const cells = new Map(), shared = {}, re = /<c r="([A-Z]+)(\d+)"([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g; let x, maxR = 0, maxC = 0, rows0 = 0;
    while ((x = re.exec(xml))) {
      const r = +x[2], c = colNum(x[1]), inner = x[4] || '', t = (x[3].match(/ t="([^"]+)"/) || [])[1], cell = { r, c, s: +((x[3].match(/ s="(\d+)"/) || [])[1] || 0), v: null, f: null };
      const v = (inner.match(/<v>([\s\S]*?)<\/v>/) || [])[1], f = inner.match(/<f([^>]*?)(?:\/>|>([\s\S]*?)<\/f>)/);
      if (t === 's') cell.v = this.sst[+v] ?? ''; else if (t === 'inlineStr') cell.v = unxml([...inner.matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(y => y[1]).join('')); else if (t === 'str') cell.v = unxml(v || ''); else if (t === 'e') cell.v = new XErr(v); else if (t === 'b') cell.v = v === '1'; else if (v != null && v !== '') cell.v = +v;
      if (f) { const si = (f[1].match(/ si="(\d+)"/) || [])[1]; if (/t="shared"/.test(f[1])) { if (f[2]) shared[si] = { f: unxml(f[2]), r, c }; cell.si = si; cell.master = !!f[2]; const m = shared[si]; cell.f = m.f; cell.dr = r - m.r; cell.dc = c - m.c; } else { cell.f = unxml(f[2] || ''); cell.dr = cell.dc = 0; } cell.cache = cell.v; }
      cells.set(x[1] + r, cell); rows0 = Math.max(rows0, r); if (cell.v != null || cell.f) { maxR = Math.max(maxR, r); maxC = Math.max(maxC, c); }
    }
    return { cells, maxR, maxC, rows0 };
  }
  raw(sh, ref) { const c = this.sheets[sh].cells.get(ref); return c && !c.f ? c.v : null; }
  set(sh, ref, v) { // 값 넣기 (null이면 비움). 서식은 그대로
    const S0 = this.sheets[sh], [r, c] = splitRef(ref); let cell = S0.cells.get(ref);
    if (cell && cell.f && cell.si != null) throw new Error(`${sh} ${ref}는 묶인 수식이라 바꿀 수 없습니다`);
    if (!cell) { if (v == null) return; const up = S0.cells.get(colName(c) + (r - 1)); S0.cells.set(ref, cell = { r, c, s: r > S0.rows0 && up ? up.s : 0 }); }
    if (cell.f) this.dropped = true;
    cell.v = v; cell.f = null; S0.maxR = Math.max(S0.maxR, r); S0.maxC = Math.max(S0.maxC, c); if (!this.edits.has(sh)) this.edits.set(sh, new Set()); this.edits.get(sh).add(ref); this.memo.clear();
  }
  mark(sh, ref) { if (!this.edits.has(sh)) this.edits.set(sh, new Set()); this.edits.get(sh).add(ref); this.memo.clear(); }
  setFormula(sh, ref, f) { const cell = this.sheets[sh].cells.get(ref); cell.f = f; cell.dr = cell.dc = 0; cell.si = null; cell.v = null; if (!this.edits.has(sh)) this.edits.set(sh, new Set()); this.edits.get(sh).add(ref); this.dropped = true; this.memo.clear(); }
  val(sh, ref) { const [r, c] = splitRef(ref); return this.at(sh, r, c); }
  at(sh, r, c) {
    const S0 = this.sheets[sh]; if (!S0) return new XErr('#REF!'); const cell = S0.cells.get(colName(c) + r); if (!cell) return null; if (!cell.f) return cell.v;
    const k = sh + '!' + r + ',' + c; if (this.memo.has(k)) return this.memo.get(k);
    this.memo.set(k, new XErr('#REF!')); let v; try { v = this.ev(parseFormula(cell.f), { sh, r, c, dr: cell.dr, dc: cell.dc }); if (v && v.rng) v = this.one(v); if (v == null) v = 0; } catch (e) { if (isErr(e)) v = e; else { (this.unsup = this.unsup || new Set()).add(`${sh}!${colName(c)}${r}`); v = cell.cache ?? 0; } } // 웹에서 계산하지 못하는 수식은 엑셀이 저장해 둔 값을 쓴다
    this.memo.set(k, v); return v;
  }
  one(v) { return v && v.rng ? this.at(v.sh, v.r1, v.c1) : v; }
  *each(v) { if (!v || !v.rng) { yield v; return; } const S0 = this.sheets[v.sh]; if (!S0) throw new XErr('#REF!'); for (let r = v.r1; r <= Math.min(v.r2, S0.maxR); r++) for (let c = v.c1; c <= Math.min(v.c2, S0.maxC); c++) yield this.at(v.sh, r, c); }
  ev(n, x) {
    if (n.t === 'v') return n.v;
    if (n.t === 'neg') return n.s * N(this.one(this.ev(n.a, x)));
    if (n.t === 'ref') { const mv = q => ({ r: q.r ? (q.ra ? q.r : q.r + x.dr) : 0, c: q.ca ? q.c : q.c + x.dc }), a = mv(n.a), b = n.b ? mv(n.b) : a; return { rng: true, sh: n.sh || x.sh, r1: a.r || 1, c1: a.c, r2: b.r || 1048576, c2: b.c, single: !n.b }; }
    if (n.t === 'bin') {
      const a = this.one(this.ev(n.a, x)), b = this.one(this.ev(n.b, x)); if (isErr(a)) throw a; if (isErr(b)) throw b;
      switch (n.o) { case '+': return N(a) + N(b); case '-': return N(a) - N(b); case '*': return N(a) * N(b); case '/': { const d = N(b); if (!d) throw new XErr('#DIV/0!'); return N(a) / d; } case '^': return N(a) ** N(b); case '&': return T(a) + T(b); }
      let p = a, q = b; if (p == null) p = typeof q === 'string' ? '' : 0; if (q == null) q = typeof p === 'string' ? '' : 0;
      const rank = v => typeof v === 'number' ? 0 : typeof v === 'string' ? 1 : 2; let d = rank(p) - rank(q); if (!d) { if (typeof p === 'string') { p = p.toLowerCase(); q = q.toLowerCase(); } d = p < q ? -1 : p > q ? 1 : 0; }
      return n.o === '=' ? !d : n.o === '<>' ? !!d : n.o === '<' ? d < 0 : n.o === '>' ? d > 0 : n.o === '<=' ? d <= 0 : d >= 0;
    }
    const A = i => this.one(this.ev(n.args[i], x)), R = i => this.ev(n.args[i], x), all = f => { for (let i = 0; i < n.args.length; i++) { const v = R(i), rg = v && v.rng; for (const y of this.each(v)) { if (isErr(y)) throw y; f(y, rg); } } };
    const B = v => { if (isErr(v)) throw v; if (typeof v === 'string') { if (/^true$/i.test(v)) return true; if (/^false$/i.test(v)) return false; throw new XErr('#VALUE!'); } return !!v; };
    const pair = (rg, sr, f) => { const h = (sr.r1 - rg.r1), w = (sr.c1 - rg.c1), S0 = this.sheets[rg.sh]; for (let r = rg.r1; r <= Math.min(rg.r2, S0.maxR); r++) for (let c = rg.c1; c <= rg.c2; c++) f(this.at(rg.sh, r, c), this.at(sr.sh, r + h, c + w), r - rg.r1, c - rg.c1); };
    switch (n.f) {
      case 'SUM': { let s = 0; all((v, rg) => { if (typeof v === 'number') s += v; else if (!rg && v != null) s += N(v); }); return s; }
      case 'MAX': { let s = -Infinity; all((v, rg) => { if (typeof v === 'number') s = Math.max(s, v); else if (!rg && v != null) s = Math.max(s, N(v)); }); return s === -Infinity ? 0 : s; }
      case 'COUNTA': { let s = 0; for (let i = 0; i < n.args.length; i++) for (const v of this.each(R(i))) if (v != null) s++; return s; }
      case 'IF': return B(A(0)) ? A(1) : n.args.length > 2 ? A(2) : false;
      case 'OR': { let o = false; all(v => { if (v != null && B(v)) o = true; }); return o; }
      case 'AND': { let o = true; all(v => { if (v != null && !B(v)) o = false; }); return o; }
      case 'NOT': return !B(A(0));
      case 'IFERROR': { let v; try { v = A(0); } catch (e) { if (!isErr(e)) throw e; v = e; } return isErr(v) ? A(1) : v; }
      case 'ISERROR': { try { return isErr(A(0)); } catch (e) { if (!isErr(e)) throw e; return true; } }
      case 'SEARCH': { const i = T(A(1)).toLowerCase().indexOf(T(A(0)).toLowerCase()); if (i < 0) throw new XErr('#VALUE!'); return i + 1; }
      case 'TIME': return ((N(A(0)) * 3600 + N(A(1)) * 60 + N(A(2))) % 86400) / 86400;
      case 'TODAY': { const d = new Date(); return serialOf(d.getFullYear(), d.getMonth() + 1, d.getDate()); }
      case 'ROW': return n.args.length ? R(0).r1 : x.r;
      case 'TEXT': return fmtValue(N(A(0)), T(A(1))).text;
      case 'CEILING.MATH': { const v = N(A(0)), s = n.args.length > 1 ? N(A(1)) : 1; return s ? +(Math.ceil(+(v / s).toFixed(10)) * s).toFixed(10) : 0; }
      case 'DATEDIF': { const a = Math.floor(N(A(0))), b = Math.floor(N(A(1))), u = T(A(2)).toLowerCase(); if (a > b) throw new XErr('#NUM!'); if (u === 'd') return b - a; const p = serialDate(a), q = serialDate(b); let mo = (q.getUTCFullYear() - p.getUTCFullYear()) * 12 + q.getUTCMonth() - p.getUTCMonth(); if (q.getUTCDate() < p.getUTCDate()) mo--; if (u === 'm') return mo; if (u === 'y') return Math.floor(mo / 12); throw new XErr('#NUM!'); }
      case 'AVERAGE': case 'MIN': case 'COUNT': { const a = []; for (let i = 0; i < n.args.length; i++) { const v = R(i), rg = v && v.rng; for (const y of this.each(v)) { if (isErr(y)) { if (n.f === 'COUNT') continue; throw y; } if (typeof y === 'number') a.push(y); else if (!rg && y != null) a.push(N(y)); } } if (n.f === 'COUNT') return a.length; if (n.f === 'MIN') return a.length ? Math.min(...a) : 0; if (!a.length) throw new XErr('#DIV/0!'); return a.reduce((p, q) => p + q, 0) / a.length; }
      case 'ABS': return Math.abs(N(A(0))); case 'INT': return Math.floor(N(A(0)));
      case 'ROUND': case 'ROUNDUP': case 'ROUNDDOWN': { const v = N(A(0)), k = 10 ** N(A(1)), q = +(Math.abs(v) * k).toPrecision(15); return Math.sign(v) * (n.f === 'ROUND' ? Math.round(q) : n.f === 'ROUNDUP' ? Math.ceil(q) : Math.floor(q)) / k; }
      case 'YEAR': return serialDate(Math.floor(N(A(0)))).getUTCFullYear(); case 'MONTH': return serialDate(Math.floor(N(A(0)))).getUTCMonth() + 1; case 'DAY': return serialDate(Math.floor(N(A(0)))).getUTCDate(); case 'DATE': return serialOf(N(A(0)), N(A(1)), N(A(2)));
      case 'WEEKDAY': { const w = serialDate(Math.floor(N(A(0)))).getUTCDay(), k = n.args.length > 1 ? N(A(1)) : 1; if (k > 3) throw new Error('WEEKDAY'); return k === 1 ? w + 1 : k === 2 ? (w || 7) : (w + 6) % 7; }
      case 'ISNUMBER': return typeof A(0) === 'number'; case 'ISTEXT': return typeof A(0) === 'string'; case 'ISBLANK': return A(0) == null; case 'LEN': return T(A(0)).length; case 'LEFT': return T(A(0)).slice(0, n.args.length > 1 ? N(A(1)) : 1); case 'RIGHT': { const k = n.args.length > 1 ? N(A(1)) : 1; return k ? T(A(0)).slice(-k) : ''; } case 'MID': return T(A(0)).substr(N(A(1)) - 1, N(A(2))); case 'CONCATENATE': return n.args.map((_, i) => T(A(i))).join('');
      case 'CHOOSE': { const k = Math.floor(N(A(0))); if (k < 1 || k >= n.args.length) throw new XErr('#VALUE!'); return R(k); }
      case 'INDIRECT': { const p = parseFormula(T(A(0))); if (p.t !== 'ref') throw new XErr('#REF!'); const v = this.ev(p, { ...x, dr: 0, dc: 0 }); if (!this.sheets[v.sh]) throw new XErr('#REF!'); return v; }
      case 'INDEX': { const g = R(0), r = N(A(1)), c = n.args.length > 2 ? N(A(2)) : 0; if (!g || !g.rng || (!r && !c)) throw new Error('INDEX'); const one = g.r1 === g.r2 && n.args.length < 3, rr = one ? g.r1 : g.r1 + (r || 1) - 1, cc = one ? g.c1 + r - 1 : g.c1 + (c || 1) - 1; if (rr > g.r2 || cc > g.c2) throw new XErr('#REF!'); return { ...g, r1: rr, r2: rr, c1: cc, c2: cc }; }
      case 'MATCH': { const k = A(0), g = R(1), ty = n.args.length > 2 ? N(A(2)) : 1; if (isErr(k)) throw k; if (ty) throw new Error('MATCH'); const f = typeof k === 'string' ? criteria('=' + k) : v => v === k; let i = 0; for (const v of this.each(g)) { i++; if (f(v)) return i; } throw new XErr('#N/A'); }
      case 'COUNTIFS': { const g0 = R(0), cs = []; for (let i = 0; i < n.args.length; i += 2) cs.push([R(i), criteria(A(i + 1))]); let s = 0; pair(g0, g0, (_, __, r, k) => { if (cs.every(([g, f]) => f(this.at(g.sh, g.r1 + r, g.c1 + k)))) s++; }); return s; }
      case 'COUNTIF': { const f = criteria(A(1)); let s = 0; for (const v of this.each(R(0))) if (f(v)) s++; return s; }
      case 'SUMIF': { const rg = R(0), f = criteria(A(1)), sr = n.args[2] ? R(2) : rg; let s = 0; pair(rg, sr, (k, v) => { if (f(k)) { if (isErr(v)) throw v; if (typeof v === 'number') s += v; } }); return s; }
      case 'AVERAGEIF': { const rg = R(0), f = criteria(A(1)), sr = n.args[2] ? R(2) : rg; let s = 0, c = 0; pair(rg, sr, (k, v) => { if (f(k)) { if (isErr(v)) throw v; if (typeof v === 'number') { s += v; c++; } } }); if (!c) throw new XErr('#DIV/0!'); return s / c; }
      case 'AVERAGEIFS': { const sr = R(0), cs = []; for (let i = 1; i < n.args.length; i += 2) cs.push([R(i), criteria(A(i + 1))]); let s = 0, c = 0; pair(sr, sr, (v, _, r, k) => { if (typeof v === 'number' && cs.every(([g, f]) => f(this.at(g.sh, g.r1 + r, g.c1 + k)))) { s += v; c++; } }); if (!c) throw new XErr('#DIV/0!'); return s / c; }
      case 'VLOOKUP': {
        const key = A(0), g = R(1), ci = N(A(2)), exact = n.args.length > 3 && !B(A(3)); if (isErr(key)) throw key; if (ci > g.c2 - g.c1 + 1) throw new XErr('#REF!'); const S0 = this.sheets[g.sh]; if (!S0) throw new XErr('#REF!');
        const kk = typeof key === 'string' ? key.toLowerCase() : key; let hit = 0; for (let r = g.r1; r <= Math.min(g.r2, S0.maxR); r++) { let v = this.at(g.sh, r, g.c1); if (typeof v === 'string') v = v.toLowerCase(); if (exact ? v === kk : v != null && typeof v === typeof kk && v <= kk) { hit = r; if (exact) break; } }
        if (!hit) throw new XErr('#N/A'); return this.at(g.sh, hit, g.c1 + ci - 1);
      }
    }
    throw new Error('지원하지 않는 함수: ' + n.f);
  }
  // ── 저장: 바꾼 칸과 계산 결과가 달라진 칸만 고친다
  get mime() { return undefined; }
  async save() { return zipSave(await this.parts(), this.mime); }
  async parts() {
    const zip = this.zip.slice(), body = (ref, cell, a) => {
      a = a.replace(/ t="[^"]*"/, '').replace(/\s+$/, ''); const v = cell.f ? this.val(cell.sh, ref) : cell.v; let t = '', inner = '';
      if (v != null) { if (typeof v === 'number') inner = `<v>${v}</v>`; else if (typeof v === 'boolean') { t = ' t="b"'; inner = `<v>${+v}</v>`; } else if (isErr(v)) { t = ' t="e"'; inner = `<v>${toXml(v.c)}</v>`; } else if (cell.f) { t = ' t="str"'; inner = `<v>${toXml(v)}</v>`; } else if (this.sstIdx.has(v)) { t = ' t="s"'; inner = `<v>${this.sstIdx.get(v)}</v>`; } else { t = ' t="inlineStr"'; inner = `<is><t xml:space="preserve">${toXml(v)}</t></is>`; } }
      return { a, t, inner };
    };
    const same = (a, b) => typeof a === 'number' && typeof b === 'number' ? Math.abs(a - b) <= 1e-12 * Math.max(1, Math.abs(a)) : isErr(a) && isErr(b) ? a.c === b.c : (a ?? '') === (b ?? '');
    for (const name of this.order) {
      const S0 = this.sheets[name], ed = this.edits.get(name) || new Set(), seen = new Set(); let hit = false;
      let xml = S0.xml.replace(/<c r="([A-Z]+\d+)"([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g, (all, ref, a, inner = '') => {
        const cell = S0.cells.get(ref), isEd = ed.has(ref); seen.add(ref); if (!isEd && (!cell.f || same(this.at(name, cell.r, cell.c), cell.cache))) return all;
        hit = true; cell.sh = name; const b = body(ref, cell, a), f = cell.f ? (isEd ? `<f>${toXml(cell.f)}</f>` : (inner.match(/<f[^>]*?(?:\/>|>[\s\S]*?<\/f>)/) || [''])[0]) : '';
        return f || b.inner ? `<c r="${ref}"${b.a}${b.t}>${f}${b.inner}</c>` : `<c r="${ref}"${b.a}/>`;
      });
      const add = [...ed].filter(r => !seen.has(r) && S0.cells.get(r).v != null);
      if (add.length) { hit = true; xml = this.addCells(xml, S0, add, body); }
      if (hit) await zipSet(zip, S0.path, xml);
    }
    let wb = await zipText(zip, 'xl/workbook.xml'); if (!this.report && !/fullCalcOnLoad/.test(wb)) { wb = /<calcPr[^>]*\/>/.test(wb) ? wb.replace(/<calcPr([^>]*?)\/>/, '<calcPr$1 fullCalcOnLoad="1"/>') : wb.replace(/<\/workbook>/, '<calcPr fullCalcOnLoad="1"/></workbook>'); await zipSet(zip, 'xl/workbook.xml', wb); }
    await this.dropCalcChain(zip); return zip;
  }
  // 보고용: 고른 시트만 남기고 수식은 값으로 바꾼다. 뺀 시트에만 있던 글자, 내 저장 위치, 추가 기능 창 정보도 함께 지운다
  async saveReport(keep) {
    this.report = true; const vals = []; for (const n of keep) for (const [ref, c] of this.sheets[n].cells) if (c.f) { const v = this.at(n, c.r, c.c); vals.push([n, ref, c, v === '' ? null : v]); }
    for (const [n, ref, c, v] of vals) { c.v = v; c.f = null; if (!this.edits.has(n)) this.edits.set(n, new Set()); this.edits.get(n).add(ref); } this.memo.clear(); this.dropped = true;
    const zip = await this.parts(), del = n => { const i = zip.findIndex(f => f.name === n); if (i >= 0) zip.splice(i, 1); }, relOf = p => p.replace(/([^/]+)$/, '_rels/$1.rels'), targets = async p => [...((await zipText(zip, relOf(p))) || '').matchAll(/Target="([^"]+)"/g)].map(m => { const a = p.split('/').slice(0, -1); for (const s of m[1].split('/')) s === '..' ? a.pop() : s !== '.' && a.push(s); return a.join('/'); });
    const used = new Set(), gone = []; for (const n of keep) for (const t of await targets(this.sheets[n].path)) used.add(t); for (const n of this.order) if (!keep.includes(n)) { const p = this.sheets[n].path; gone.push(p, relOf(p), ...(await targets(p)).filter(t => !used.has(t))); }
    zip.forEach(f => /^xl\/webextensions\//.test(f.name) && gone.push(f.name)); gone.forEach(del);
    let ct = await zipText(zip, '[Content_Types].xml'); ct = ct.replace(/<Override[^>]*PartName="\/([^"]+)"[^>]*\/>/g, (m, p) => gone.includes(p) ? '' : m); await zipSet(zip, '[Content_Types].xml', ct);
    const wr = zip.find(f => /^xl\/_rels\/workbook\.(xml|bin)\.rels$/.test(f.name)).name; await zipSet(zip, wr, (await zipText(zip, wr)).replace(/<Relationship [^>]*Target="([^"]+)"[^>]*\/>/g, (m, t) => gone.includes('xl/' + t.replace(/^\/xl\//, '')) ? '' : m));
    await zipSet(zip, '_rels/.rels', (await zipText(zip, '_rels/.rels')).replace(/<Relationship [^>]*webextension[^>]*\/>/g, '')); const app = await zipText(zip, 'docProps/app.xml'); if (app) await zipSet(zip, 'docProps/app.xml', app.replace(/<HeadingPairs>[\s\S]*?<\/HeadingPairs>/, '').replace(/<TitlesOfParts>[\s\S]*?<\/TitlesOfParts>/, ''));
    await this.trimBook(zip, keep); return zipSave(zip, this.mime);
  }
  async trimBook(zip, keep) {
    const all = this.allNames || this.order, map = i => keep.indexOf(all[i]); let wb = await zipText(zip, 'xl/workbook.xml');
    wb = wb.replace(/<sheet [^>]*name="([^"]*)"[^>]*\/>/g, (m, n) => keep.includes(unxml(n)) ? m : '').replace(/ activeTab="\d+"/, '').replace(/ firstSheet="\d+"/, '').replace(/<mc:AlternateContent[^>]*>(?:(?!<\/mc:AlternateContent>)[\s\S])*absPath[\s\S]*?<\/mc:AlternateContent>/, '').replace(/<definedName ([^>]*)>([\s\S]*?)<\/definedName>/g, (m, a, f) => { const l = (a.match(/localSheetId="(\d+)"/) || [])[1], g = unxml(f); if ((l != null && map(+l) < 0) || all.some(n => !keep.includes(n) && (g.includes(quoteName(n)) || g.includes(n + '!')))) return ''; return l == null ? m : m.replace(/localSheetId="\d+"/, `localSheetId="${map(+l)}"`); }).replace(/<definedNames>\s*<\/definedNames>/, '');
    await zipSet(zip, 'xl/workbook.xml', wb); const use = new Set();
    for (const [i, n] of keep.entries()) { const p = this.sheets[n].path; let x = await zipText(zip, p); x = x.replace(/<sheetView( [^>]*)>/, (m, a) => `<sheetView${i ? '' : ' tabSelected="1"'}${a.replace(/ tabSelected="[^"]*"/, '')}>`); await zipSet(zip, p, x); for (const m of x.matchAll(/<c [^>]*t="s"[^>]*>\s*<v>(\d+)<\/v>/g)) use.add(+m[1]); }
    const st = await zipText(zip, 'xl/sharedStrings.xml'); if (st) { let k = 0; await zipSet(zip, 'xl/sharedStrings.xml', st.replace(/<si\/>|<si>[\s\S]*?<\/si>/g, m => use.has(k++) ? m : '<si><t></t></si>')); }
  }
  async dropCalcChain(zip) {
    if (this.dropped) { // 수식 칸이 값으로 바뀌면 계산 순서 목록은 엑셀이 다시 만들게 한다
      const i = zip.findIndex(f => /^xl\/calcChain\.(xml|bin)$/.test(f.name)); if (i >= 0) { zip.splice(i, 1); await zipSet(zip, '[Content_Types].xml', (await zipText(zip, '[Content_Types].xml')).replace(/<Override[^>]*calcChain[^>]*\/>/, '')); const rel = zip.find(f => /^xl\/_rels\/workbook\.(xml|bin)\.rels$/.test(f.name)).name; await zipSet(zip, rel, (await zipText(zip, rel)).replace(/<Relationship [^>]*calcChain[^>]*\/>/, '')); }
    }
  }
  addCells(xml, S0, refs, body) {
    const by = {}; for (const ref of refs) { const c = S0.cells.get(ref); (by[c.r] = by[c.r] || []).push([c.c, ref, c]); }
    const mk = (ref, c) => { const b = body(ref, c, c.s ? ` s="${c.s}"` : ''); return `<c r="${ref}"${b.a}${b.t}>${b.inner}</c>`; };
    for (const r of Object.keys(by).map(Number).sort((a, b) => a - b)) {
      const re = new RegExp(`<row r="${r}"([^>]*?)(?:/>|>([\\s\\S]*?)</row>)`), m = xml.match(re);
      if (m) { const cs = [...(m[2] || '').matchAll(/<c r="([A-Z]+)\d+"[^>]*?(?:\/>|>[\s\S]*?<\/c>)/g)].map(y => [colNum(y[1]), y[0]]); for (const [c, ref, cell] of by[r]) cs.push([c, mk(ref, cell)]); cs.sort((a, b) => a[0] - b[0]); xml = xml.replace(re, () => `<row r="${r}"${m[1]}>${cs.map(y => y[1]).join('')}</row>`); }
      else { const row = `<row r="${r}">${by[r].sort((a, b) => a[0] - b[0]).map(([, ref, c]) => mk(ref, c)).join('')}</row>`; let pos = -1; const rr = /<row r="(\d+)"/g; let q; while ((q = rr.exec(xml))) if (+q[1] > r) { pos = q.index; break; } xml = pos >= 0 ? xml.slice(0, pos) + row + xml.slice(pos) : xml.replace(/<\/sheetData>|<sheetData\/>/, t => t === '<sheetData/>' ? `<sheetData>${row}</sheetData>` : row + t); }
    }
    return xml.replace(/<dimension ref="[^"]*"\/>/, d => { const m = d.match(/ref="([A-Z]+)(\d+):([A-Z]+)(\d+)"/); return m ? `<dimension ref="${m[1]}${m[2]}:${colName(Math.max(colNum(m[3]), S0.maxC))}${Math.max(+m[4], S0.maxR)}"/>` : d; });
  }
  // ── 서식
  themeColors() {
    const P = s => new DOMParser().parseFromString(s, 'application/xml'), th = []; if (this.themeXml) { const cs = P(this.themeXml).getElementsByTagNameNS('*', 'clrScheme')[0]; for (const e of cs ? cs.children : []) { const c = e.children[0]; th.push(c.getAttribute('lastClr') || c.getAttribute('val')); } [th[0], th[1], th[2], th[3]] = [th[1], th[0], th[3], th[2]]; } return th;
  }
  styles() {
    if (this._st) return this._st; const P = s => new DOMParser().parseFromString(s, 'application/xml'), d = P(this.stylesXml), kid = (e, n) => e ? [...e.children].find(c => c.localName === n) : null, kids = (n, c) => { const e = kid(d.documentElement, n); return e ? [...e.children].filter(y => y.localName === c) : []; };
    const th = this.themeColors();
    const ci = [...d.getElementsByTagName('rgbColor')].map(e => e.getAttribute('rgb').slice(2)), STD = Book.STDCOL;
    const color = e => { if (!e) return ''; let h = e.getAttribute('rgb') ? e.getAttribute('rgb').slice(-6) : e.hasAttribute('theme') ? th[+e.getAttribute('theme')] : e.hasAttribute('indexed') ? (ci.length ? ci : STD)[+e.getAttribute('indexed')] : ''; if (!h) return ''; const t = +(e.getAttribute('tint') || 0); if (t) h = tint(h, t); return '#' + h; };
    const font = f => ({ b: !!kid(f, 'b'), i: !!kid(f, 'i'), st: !!kid(f, 'strike'), sz: +(kid(f, 'sz') ? kid(f, 'sz').getAttribute('val') : 0), col: color(kid(f, 'color')) }), fill = (f, dx) => { const p = kid(f, 'patternFill'); if (!p) return ''; const t = p.getAttribute('patternType'); if (dx) return color(kid(p, 'bgColor')) || color(kid(p, 'fgColor')); return !t || t === 'none' ? '' : color(kid(p, 'fgColor')); };
    const W = { thin: '1px solid', hair: '1px dotted', dotted: '1px dotted', dashed: '1px dashed', dashDot: '1px dashed', medium: '2px solid', mediumDashed: '2px dashed', thick: '3px solid', double: '3px double' }, border = b => { const o = {}; for (const s of ['left', 'right', 'top', 'bottom']) { const e = kid(b, s), t = e && e.getAttribute('style'); o[s] = t ? `${W[t] || '1px solid'} ${color(kid(e, 'color')) || '#000'}` : ''; } return o; };
    const nf = {}; for (const e of kids('numFmts', 'numFmt')) nf[e.getAttribute('numFmtId')] = e.getAttribute('formatCode');
    const F = kids('fonts', 'font').map(font), L = kids('fills', 'fill').map(f => fill(f)), Bd = kids('borders', 'border').map(border);
    const xf = kids('cellXfs', 'xf').map(e => { const a = kid(e, 'alignment'), g = n => a ? a.getAttribute(n) : null, id = e.getAttribute('numFmtId'); return { font: F[+e.getAttribute('fontId')] || {}, fill: L[+e.getAttribute('fillId')] || '', bd: Bd[+e.getAttribute('borderId')] || {}, fmt: nf[id] || Book.BUILTIN[id] || 'General', h: g('horizontal'), v: g('vertical'), wrap: g('wrapText') === '1', ind: +(g('indent') || 0) }; });
    const dxf = kids('dxfs', 'dxf').map(e => ({ fill: kid(e, 'fill') ? fill(kid(e, 'fill'), true) : '', font: kid(e, 'font') ? font(kid(e, 'font')) : null }));
    return this._st = { xf, dxf };
  }
  layout(name) {
    const S0 = this.sheets[name]; if (S0.lay) return S0.lay; const x = S0.xml, at = (s, n) => (s.match(new RegExp(` ${n}="([^"]*)"`)) || [])[1], fp = (x.match(/<sheetFormatPr[^>]*>/) || [''])[0], dw = +(at(fp, 'defaultColWidth') || 8.43), dh = +(at(fp, 'defaultRowHeight') || 15);
    const cols = {}, rows = {}; for (const m of x.matchAll(/<col [^>]*>/g)) for (let c = +at(m[0], 'min'); c <= Math.min(+at(m[0], 'max'), 200); c++) cols[c] = { w: at(m[0], 'hidden') === '1' ? 0 : +(at(m[0], 'width') || dw) };
    for (const m of x.matchAll(/<row r="(\d+)"[^>]*>/g)) rows[m[1]] = { h: at(m[0], 'hidden') === '1' ? 0 : +(at(m[0], 'ht') || dh) };
    const merges = [...x.matchAll(/<mergeCell ref="([A-Z]+)(\d+):([A-Z]+)(\d+)"/g)].map(m => ({ c1: colNum(m[1]), r1: +m[2], c2: colNum(m[3]), r2: +m[4] }));
    const cf = []; for (const m of x.matchAll(/<conditionalFormatting[^>]*sqref="([^"]*)"[^>]*>([\s\S]*?)<\/conditionalFormatting>/g)) { const rg = m[1].split(' ').map(q => { const [a, b] = q.split(':').map(splitRef); return { r1: a[0], c1: a[1], r2: (b || a)[0], c2: (b || a)[1] }; }); for (const u of m[2].matchAll(/<cfRule([^>]*)>([\s\S]*?)<\/cfRule>/g)) cf.push({ rg, type: at(u[1], 'type'), op: at(u[1], 'operator'), dx: +at(u[1], 'dxfId'), pr: +at(u[1], 'priority'), fs: [...u[2].matchAll(/<formula>([\s\S]*?)<\/formula>/g)].map(y => unxml(y[1])) }); }
    cf.sort((a, b) => a.pr - b.pr);
    const pane = (x.match(/<pane [^>]*state="frozen"[^>]*>/) || [''])[0];
    return S0.lay = { cols, rows, merges, cf, dw, dh, fx: +(at(pane, 'xSplit') || 0), fy: +(at(pane, 'ySplit') || 0) };
  }
  cfFor(name, r, c, v) {
    const L = this.layout(name); let fill = '', font = null;
    for (const q of L.cf) {
      const g = q.rg.find(y => r >= y.r1 && r <= y.r2 && c >= y.c1 && c <= y.c2); if (!g) continue; let hit = false; const o = q.rg[0], E = f => { const y = this.one(this.ev(parseFormula(f), { sh: name, r, c, dr: r - o.r1, dc: c - o.c1 })); if (isErr(y)) throw y; return y; };
      try { if (q.type === 'cellIs') { if (v == null && q.op !== 'equal') continue; const a = E(q.fs[0]), b = q.fs[1] != null ? E(q.fs[1]) : null, rk = z => typeof z === 'string' ? 1 : 0, cp = z => { const p = v == null ? 0 : v; return rk(p) !== rk(z) ? rk(p) - rk(z) : p < z ? -1 : p > z ? 1 : 0; }; if (isErr(v)) continue; hit = { equal: () => cp(a) === 0, notEqual: () => cp(a) !== 0, greaterThan: () => cp(a) > 0, lessThan: () => cp(a) < 0, greaterThanOrEqual: () => cp(a) >= 0, lessThanOrEqual: () => cp(a) <= 0, between: () => cp(a) >= 0 && cp(b) <= 0 }[q.op]?.() || false; } else if (q.fs.length) hit = !!E(q.fs[0]); } catch (e) { hit = false; }
      if (hit) { const d = this.styles().dxf[q.dx]; if (d) { fill = fill || d.fill; font = font || d.font; } }
    }
    return { fill, font };
  }
  spill(name, r, c, C, cols, cw, X, skip, span, o) { // 긴 글자가 옆의 빈 칸으로 넘어가 보이는 엑셀 동작
    const q = this.sheets[name].cells.get(colName(c) + r); if (!q) return null; const v = this.at(name, r, c), x = X(r, c); if (typeof v !== 'string' || !v || x.wrap || (x.h && !/^(general|left|centerContinuous)$/.test(x.h)) || (o.cell && o.cell(colName(c) + r, r, c, v))) return null;
    const need = [...v].reduce((a, h) => a + (h > '\u1100' ? 1 : .56), 0) * ((x.font || {}).sz || 11) * 1.25; let w = cw(c), n = c, i = cols.indexOf(c); const cc = x.h === 'centerContinuous'; while ((cc || w < need) && cols[i + 1]) { const k = cols[i + 1]; if (cc && X(r, k).h !== 'centerContinuous') break; if (skip.has(r + ',' + k) || span.has(r + ',' + k) || this.at(name, r, k) != null || ((X(r, k).bd || {}).left || (X(r, n).bd || {}).right)) break; n = k; w += cw(k); i++; }
    if (n === c) return null; let cs = 0; for (const k of cols) if (k >= c && k <= n) { cs++; if (k > c) skip.add(r + ',' + k); } return { r1: r, r2: r, c1: c, c2: n, rs: 1, cs };
  }
  html(name, o = {}) { // 시트를 엑셀과 같은 모양의 표로
    const S0 = this.sheets[name], L = this.layout(name), st = this.styles(), px = w => Math.round(w * 7 + 5), cw = c => L.cols[c] ? (L.cols[c].w ? px(L.cols[c].w) : 0) : px(L.dw), rh = r => L.rows[r] ? L.rows[r].h * 4 / 3 : L.dh * 4 / 3;
    let R = S0.maxR, C = S0.maxC; for (const [, c] of S0.cells) { const x = st.xf[c.s]; if (x && (x.fill || x.bd.bottom || x.bd.right) && c.r <= S0.maxR + 2 && c.c <= S0.maxC + 1) { R = Math.max(R, c.r); C = Math.max(C, c.c); } } R = Math.min(R, o.maxRow || R); C = Math.min(C, o.maxCol || C);
    const fx = o.fx ?? L.fx, fy = o.fy ?? L.fy, r0 = o.minRow || 1, span = new Map(), skip = new Set(), vis = (a, b, f) => { let n = 0; for (let i = a; i <= b; i++) if (f(i)) n++; return n; };
    for (const m of L.merges) { if (m.r1 > R || m.c1 > C) continue; let first = null; for (let r = m.r1; r <= Math.min(m.r2, R); r++) for (let c = m.c1; c <= Math.min(m.c2, C); c++) { if (!rh(r) || !cw(c)) continue; if (!first) { first = r + ',' + c; span.set(first, { ...m, rs: vis(r, Math.min(m.r2, R), rh), cs: vis(c, Math.min(m.c2, C), cw) }); } else skip.add(r + ',' + c); } }
    const X = (r, c) => { const q = S0.cells.get(colName(c) + r); return q ? st.xf[q.s] || {} : {}; }, cols = []; let left = 0; const lx = {}; for (let c = 1; c <= C; c++) if (cw(c)) { cols.push(c); lx[c] = left; left += cw(c); }
    let top = 0, h = `<table class="xl" style="width:${left}px"><colgroup>${cols.map(c => `<col style="width:${cw(c)}px">`).join('')}</colgroup><tbody>`;
    for (let r = r0; r <= R; r++) {
      if (!rh(r)) continue; h += `<tr style="height:${rh(r)}px">`;
      for (const c of cols) {
        const k = r + ',' + c; if (skip.has(k)) continue; const m = span.get(k) || this.spill(name, r, c, C, cols, cw, X, skip, span, o), or = m ? m.r1 : r, oc = m ? m.c1 : c, ref = colName(oc) + or, q = S0.cells.get(ref), x = X(or, oc), v = this.at(name, or, oc), cf = L.cf.length ? this.cfFor(name, or, oc, v) : {}, lr = m ? m.r2 : r, lc = m ? m.c2 : c;
        const f = fmtValue(v, x.fmt || 'General'), ft = { ...(x.font || {}), ...(cf.font ? { b: cf.font.b || (x.font || {}).b, col: cf.font.col || (x.font || {}).col } : {}) }, bg = cf.fill || x.fill, s = [];
        const bR = (X(lr, lc).bd || {}).right || (X(r, lc + 1).bd || {}).left, bB = (X(lr, lc).bd || {}).bottom || (X(lr + 1, c).bd || {}).top, bL = c === cols[0] && (x.bd || {}).left, bT = r === r0 && (x.bd || {}).top;
        if (bg) s.push('background:' + bg); if (ft.b) s.push('font-weight:700'); if (ft.i) s.push('font-style:italic'); if (ft.st) s.push('text-decoration:line-through'); if (ft.sz) s.push(`font-size:${(ft.sz * 1.2).toFixed(1)}px`); if (f.color || ft.col) s.push('color:' + (f.color || ft.col));
        if (bR) s.push('border-right:' + bR); if (bB) s.push('border-bottom:' + bB); if (bL) s.push('border-left:' + bL); if (bT) s.push('border-top:' + bT);
        const al = x.h && x.h !== 'general' ? (/center/i.test(x.h) ? 'center' : x.h === 'right' ? 'right' : x.h === 'left' ? 'left' : 'center') : typeof v === 'number' ? 'right' : typeof v === 'boolean' || isErr(v) ? 'center' : 'left'; if (al !== 'left') s.push('text-align:' + al); s.push('vertical-align:' + (x.v === 'center' ? 'middle' : x.v === 'top' ? 'top' : 'bottom')); if (x.wrap) s.push('white-space:pre-wrap');
        const sx = lc <= fx, sy = lr <= fy; if (sx) s.push(`left:${lx[c]}px`); if (sy) s.push(`top:${top}px`);
        const ex = o.cell ? o.cell(ref, or, oc, v) : null, txt = esc(f.text);
        h += `<td${m && m.rs > 1 ? ` rowspan="${m.rs}"` : ''}${m && m.cs > 1 ? ` colspan="${m.cs}"` : ''} class="${sx ? 'fx ' : ''}${sy ? 'fy ' : ''}${ex && ex.cls || ''}" style="${esc(s.join(';'))}">${ex && ex.click ? `<button data-ref="${ref}" aria-label="${esc(ex.label || ref)}"${ex.tip ? ` title="${esc(ex.tip)}"` : ''}>${txt}</button>` : txt}</td>`;
      }
      h += '</tr>'; top += rh(r);
    }
    return h + '</tbody></table>';
  }
}
Book.STDCOL = '000000,FFFFFF,FF0000,00FF00,0000FF,FFFF00,FF00FF,00FFFF,000000,FFFFFF,FF0000,00FF00,0000FF,FFFF00,FF00FF,00FFFF,800000,008000,000080,808000,800080,008080,C0C0C0,808080,9999FF,993366,FFFFCC,CCFFFF,660066,FF8080,0066CC,CCCCFF,000080,FF00FF,FFFF00,00FFFF,800080,800000,008080,0000FF,00CCFF,CCFFFF,CCFFCC,FFFF99,99CCFF,FF99CC,CC99FF,FFCC99,3366FF,33CCCC,99CC00,FFCC00,FF9900,FF6600,666699,969696,003366,339966,003300,333300,993300,993366,333399,333333'.split(',');
Book.BUILTIN = { 0: 'General', 1: '0', 2: '0.00', 3: '#,##0', 4: '#,##0.00', 9: '0%', 10: '0.00%', 14: 'yyyy-mm-dd', 20: 'h:mm', 21: 'h:mm:ss', 22: 'yyyy-mm-dd h:mm', 37: '#,##0', 38: '#,##0', 41: '#,##0', 43: '#,##0.00', 45: 'mm:ss', 46: '[h]:mm:ss', 49: '@' };
function tint(h, t) {
  const c = [0, 2, 4].map(i => parseInt(h.substr(i, 2), 16) / 255), mx = Math.max(...c), mn = Math.min(...c); let l = (mx + mn) / 2, s = 0, u = 0; const d = mx - mn;
  if (d) { s = l > .5 ? d / (2 - mx - mn) : d / (mx + mn); u = mx === c[0] ? (c[1] - c[2]) / d + (c[1] < c[2] ? 6 : 0) : mx === c[1] ? (c[2] - c[0]) / d + 2 : (c[0] - c[1]) / d + 4; u /= 6; }
  l = t < 0 ? l * (1 + t) : l * (1 - t) + t; const q = l < .5 ? l * (1 + s) : l + s - l * s, p = 2 * l - q, g = x => { x = (x + 1) % 1; return x < 1 / 6 ? p + (q - p) * 6 * x : x < .5 ? q : x < 2 / 3 ? p + (q - p) * (2 / 3 - x) * 6 : p; };
  return (s ? [g(u + 1 / 3), g(u), g(u - 1 / 3)] : [l, l, l]).map(x => Math.round(x * 255).toString(16).padStart(2, '0')).join('');
}
function fmtValue(v, code) { // 엑셀 표시 형식
  if (v == null) return { text: '' }; if (isErr(v)) return { text: v.c }; if (typeof v === 'boolean') return { text: v ? 'TRUE' : 'FALSE' }; if (typeof v === 'string') return { text: v };
  const secs = code.split(/;(?=(?:[^"]*"[^"]*")*[^"]*$)/); let f = secs[0], n = v, color = ''; if (v < 0 && secs[1]) { f = secs[1]; n = -v; } else if (v === 0 && secs[2]) f = secs[2];
  if (/\[red\]/i.test(f)) color = '#ff0000'; f = f.replace(/\[(red|black|blue|white|green|yellow|magenta|cyan|\$[^\]]*)\]/gi, '');
  if (/general/i.test(f) || f === '@' || f === '') return { text: String(+n.toPrecision(10)), color };
  f = f.replace(/_./g, '').replace(/\*./g, ''); const lit = []; f = f.replace(/"([^"]*)"|\\(.)/g, (_, a, b) => { lit.push(a ?? b); return '\u0001' + String.fromCharCode(0xe000 + lit.length - 1); }); const back = s => s.replace(/\u0001([\ue000-\uefff])/g, (_, c) => lit[c.charCodeAt(0) - 0xe000]);
  if (/[ymdhs]/i.test(f)) {
    if (n < 0) return { text: '#####', color }; const tot = Math.round(n * 86400), d = serialDate(tot / 86400), p2 = x => String(x).padStart(2, '0'); let prevH = false; const el = /\[h+\]/i.test(f);
    const out = f.replace(/\[h+\]|\[m+\]|yyyy|yy|mmmm|mmm|mm|m|dd|d|hh|h|ss|s|am\/pm|@/gi, (t, i) => { const u = t.toLowerCase(), nx = f.slice(i + t.length); let r; if (u[0] === '[') { r = u[1] === 'h' ? Math.floor(tot / 3600) : Math.floor(tot / 60); prevH = true; return r; } if (u[0] === 'm') { const mi = prevH || /^[^a-z]*s/i.test(nx); prevH = false; const val = mi ? d.getUTCMinutes() : d.getUTCMonth() + 1; return u.length > 1 ? p2(val) : val; } if (u[0] === 'h') { prevH = true; return u.length > 1 ? p2(d.getUTCHours()) : d.getUTCHours(); } if (u === 'yyyy') return d.getUTCFullYear(); if (u === 'yy') return p2(d.getUTCFullYear() % 100); if (u[0] === 'd') return u.length > 1 ? p2(d.getUTCDate()) : d.getUTCDate(); if (u[0] === 's') return u.length > 1 ? p2(d.getUTCSeconds()) : d.getUTCSeconds(); return ''; });
    return { text: back(out).trim(), color };
  }
  const m = f.match(/[#0?][#0?,]*(?:\.([0#?]+))?/); if (!m) return { text: back(f).trim(), color };
  const pct = f.includes('%'), dp = m[1] ? m[1].length : 0; let t = Math.abs(pct ? n * 100 : n).toFixed(dp); if (/,/.test(m[0])) t = t.replace(/\B(?=(\d{3})+(?!\d))(?<!\.\d*)/g, ','); if (n < 0) t = '-' + t;
  return { text: back(f.slice(0, m.index) + t + f.slice(m.index + m[0].length)).trim(), color };
}

// ───────────── .xlsb (이진 엑셀) — 기록 단위로 읽고, 바꾼 칸의 기록만 고쳐 같은 형식으로 저장 ─────────────
const BERR = { 0: '#NULL!', 7: '#DIV/0!', 15: '#VALUE!', 23: '#REF!', 29: '#NAME?', 36: '#NUM!', 42: '#N/A' };
const BFN = { 0: 'COUNT', 1: 'IF', 2: 'ISNA', 3: 'ISERROR', 4: 'SUM', 5: 'AVERAGE', 6: 'MIN', 7: 'MAX', 8: 'ROW', 9: 'COLUMN', 24: 'ABS,1', 25: 'INT,1', 27: 'ROUND,2', 29: 'INDEX', 31: 'MID,3', 32: 'LEN,1', 33: 'VALUE,1', 34: 'TRUE,0', 35: 'FALSE,0', 36: 'AND', 37: 'OR', 38: 'NOT,1', 39: 'MOD,2', 48: 'TEXT,2', 64: 'MATCH', 65: 'DATE,3', 66: 'TIME,3', 67: 'DAY,1', 68: 'MONTH,1', 69: 'YEAR,1', 70: 'WEEKDAY', 71: 'HOUR,1', 72: 'MINUTE,1', 73: 'SECOND,1', 74: 'NOW,0', 76: 'ROWS,1', 77: 'COLUMNS,1', 78: 'OFFSET', 82: 'SEARCH', 100: 'CHOOSE', 101: 'HLOOKUP', 102: 'VLOOKUP', 115: 'LEFT', 116: 'RIGHT', 118: 'TRIM,1', 120: 'SUBSTITUTE', 124: 'FIND', 126: 'ISERR,1', 127: 'ISTEXT,1', 128: 'ISNUMBER,1', 129: 'ISBLANK,1', 148: 'INDIRECT', 169: 'COUNTA', 212: 'ROUNDUP,2', 213: 'ROUNDDOWN,2', 216: 'RANK', 221: 'TODAY,0', 228: 'SUMPRODUCT', 288: 'CEILING,2', 336: 'CONCATENATE', 344: 'SUBTOTAL', 345: 'SUMIF', 346: 'COUNTIF,2', 347: 'COUNTBLANK,1', 351: 'DATEDIF,3', 480: 'IFERROR,2', 481: 'COUNTIFS', 482: 'SUMIFS', 483: 'AVERAGEIF', 484: 'AVERAGEIFS' };
class Rd { // 바이트 읽기
  constructor(u, p = 0) { this.u = u; this.p = p; this.v = new DataView(u.buffer, u.byteOffset, u.byteLength); }
  u8() { return this.v.getUint8(this.p++); } u16() { this.p += 2; return this.v.getUint16(this.p - 2, true); } i16() { this.p += 2; return this.v.getInt16(this.p - 2, true); } u32() { this.p += 4; return this.v.getUint32(this.p - 4, true); } i32() { this.p += 4; return this.v.getInt32(this.p - 4, true); } f64() { this.p += 8; return this.v.getFloat64(this.p - 8, true); }
  chars(n) { let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(this.u16()); return s; } str() { const n = this.u32(); return n === 0xffffffff ? '' : this.chars(n); }
}
function binRecs(u) { const out = []; let p = 0; while (p < u.length) { const at = p; let t = u[p++]; if (t & 128) t = (t & 127) | ((u[p++] & 127) << 7); let n = 0, k = 0, b; do { b = u[p++]; n |= (b & 127) << (7 * k++); } while (b & 128 && k < 4); out.push({ t, d: u.subarray(p, p + n), raw: u.subarray(at, p + n) }); p += n; } return out; }
function binRec(t, d) { const h = t < 128 ? [t] : [(t & 127) | 128, t >> 7]; let n = d.length; do { const b = n & 127; n >>= 7; h.push(n ? b | 128 : b); } while (n); const o = new Uint8Array(h.length + d.length); o.set(h); o.set(d, h.length); return o; }
const joinU8 = a => { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const le = (n, b) => { const o = new Uint8Array(b); for (let i = 0; i < b; i++) o[i] = (n >>> (8 * i)) & 255; return o; }, leF = v => new Uint8Array(new Float64Array([v]).buffer), leS = s => { const o = new Uint8Array(4 + s.length * 2); o.set(le(s.length, 4)); for (let i = 0; i < s.length; i++) { o[4 + i * 2] = s.charCodeAt(i) & 255; o[5 + i * 2] = s.charCodeAt(i) >> 8; } return o; };
class BinBook extends Book {
  static async openBin(zip) {
    const b = new BinBook(); b.bin = true; b.zip = zip; b.sheets = {}; b.order = []; b.edits = new Map(); b.memo = new Map();
    const P = s => new DOMParser().parseFromString(s, 'application/xml'), rel = {}; for (const r of P(await zipText(zip, 'xl/_rels/workbook.bin.rels')).getElementsByTagNameNS('*', 'Relationship')) rel[r.getAttribute('Id')] = r.getAttribute('Target').replace(/^\/xl\/|^\//, '');
    b.names = []; b.xti = []; const tabs = [], sup = []; for (const { t, d } of binRecs(await zipBytes(zip, 'xl/workbook.bin'))) {
      if (t === 156) { const r = new Rd(d, 8), id = r.str(); tabs.push({ id, name: r.str() }); } else if (t === 357) sup.push('self'); else if (t === 355 || t === 358 || t === 359 || t === 667) sup.push(t === 358 ? 'same' : ''); else if (t === 362) { const r = new Rd(d), n = r.u32(); for (let i = 0; i < n; i++) b.xti.push([r.u32(), r.i32(), r.i32()]); } else if (t === 39) { const r = new Rd(d, 9); b.names.push(r.str()); }
    }
    b.tabs = tabs.map(x => x.name); b.sup = sup; b.sst = []; const st = await zipBytes(zip, 'xl/sharedStrings.bin'); if (st) for (const { t, d } of binRecs(st)) if (t === 19) b.sst.push(new Rd(d, 1).str()); b.sstIdx = new Map(); b.sst.forEach((s, i) => b.sstIdx.has(s) || b.sstIdx.set(s, i));
    for (const { id, name } of tabs) { const path = 'xl/' + rel[id], u = await zipBytes(zip, path); if (!u) continue; const recs = binRecs(u); if (!recs.some(r => r.t === 145)) continue; b.sheets[name] = { name, path, recs }; b.readSheet(b.sheets[name]); b.order.push(name); }
    b.stylesBin = await zipBytes(zip, 'xl/styles.bin'); b.themeXml = await zipText(zip, 'xl/theme/theme1.xml'); return b;
  }
  readSheet(S0) {
    const cells = new Map(), rows = {}, cols = {}, merges = [], cf = [], shr = [], later = []; let r = -1, maxR = 0, maxC = 0, rows0 = 0, dw = 8.43, dh = 16.5, fx = 0, fy = 0, cur = null;
    S0.recs.forEach(({ t, d }, i) => {
      if (t === 0) { const q = new Rd(d); r = q.u32() + 1; q.p = 8; const h = q.u16() / 20, f = d[11]; rows[r] = { h: f & 16 ? 0 : h }; }
      else if (t >= 1 && t <= 11) {
        const q = new Rd(d), c = q.u32() + 1, s = q.u16() | (q.u8() << 16); q.p = 8; const cell = { r, c, s, v: null, f: null, rec: i };
        if (t === 2) { const k = q.u32(); let x = k & 2 ? (k | 0) >> 2 : new DataView(new Uint8Array([0, 0, 0, 0, ...le(k & ~3, 4)]).buffer).getFloat64(0, true); cell.v = k & 1 ? x / 100 : x; } else if (t === 3 || t === 11) cell.v = new XErr(BERR[q.u8()] || '#N/A'); else if (t === 4 || t === 10) cell.v = !!q.u8(); else if (t === 5 || t === 9) cell.v = q.f64(); else if (t === 6 || t === 8) cell.v = q.str(); else if (t === 7) cell.v = this.sst[q.u32()] ?? '';
        if (t >= 8) { cell.cache = cell.v; cell.tail = q.p; q.p += 2; const n = q.u32(), at = q.p; cell.dr = cell.dc = 0; if (d[at] === 1) { later.push([cell, new Rd(d, at + 1).u32() + 1]); } else cell.f = this.fml(d, at, n, r, c); }
        cells.set(colName(c) + r, cell); rows0 = Math.max(rows0, r); if (cell.v != null || t >= 8) { maxR = Math.max(maxR, r); maxC = Math.max(maxC, c); } cur = cell;
      }
      else if (t === 427) { const q = new Rd(d), g = { r1: q.u32() + 1, r2: q.u32() + 1, c1: q.u32() + 1, c2: q.u32() + 1, n: q.u32(), d }; g.at = q.p; g.row = cur && cur.r; shr.push(g); if (cur) cur.si = 'm'; }
      else if (t === 426 && cur) { cur.f = 'UNSUPPORTED()'; cur.si = 'm'; }
      else if (t === 60) { const q = new Rd(d), a = q.u32() + 1, b = q.u32() + 1, w = q.u32() / 256; q.p += 4; const f = q.u16(); for (let c = a; c <= Math.min(b, 200); c++) cols[c] = { w: f & 1 ? 0 : w }; }
      else if (t === 485) { const q = new Rd(d), g = q.u32(), n = q.u16(); dh = q.u16() / 20; dw = g !== 0xffffffff ? g / 256 : n + .71; }
      else if (t === 176) { const q = new Rd(d); merges.push({ r1: q.u32() + 1, r2: q.u32() + 1, c1: q.u32() + 1, c2: q.u32() + 1 }); }
      else if (t === 151) { const q = new Rd(d), x = q.f64(), y = q.f64(); if (d[28] & 1) { fx = x; fy = y; } }
      else if (t === 461) { const q = new Rd(d, 8), n = q.u32(), rg = []; for (let k = 0; k < n; k++) { const a = q.u32() + 1, b = q.u32() + 1; rg.push({ r1: a, r2: b, c1: q.u32() + 1, c2: q.u32() + 1 }); } cf.g = rg; }
      else if (t === 463 && cf.g) { try { const q = new Rd(d), ty = q.u32(); q.u32(); const dx = q.i32(), pr = q.u32(), par = q.u32(); q.p += 10; const nf = [q.u32(), q.u32(), q.u32()]; q.str(); const o = cf.g[0], fs = []; for (const k of nf) if (k) { const n = q.u32(); fs.push(this.fml(d, q.p, n, o.r1, o.c1)); q.p += n; q.p += q.u32(); } if (ty === 1 || ty === 2) cf.push({ rg: cf.g, type: ty === 1 ? 'cellIs' : 'expression', op: ['', 'between', 'notBetween', 'equal', 'notEqual', 'greaterThan', 'lessThan', 'greaterThanOrEqual', 'lessThanOrEqual'][par], dx, pr, fs }); } catch (e) { console.warn('조건부 서식 건너뜀', e); } }
    });
    for (const [cell, row] of later) { const g = shr.filter(x => cell.r >= x.r1 && cell.r <= x.r2 && cell.c >= x.c1 && cell.c <= x.c2), h = g.find(x => x.row === row) || g[0]; cell.f = h ? this.fml(h.d, h.at, h.n, cell.r, cell.c) : 'UNSUPPORTED()'; }
    cf.sort((a, b) => a.pr - b.pr); Object.assign(S0, { cells, maxR, maxC, rows0, lay: { cols, rows, merges, cf, dw, dh, fx, fy } });
  }
  fml(d, at, n, r, c) { try { return this.ptg(d, at, n, r, c); } catch (e) { return 'UNSUPPORTED()'; } } // 해석하지 못하면 저장된 값을 쓴다
  xtiName(i) { const x = this.xti[i]; if (!x || !['self', 'same'].includes(this.sup[x[0]]) || x[1] !== x[2] || x[1] < 0) throw new Error('외부 참조'); return quoteName(this.tabs[x[1]]); }
  ptg(d, at, n, r0, c0) { // 수식 토큰(역순)을 글자 수식으로
    const q = new Rd(d, at), end = at + n, st = [], OP = { 3: '+', 4: '-', 5: '*', 6: '/', 7: '^', 8: '&', 9: '<', 10: '<=', 11: '=', 12: '>=', 13: '>', 14: '<>' }, bad = () => { throw new Error('ptg'); };
    const loc = rel => { const r = q.u32(), k = q.u16(); return [r, k, rel]; }, nm = ([r, k, rel]) => { let c = k & 0x3fff; if (rel) { if (k & 0x8000) r = (r0 - 1 + r) & 0xfffff; if (k & 0x4000) c = (c0 - 1 + c) & 0x3fff; } return [r + 1, c + 1]; };
    const ref = a => { const [r, c] = nm(a); return colName(c) + r; }, area = rel => { const a = q.u32(), b = q.u32(), x = q.u16(), y = q.u16(), [r1, c1] = nm([a, x, rel]), [r2, c2] = nm([b, y, rel]); return r1 === 1 && r2 === 1048576 ? `${colName(c1)}:${colName(c2)}` : `${colName(c1)}${r1}:${colName(c2)}${r2}`; };
    const call = (name, k) => { const a = k ? st.splice(-k) : []; if (a.length !== k) bad(); st.push(`${name}(${a.join(',')})`); };
    while (q.p < end) {
      let t = q.u8(); if (t >= 0x40) t = (t & 0x1f) | 0x20;
      if (OP[t]) { const b = st.pop(), a = st.pop(); st.push(`(${a}${OP[t]}${b})`); } else switch (t) {
        case 0x12: st.push(`(+${st.pop()})`); break; case 0x13: st.push(`(-${st.pop()})`); break; case 0x14: st.push(`(${st.pop()}%)`); break; case 0x15: break; case 0x16: st.push(''); break;
        case 0x17: st.push(`"${q.chars(q.u16()).replace(/"/g, '""')}"`); break; case 0x1c: st.push(BERR[q.u8()] || bad()); break; case 0x1d: st.push(q.u8() ? 'TRUE' : 'FALSE'); break; case 0x1e: st.push(String(q.u16())); break; case 0x1f: st.push(String(q.f64())); break;
        case 0x19: { const a = q.u8(); if (a & 4) { const k = q.u16(); q.p += (k + 1) * 2; } else { q.p += 2; if (a & 16) call('SUM', 1); } break; }
        case 0x21: { const f = (BFN[q.u16()] || bad()).split(','); if (f.length < 2) bad(); call(f[0], +f[1]); break; }
        case 0x22: { const k = q.u8(), i = q.u16(); if (i === 255) { const a = st.splice(-k), name = a.shift(); if (!/^_xlfn\.[A-Z.]+$/.test(name)) bad(); st.push(`${name}(${a.join(',')})`); } else call((BFN[i & 0x7fff] || bad()).split(',')[0], k); break; }
        case 0x23: st.push(this.names[q.u32() - 1] || bad()); break;
        case 0x24: st.push(ref(loc(false))); break; case 0x25: st.push(area(false)); break; case 0x2c: st.push(ref(loc(true))); break; case 0x2d: st.push(area(true)); break;
        case 0x26: case 0x27: case 0x28: q.p += 6; break; case 0x29: q.p += 2; break; case 0x2a: q.p += 6; st.push('#REF!'); break; case 0x2b: q.p += 12; st.push('#REF!'); break;
        case 0x3a: { const s = this.xtiName(q.u16()); st.push(s + ref(loc(false))); break; } case 0x3b: { const s = this.xtiName(q.u16()); st.push(s + area(false)); break; } case 0x3c: q.p += 8; st.push('#REF!'); break; case 0x3d: q.p += 14; st.push('#REF!'); break;
        default: bad();
      }
    }
    if (st.length !== 1) bad(); return st[0];
  }
  layout(name) { return this.sheets[name].lay; }
  setFormula(sh, ref, f) { const [r, c] = splitRef(ref); let v; try { v = this.one(this.ev(parseFormula(f), { sh, r, c, dr: 0, dc: 0 })); } catch (e) { if (!isErr(e)) throw e; v = null; } this.set(sh, ref, v === '' ? null : v); } // 이진 수식은 새로 쓰지 않고 계산값을 넣는다
  styles() {
    if (this._st) return this._st; const th = this.themeColors(), STD = Book.STDCOL, ci = [], F = [], L = [], B = [], nf = {}, xf = [], dxf = []; let inX = false;
    const recs = binRecs(this.stylesBin); for (const { t, d } of recs) if (t === 475) ci.push([d[0], d[1], d[2]].map(x => x.toString(16).padStart(2, '0')).join(''));
    const mk = (ty, ix, tn, rgb) => { let h = ty === 3 ? th[ix] : ty === 2 ? rgb.map(x => x.toString(16).padStart(2, '0')).join('') : ty === 1 ? (ci.length ? ci : STD)[ix] || '' : ''; if (!h) return ''; const k = tn > 0 ? tn / 32767 : tn / 32768; return '#' + (k ? tint(h, k) : h); }, color = q => { const a = q.u8() >> 1, ix = q.u8(), tn = q.i16(), rgb = [q.u8(), q.u8(), q.u8()]; q.p++; return mk(a, ix, tn, rgb); };
    const W = ['', '1px solid', '2px solid', '1px dashed', '1px dotted', '3px solid', '3px double', '1px dotted', '2px dashed', '1px dashed', '2px dashed', '1px dashed', '2px dashed', '2px dashed'], AH = ['', 'left', 'center', 'right', 'fill', 'justify', 'centerContinuous', 'distributed'], AV = ['top', 'center', 'bottom', 'justify', 'distributed'];
    for (const { t, d } of recs) {
      const q = new Rd(d);
      if (t === 44) nf[q.u16()] = q.str(); else if (t === 43) { const sz = q.u16() / 20, g = q.u16(), w = q.u16(); q.p = 12; F.push({ b: w >= 600, i: !!(g & 2), st: !!(g & 8), sz, col: color(q) }); } else if (t === 45) { const p = q.u32(), fg = color(q); L.push(p && p !== 40 ? fg : ''); } else if (t === 46) { q.u8(); const o = {}; for (const s of ['top', 'bottom', 'left', 'right']) { const g = q.u16(), c = color(q); o[s] = g ? `${W[g] || '1px solid'} ${c || '#000'}` : ''; } B.push(o); }
      else if (t === 617) inX = true; else if (t === 618) inX = false; else if (t === 47 && inX) { q.u16(); const id = q.u16(), f = q.u16(), l = q.u16(), b = q.u16(); q.u8(); const ind = q.u8(), a = q.u16(); xf.push({ font: F[f] || {}, fill: L[l] || '', bd: B[b] || {}, fmt: id, h: AH[a & 7] || null, v: AV[(a >> 3) & 7] || null, wrap: !!(a & 64), ind }); }
      else if (t === 507) { q.u16(); const n = q.u16(), o = { fill: '', font: null }; let fg = '', bg = ''; for (let i = 0; i < n; i++) { const p = q.p, ty = q.u16(), cb = q.u16(); if ([1, 2, 5].includes(ty)) { const c = color(q); if (ty === 1) fg = c; else if (ty === 2) bg = c; else (o.font = o.font || {}).col = c; } else if (ty === 25) (o.font = o.font || {}).b = q.u16() >= 600; q.p = p + cb; } o.fill = bg || fg; dxf.push(o); }
    }
    for (const x of xf) x.fmt = nf[x.fmt] || Book.BUILTIN[x.fmt] || 'General'; return this._st = { xf, dxf };
  }
  async dropIndex(zip, path) { // 줄 위치 색인(binaryIndex)은 시트를 고치면 맞지 않으므로 뺀다. 엑셀이 저장할 때 다시 만든다
    const rp = path.replace(/([^/]+)$/, '_rels/$1.rels'), t = await zipText(zip, rp); if (!t) return; const m = t.match(/<Relationship [^>]*xlBinaryIndex[^>]*\/>/); if (!m) return; const g = 'xl/worksheets/' + m[0].match(/Target="([^"]+)"/)[1].split('/').pop();
    const rest = t.replace(m[0], ''); if (/<Relationship /.test(rest)) await zipSet(zip, rp, rest); else zip.splice(zip.findIndex(f => f.name === rp), 1);
    const i = zip.findIndex(f => f.name === g); if (i >= 0) zip.splice(i, 1); const ct = await zipText(zip, '[Content_Types].xml'); await zipSet(zip, '[Content_Types].xml', ct.replace(new RegExp(`<Override[^>]*PartName="/${g.replace(/[.]/g, '\\.')}"[^>]*/>`), ''));
  }
  get mime() { return 'application/vnd.ms-excel.sheet.binary.macroEnabled.12'; }
  async parts() {
    const zip = this.zip.slice(), same = (a, b) => typeof a === 'number' && typeof b === 'number' ? Math.abs(a - b) <= 1e-12 * Math.max(1, Math.abs(a)) : isErr(a) && isErr(b) ? a.c === b.c : (a ?? '') === (b ?? ''), errNo = e => +(Object.keys(BERR).find(k => BERR[k] === e.c) || 42);
    const plain = c => { const hd = [le(c.c - 1, 4), le(c.s, 3), le(0, 1)], v = c.v; if (v == null) return binRec(1, joinU8(hd)); if (typeof v === 'number') return binRec(5, joinU8([...hd, leF(v)])); if (typeof v === 'boolean') return binRec(4, joinU8([...hd, le(+v, 1)])); if (isErr(v)) return binRec(3, joinU8([...hd, le(errNo(v), 1)])); return this.sstIdx.has(v) ? binRec(7, joinU8([...hd, le(this.sstIdx.get(v), 4)])) : binRec(6, joinU8([...hd, leS(v)])); };
    for (const name of this.order) {
      const S0 = this.sheets[name], ed = this.edits.get(name) || new Set(), out = S0.recs.map(x => this.report && !!ed.size && (x.t === 427 || x.t === 426) ? new Uint8Array(0) : x.raw), ins = new Map(); let hit = false;
      for (const [ref, c] of S0.cells) {
        if (c.rec == null) continue; const d = S0.recs[c.rec].d;
        if (ed.has(ref)) { out[c.rec] = plain(c); hit = true; } else if (c.f) { const v = this.at(name, c.r, c.c); if (same(v, c.cache)) continue; hit = true; const hd = d.subarray(0, 8), tail = d.subarray(c.tail); out[c.rec] = typeof v === 'number' ? binRec(9, joinU8([hd, leF(v), tail])) : typeof v === 'boolean' ? binRec(10, joinU8([hd, le(+v, 1), tail])) : isErr(v) ? binRec(11, joinU8([hd, le(errNo(v), 1), tail])) : binRec(8, joinU8([hd, leS(String(v ?? '')), tail])); }
      }
      const add = [...ed].map(ref => S0.cells.get(ref)).filter(c => c.rec == null && c.v != null).sort((a, b) => a.r - b.r || a.c - b.c);
      if (add.length) { // 원본에 없던 칸: 줄 안의 알맞은 자리에 끼우고, 없는 줄은 새로 만든다
        hit = true; const hdr = {}; S0.recs.forEach((x, i) => { if (x.t === 0) hdr[new Rd(x.d).u32() + 1] = i; }); const put = (i, u) => ins.has(i) ? ins.get(i).push(u) : ins.set(i, [u]), rs = [...new Set(add.map(c => c.r))], isCell = t => (t >= 1 && t <= 11) || [49, 50, 62, 426, 427, 428].includes(t);
        for (const r of rs) { const mine = add.filter(c => c.r === r), all = [...S0.cells.values()].filter(c => c.r === r && (c.rec != null || c.v != null)).map(c => c.c), sp = joinU8([le(1, 4), le(Math.min(...all) - 1, 4), le(Math.max(...all) - 1, 4)]);
          if (hdr[r] != null) { const h = hdr[r]; out[h] = binRec(0, joinU8([S0.recs[h].d.subarray(0, 13), sp])); for (const c of mine) { let i = h, after = h; while (S0.recs[i + 1] && isCell(S0.recs[i + 1].t)) { i++; const t = S0.recs[i].t; if (t >= 1 && t <= 11 && new Rd(S0.recs[i].d).u32() + 1 > c.c) break; after = i; } put(after, plain(c)); } }
          else { const nx = Object.keys(hdr).map(Number).filter(x => x > r).sort((a, b) => a - b)[0]; let i = nx ? hdr[nx] - 1 : S0.recs.findIndex(x => x.t === 146) - 1; if (nx) while ([37, 38, 1024].includes(S0.recs[i].t)) i--; else if (S0.recs[i].t === 37) i--; put(i, joinU8([binRec(0, joinU8([le(r - 1, 4), le(0, 4), le(Math.round(S0.lay.dh * 20), 2), le(0, 3), sp])), ...mine.map(plain)])); } }
        const w = S0.recs.findIndex(x => x.t === 148); if (w >= 0) { const q = new Rd(S0.recs[w].d), a = q.u32(), b = q.u32(), c = q.u32(), e = q.u32(); out[w] = binRec(148, joinU8([le(a, 4), le(Math.max(b, S0.maxR - 1), 4), le(c, 4), le(Math.max(e, S0.maxC - 1), 4)])); }
      }
      if (hit) { await this.dropIndex(zip, S0.path); await zipSet(zip, S0.path, joinU8(out.flatMap((u, i) => ins.has(i) ? [u, ...ins.get(i)] : [u]))); }
    }
    const wb = binRecs(await zipBytes(zip, 'xl/workbook.bin')); let ch = false; const wo = wb.map(x => { if (this.report || x.t !== 157 || x.d.length < 26 || x.d[24] & 1) return x.raw; ch = true; const d = x.d.slice(); d[24] |= 1; return binRec(157, d); }); if (ch) await zipSet(zip, 'xl/workbook.bin', joinU8(wo));
    await this.dropCalcChain(zip); return zip;
  }
  async trimBook(zip, keep) {
    const map = i => i < 0 ? i : keep.indexOf(this.tabs[i]), out = [], recs = binRecs(await zipBytes(zip, 'xl/workbook.bin')); // map: 뺀 시트를 가리키는 참조는 -1(삭제됨)
    for (let i = 0; i < recs.length; i++) { const { t, d, raw } = recs[i];
      if (t === 37 && recs[i + 1] && recs[i + 1].t === 2071) { while (recs[i].t !== 38) i++; continue; } // 내 컴퓨터(OneDrive) 저장 위치
      if (t === 156) { const r = new Rd(d, 8); r.str(); if (keep.includes(r.str())) out.push(raw); continue; }
      if (t === 158) { const c = d.slice(); c.fill(0, 20, 28); out.push(binRec(158, c)); continue; }
      if (t === 362) { const r = new Rd(d), n = r.u32(), a = [le(n, 4)]; for (let k = 0; k < n; k++) a.push(le(r.u32(), 4), le(map(r.i32()), 4), le(map(r.i32()), 4)); out.push(binRec(362, joinU8(a))); continue; }
      if (t === 39) { const l = new Rd(d, 5).i32(); if (l >= 0) { const k = map(l); if (k < 0) continue; const c = d.slice(); c.set(le(k, 4), 5); out.push(binRec(39, c)); continue; } }
      out.push(raw); }
    await zipSet(zip, 'xl/workbook.bin', joinU8(out)); const use = new Set();
    for (const [i, n] of keep.entries()) { const p = this.sheets[n].path, rs = binRecs(await zipBytes(zip, p)); await zipSet(zip, p, joinU8(rs.map(({ t, d, raw }) => { if (t === 7) use.add(new Rd(d, 8).u32()); if (t !== 137) return raw; const c = d.slice(); c[0] = i ? c[0] & ~64 : c[0] | 64; return binRec(137, c); }))); }
    const st = await zipBytes(zip, 'xl/sharedStrings.bin'); if (st) { let k = 0; await zipSet(zip, 'xl/sharedStrings.bin', joinU8(binRecs(st).map(x => x.t !== 19 || use.has(k++) ? x.raw : binRec(19, new Uint8Array(5))))); }
  }
}

// ───────────── 근태현황 · 연차사용대장 ─────────────
// S.data.books = { att: { '2027-01': {id,name,at} }, leave: { '2027': {id,name,at} } }  원본 엑셀은 media/{id}.bin, 원본 데이터 키(d)로 잠금
// S.data.att   = { raw: { '2027-01': { '04': [[13칸]…] } }, fix: { '2027-01-04|이름': { st, hrs, note } } }
// S.data.leaves = [{ id, name, type, dates[], doc, note, src: manual|excel|att, at, by }]
// 근태·휴가 자료는 열람자와 공유 링크에 주지 않는다 (redact)
const LTYPES = ['연차', '반차', '기타'], ASTATUS = ['정상', '정상/야근', '외근', '연차', '반차', '지각', '기타', '교육'];
const RAWHEAD = ['근무일자', '조직', '이름', '직급', '근무조', '근무스케줄', '출근시간', '퇴근시간', '출근판정', '퇴근판정', '지각시간', '야간근무시간', '총근무시간'];
const canSeeBooks = () => S.me && !S.shareId && !!S.dek && S.me.role !== 'viewer';
const HOLIDAYS = { // 관공서 공휴일 (우주항공청 2027년 월력요항 기준, 임시공휴일은 지정되면 추가)
  2027: { '01-01': '신정', '02-06': '설 연휴', '02-07': '설날', '02-08': '설 연휴', '02-09': '설 대체공휴일', '03-01': '삼일절', '05-01': '노동절', '05-03': '노동절 대체공휴일', '05-05': '어린이날', '05-13': '부처님오신날', '06-06': '현충일', '07-17': '제헌절', '07-19': '제헌절 대체공휴일', '08-15': '광복절', '08-16': '광복절 대체공휴일', '09-14': '추석 연휴', '09-15': '추석', '09-16': '추석 연휴', '10-03': '개천절', '10-04': '개천절 대체공휴일', '10-09': '한글날', '10-11': '한글날 대체공휴일', '12-25': '성탄절', '12-27': '성탄절 대체공휴일' },
};
const WD = '일월화수목금토', p2 = n => String(n).padStart(2, '0'), H8 = 8 / 24;
const isoD = d => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
const fromIso = s => { const [y, m, d] = s.split('-').map(Number); return D(y, m - 1, d); };
const holidayOf = iso => (HOLIDAYS[+iso.slice(0, 4)] || {})[iso.slice(5)] || '';
const offReason = iso => holidayOf(iso) || ([0, 6].includes(fromIso(iso).getDay()) ? '주말' : '');
const mdw = iso => { const d = fromIso(iso); return `${d.getMonth() + 1}/${d.getDate()}(${WD[d.getDay()]})`; };
function datesBetween(a, b) { const out = []; for (let d = fromIso(a), e = fromIso(b); d <= e && out.length < 400; d = addDays(d, 1)) out.push(isoD(d)); return out; }
const shortDates = ds => ds.length === 1 ? mdw(ds[0]) : `${mdw(ds[0])} ~ ${mdw(ds[ds.length - 1])}, ${ds.length}일`;
const squash = v => String(v ?? '').replace(/\s+/g, '');
const ymLabel = ym => `${ym.slice(0, 4)}년 ${+ym.slice(5)}월`;
const bk = () => { const d = S.data; d.books = d.books || {}; d.books.att = d.books.att || {}; d.books.leave = d.books.leave || {}; d.att = d.att || {}; d.att.raw = d.att.raw || {}; d.att.fix = d.att.fix || {}; d.leaves = d.leaves || []; return d; };
const attMonths = () => { const d = S.data; return [...new Set([...Object.keys((d.books || {}).att || {}), ...Object.keys((d.att || {}).raw || {})])].sort(); };
const leaveYears = () => { const d = S.data; return [...new Set([...Object.keys((d.books || {}).leave || {}), ...(d.leaves || []).map(e => e.dates[0].slice(0, 4))])].sort(); };
const leaveMap = (src) => { const m = new Map(); for (const e of S.data.leaves || []) if (!src || src(e)) for (const d of e.dates) m.set(`${e.name}|${d}`, e); return m; };

// 세콤 '반차+기타'(스페셜데이 등): 엑셀은 하루에 한 가지만 셀 수 있어, 회사 방식대로 기타는 그 주 토요일 칸에 적는다
const satOf = iso => { const d = fromIso(iso); return isoD(addDays(d, 6 - d.getDay())); };
function etcMap() { const m = new Map(), A = S.data.att || {}; for (const [ym, days] of Object.entries(A.raw || {})) for (const [dd, rows] of Object.entries(days)) for (const r of rows) if (/반차/.test(r[5]) && /기타/.test(r[5])) { const iso = `${ym}-${dd}`, fx = (A.fix || {})[`${iso}|${r[2]}`]; if (!(fx && fx.st && fx.st !== '반차')) m.set(`${r[2]}|${satOf(iso)}`, iso); } return m; }

// ── 원본 엑셀 보관 (원본 데이터 키로 잠금)
const TPLBYTES = new Map();
const openLocked = (key, id, f) => aesDec(key, f.subarray(0, 12), f.subarray(12), 'hrv-media:' + id);
async function tplBytes(id) {
  if (TPLBYTES.has(id)) return TPLBYTES.get(id); let b;
  try { b = await openLocked(S.dek, id, await fetchMediaBytes(id)); }
  catch (e) { if (!ghReady()) throw new Error('엑셀 양식이 아직 반영되지 않았습니다. 1~2분 뒤 다시 열어 주세요'); const r = await ghApi(`/contents/media/${id}.bin?ref=${encodeURIComponent(gh().branch || 'main')}`, { raw: true }); if (!r.ok) throw new Error('엑셀 양식을 불러오지 못했습니다'); b = await openLocked(S.dek, id, new Uint8Array(await r.arrayBuffer())); }
  TPLBYTES.set(id, b); return b;
}
const bookIds = () => { const b = (S.data.books || {}); return [...Object.values(b.att || {}), ...Object.values(b.leave || {})].map(x => x.id); };

// ── 근태 파일 구조 읽기
function attShape(b) {
  const s1 = b.order.find(n => /본부별\s*근태현황/.test(n)), s2 = b.order.find(n => /근무시간\s*통계/.test(n)), s3 = b.order.find(n => /근태현황$/.test(n) && n !== s1);
  if (!s1 || !s2 || !s3) return null;
  const t = String(b.val(s3, 'A1') || '').match(/(\d{4})\s*년\s*(\d{1,2})\s*월/); if (!t) throw new Error(`${s3} 시트 A1에서 연월을 찾지 못했습니다`);
  const y = +t[1], m = +t[2], last = new Date(y, m, 0).getDate(), ym = `${y}-${p2(m)}`; let hr = 0; for (let r = 1; r <= 40; r++) if (squash(b.val(s3, 'C' + r)) === '성명') { hr = r; break; } if (!hr) throw new Error(`${s3} 시트에서 '성명' 줄을 찾지 못했습니다`);
  const dcol = {}; for (let c = 4; c <= 40; c++) { const v = b.at(s3, hr - 1, c); if (typeof v === 'number' && v >= 1 && v <= 31 && !dcol[v]) dcol[v] = colName(c); } for (let d = 1; d <= last; d++) { if (!dcol[d]) throw new Error(`${s3} 시트에 ${d}일 칸이 없습니다`); if (!b.sheets[p2(d)]) throw new Error(`'${p2(d)}' 날짜 시트가 없습니다`); if (squash(b.val(p2(d), 'C1')) !== '이름' || squash(b.val(p2(d), 'M1')) !== '총근무시간') throw new Error(`'${p2(d)}' 시트의 제목 줄이 세콤 양식과 다릅니다`); }
  const staff = []; for (let r = hr + 1; r <= hr + 200; r += 3) { const n = b.val(s3, 'C' + r); if (typeof n !== 'string' || !n.trim()) break; if (squash(b.val(s3, 'C' + (r + 1))) !== '총근무') throw new Error(`${s3} ${n} 아래에 '총 근무' 줄이 없습니다`); staff.push({ name: n.trim(), row: r }); }
  if (!staff.length) throw new Error(`${s3} 시트에 직원이 없습니다`);
  const wk = []; for (let c = 1; c <= 60; c++) { const x = squash(b.at(s2, 4, c)).match(/^(\d)주차/); if (x) wk.push({ n: +x[1], col: colName(c) }); }
  const srow = {}; for (let r = 5; r <= 200; r++) { const n = b.val(s2, 'F' + r); if (typeof n === 'string' && n.trim() && squash(b.val(s2, 'G' + (r + 1))) === '실근무') srow[n.trim()] = r + 1; }
  return { kind: 'att', key: ym, y, m, last, s1, s2, s3, dcol, staff, wk, srow };
}
function dayRows(b, d) { const sh = p2(d), out = [], S0 = b.sheets[sh]; for (let r = 2; r <= S0.maxR; r++) { const row = RAWHEAD.map((_, i) => rawText(b.raw(sh, colName(i + 1) + r), i)); if (row[2]) out.push(row); } return out; }
function rawText(v, i) { // 세콤 원본은 모두 글자. 엑셀이 숫자로 바꿔 저장한 경우만 되돌린다
  if (v == null) return ''; if (typeof v !== 'number') return String(v).trim(); if (i === 0) return serialIso(v); const t = Math.round(v * 86400), hms = x => `${p2(Math.floor(x / 3600))}:${p2(Math.floor(x % 3600 / 60))}`;
  if (i === 6 || i === 7) return v > 1000 ? `${serialIso(v)} ${hms(t % 86400)}:${p2(t % 60)}` : hms(t); return i >= 10 ? hms(t) : String(v);
}
// 한 사람의 하루: 상태·총 근무를 정하고 확인할 점을 남긴다. 직접 고친 값 > 연차대장에 등록한 휴가 > 세콤 > 기본값
function resolveDay(name, iso, base, row, explicit) {
  const fix = ((S.data.att || {}).fix || {})[`${iso}|${name}`] || {}, o = { st: base || '', src: 'base', hrs: undefined, warn: [], fix, row };
  let raw = '';
  if (row) {
    const sc = row[5], out = base === '외근'; const night = textNum(row[11]) > 0;
    raw = /반차/.test(sc) ? '반차' : /연차|월차/.test(sc) ? '연차' : /휴가/.test(row[8]) || /예비군|민방위|경조|공가|병가|특별|휴가|휴무|생일|기념일|스페셜/.test(sc) ? '기타' : out ? '외근' : /지각/.test(row[8]) ? '지각' : night ? '정상/야근' : '정상';
    if (raw === '기타' || !/^(평일|연차|월차|오전반차|오후반차|반차|반차\+기타)$/.test(sc)) o.warn.push(['sched', `근무스케줄 '${sc}' → ${raw}`]);
    o.st = raw; o.src = 'raw';
  }
  if (explicit) { if (row && raw !== explicit.type) o.warn.push(['diff', `세콤 '${row[5]}' / 연차대장 '${explicit.type}'`]); o.st = explicit.type; o.src = 'leave'; }
  if (fix.st) { if (explicit && explicit.type !== fix.st) o.warn.push(['diff', `근태에서 직접 고친 값 '${fix.st}' / 연차대장 '${explicit.type}'`]); o.st = fix.st; o.src = 'fix'; o.warn = o.warn.filter(w => w[0] !== 'sched'); }
  if (row) {
    const tot = textNum(row[12]), has = tot > 0, noIn = !row[6] && !row[7];
    if (o.st === '연차' || o.st === '기타') o.hrs = has ? undefined : null;
    else if (base === '외근' && o.st === '외근') o.hrs = undefined;
    else if (!has) { o.hrs = o.st === '반차' ? H8 / 2 : H8; o.est = true; if (o.st !== '외근' && o.st !== '교육') o.warn.push(noIn && o.st !== '반차' ? ['none', '출퇴근 기록 없음'] : ['miss', `${row[6] ? '퇴근' : '출근'} 기록 없음`]); }
  } else if (o.src !== 'base' && (o.st === '연차' || o.st === '기타')) o.hrs = null;
  if (o.st && !ASTATUS.includes(o.st)) o.warn.push(['sched', `상태 '${o.st}' — 엑셀 집계에 들어가지 않는 글자`]);
  if (fix.hrs) { o.hrs = fix.hrs === '없음' ? null : textNum(fix.hrs); o.est = false; o.fixH = true; o.warn = o.warn.filter(w => w[0] !== 'miss'); }
  return o;
}
function keepTyped(b, A) { // 올린 근태 파일의 근태현황에 직접 적은 값이 자동 판정과 다르면 '직접 고침'으로 남긴다
  const exp = leaveMap(e => e.src !== 'att'), etc = etcMap(), F = S.data.att.fix, R = S.data.att.raw[A.key] || {}, hm = v => { const m = Math.round(v * 1440); return `${Math.floor(m / 60)}:${p2(m % 60)}`; }; let n = 0; const isos = [];
  for (let d = 1; d <= A.last; d++) { const dd = p2(d), iso = `${A.key}-${dd}`, rows = R[dd]; if (rows && JSON.stringify(rows) !== JSON.stringify(dayRows(b, d))) continue;
    for (const p of A.staff) { const ref = A.dcol[d] + p.row, base = b.raw(A.s3, ref), k = `${iso}|${p.name}`; if (typeof base !== 'string' || !base.trim()) continue; const row = rows && rows.find(r => r[2] === p.name), st = base.trim(), cur = F[k] || {}, x = {};
      if (!row) { if (st !== '정상' && st !== '외근' && cur.st !== st && !(exp.get(`${p.name}|${iso}`) || {}).type && !etc.has(`${p.name}|${iso}`)) x.st = st; }
      else { const o = resolveDay(p.name, iso, st === '외근' ? '외근' : '정상', row, exp.get(`${p.name}|${iso}`)); if (o.st !== st) x.st = st; const h = b.sheets[A.s3].cells.get(A.dcol[d] + (p.row + 1)); if (h && !h.f && st !== '외근') { const v = typeof h.v === 'string' ? textNum(h.v) : h.v, q = resolveDay(p.name, iso, '정상', row, x.st ? { type: x.st } : exp.get(`${p.name}|${iso}`)), a = q.hrs === undefined ? textNum(row[12]) - 1 / 24 : q.hrs; if (v == null || isNaN(v) ? a != null : a == null || Math.abs(a - v) > 1e-4) x.hrs = v == null || isNaN(v) ? '없음' : hm(v); } }
      if (Object.keys(x).length) { F[k] = { ...cur, ...x }; n++; isos.push(iso); } } }
  return { n, isos };
}
async function buildAtt(ym) { // 원본 양식 + 세콤 자료 + 고친 값 → 완성된 월 근태 파일
  const t = S.data.books.att[ym], b = await Book.open(await tplBytes(t.id)), A = attShape(b), raw = ((S.data.att || {}).raw || {})[ym] || {}, exp = leaveMap(e => e.src !== 'att'), info = {}, checks = { none: [], miss: [], diff: [], sched: [], off: [], over: [], stale: [] }, etc = etcMap(), noRaw = [];
  for (const c of ['A2', 'B2', 'C2']) if (/^\d{1,2}월전사근태현황$/.test(squash(b.val(A.s3, c)))) b.set(A.s3, c, null); // 2027년 양식의 근태현황 시트에만 잘못 들어간 제목. 줄은 그대로 두고 글자만 비운다
  for (let d = 1; d <= A.last; d++) {
    const dd = p2(d), rows = raw[dd], iso = `${ym}-${dd}`, by = {}; if (!rows && A.staff.some(p => b.raw(A.s3, A.dcol[d] + p.row) != null) && !offReason(iso)) { noRaw.push(d); const o = dayRows(b, d)[0]; if (o && !o[0].startsWith(iso)) checks.stale.push(`${d}일 시트에 ${o[0]} 자료가 남아 있음`); }
    if (rows) { const end = Math.max(rows.length + 1, b.sheets[dd].maxR); rows.forEach(r => by[r[2]] = r); for (let i = 0; i + 2 <= end; i++) for (let c = 0; c < 14; c++) { const v = !rows[i] ? null : c < 13 ? rows[i][c] || null : ((S.data.att.fix || {})[`${iso}|${rows[i][2]}`] || {}).note; if (c === 13 && !v && rows[i]) continue; const at = colName(c + 1) + (i + 2); if (rawText(b.raw(dd, at), c) !== (v || '')) b.set(dd, at, v || null); } }
    for (const p of A.staff) {
      const ref = A.dcol[d] + p.row, hrf = A.dcol[d] + (p.row + 1), base = b.raw(A.s3, ref); if (base == null) { const k = `${p.name}|${iso}`, w = exp.get(k) || (etc.has(k) ? { type: '기타' } : null), fx = (S.data.att.fix || {})[`${iso}|${p.name}`]; if (w || (fx && fx.st)) { b.set(A.s3, ref, fx && fx.st || w.type); info[ref] = { name: p.name, iso, st: fx && fx.st || w.type, src: fx && fx.st ? 'fix' : 'leave', warn: [], fix: fx || {}, row: by[p.name] }; } else if (by[p.name] && by[p.name][6]) checks.off.push(`${mdw(iso)} ${p.name}`); continue; }
      const o = resolveDay(p.name, iso, rows && base !== '외근' ? '정상' : base, by[p.name], exp.get(`${p.name}|${iso}`)); info[ref] = info[hrf] = { ...o, name: p.name, iso };
      if (rows && !by[p.name]) o.warn.push(['none', '세콤 자료에 없음']);
      if (o.st !== base) b.set(A.s3, ref, o.st);
      const hb = b.raw(A.s3, hrf), hn = typeof hb === 'string' ? textNum(hb) : hb;
      if (o.hrs !== undefined) { if (b.sheets[A.s3].cells.get(hrf).f || (o.hrs == null ? hn != null : hn == null || Math.abs(hn - o.hrs) > 1e-6)) b.set(A.s3, hrf, o.hrs); } else if (rows && base !== '외근' && !b.sheets[A.s3].cells.get(hrf).f) b.setFormula(A.s3, hrf, `IFERROR(VLOOKUP($C${p.row},'${dd}'!$C$2:$M$40,11,0)-TIME(1,0,0),"")`);
      for (const [k, x] of o.warn) checks[k].push(`${mdw(iso)} ${p.name} — ${x}`);
    }
  }
  for (const p of A.staff) for (const w of A.wk) { const v = A.srow[p.name] && b.val(A.s2, w.col + A.srow[p.name]); if (typeof v === 'number' && v * 24 >= 48) checks.over.push(`${p.name} ${w.n}주차 — ${fmtValue(v, '[h]:mm').text}${v * 24 > 52 ? ' (52시간 초과)' : ''}`); }
  return { b, A, info, checks, raw, noRaw };
}

// ── 연차사용대장 구조 읽기
function leaveShape(b) {
  const s1 = '연차사용내역'; if (!b.sheets[s1]) return null; let year = 0; for (const [, c] of b.sheets[s1].cells) { const y = typeof c.v === 'string' && c.v.match(/(\d{4})년도 연차 사용 내역/); if (y) { year = +y[1]; break; } } if (!year) throw new Error('연차사용내역 시트에서 연도를 찾지 못했습니다');
  let hr = 0; for (let r = 1; r <= 80; r++) if (squash(b.val(s1, 'C' + r)) === '성명' && squash(b.val(s1, 'B' + r)) === '연번') { hr = r; break; } if (!hr) throw new Error('연차사용내역 시트에서 표 제목 줄을 찾지 못했습니다'); if (!/잔여연차/.test(squash(b.val(s1, 'AZ' + hr)))) throw new Error('연차사용내역 AZ열이 잔여연차가 아닙니다');
  const months = {}, staff = {};
  for (let m = 1; m <= 12; m++) { const sh = `${m}월`; if (!b.sheets[sh]) throw new Error(`${sh} 시트가 없습니다`); const days = {}, rows = {}; for (let c = 1; c <= 60; c++) { const d = String(b.at(sh, 5, c) ?? '').match(/^(\d+)\/(\d+)$/); if (d && +d[1] === m) days[+d[2]] = colName(c); } const last = new Date(year, m, 0).getDate(); for (let d = 1; d <= last; d++) if (!days[d]) throw new Error(`${sh} 시트에 ${d}일 칸이 없습니다`);
    for (let r = 6; r <= Math.min(200, b.sheets[sh].maxR); r++) { const n = b.val(sh, 'C' + r); if (typeof n === 'string' && n.trim()) { if (rows[n.trim()]) throw new Error(`${sh} 시트에 같은 이름이 두 번 있습니다: ${n}`); rows[n.trim()] = r; } } months[m] = { sh, days, rows }; }
  for (let r = hr + 2; r <= b.sheets[s1].maxR; r++) { const n = b.val(s1, 'C' + r); if (squash(n) === '임원') break; if (typeof n === 'string' && n.trim() && months[1].rows[n.trim()]) staff[n.trim()] = { row: r, photo: squash(b.val(s1, 'I' + r)) === '사진실장' }; }
  if (!Object.keys(staff).length) throw new Error('직원 명단을 찾지 못했습니다');
  return { kind: 'leave', key: String(year), year, s1, hr, months, staff };
}
function leaveFilled(b, A) { const out = []; for (const M of Object.values(A.months)) for (const [n, r] of Object.entries(M.rows)) for (const [d, c] of Object.entries(M.days)) { const v = squash(b.raw(M.sh, c + r)); if (!v) continue; if (!LTYPES.includes(v)) throw new Error(`${M.sh} ${d}일 ${n} 칸에 '${v}'라고 적혀 있습니다. 연차·반차·기타만 쓸 수 있습니다`); out.push({ name: n, type: v, date: `${A.year}-${p2(parseInt(M.sh, 10))}-${p2(d)}` }); } return out; }
async function buildLeave(year) {
  const b = await Book.open(await tplBytes(S.data.books.leave[year].id)), A = leaveShape(b), map = leaveMap(), info = {};
  for (let m = 1; m <= 12; m++) { const M = A.months[m]; for (const [n, r] of Object.entries(M.rows)) for (const [d, c] of Object.entries(M.days)) { const iso = `${year}-${p2(m)}-${p2(d)}`, e = map.get(`${n}|${iso}`), was = squash(b.raw(M.sh, c + r)); info[M.sh + '!' + c + r] = { name: n, iso, e }; if ((e ? e.type : '') !== was) b.set(M.sh, c + r, e ? e.type : null); } }
  const orphan = [...new Set((S.data.leaves || []).filter(e => e.dates[0].startsWith(year) && !A.staff[e.name]).map(e => e.name))];
  const left = n => A.staff[n] ? b.val(A.s1, 'AZ' + A.staff[n].row) : null;
  return { b, A, info, orphan, left };
}

// ── 세콤 원본 읽기 (엑셀 파일 또는 붙여넣은 표)
function rawFromBook(b) { for (const n of b.order) for (let r = 1; r <= 10; r++) { if (squash(b.val(n, 'A' + r)) !== '근무일자') continue; const g = []; for (let i = r; i <= b.sheets[n].maxR; i++) { const row = []; for (let c = 1; c <= Math.max(14, b.sheets[n].maxC); c++) row.push(b.at(n, i, c)); g.push(row); } return rawFromGrid(g); } return null; }
function rawFromGrid(g) {
  const hd = g[0].map(squash), ix = RAWHEAD.map(h => hd.indexOf(h)), miss = RAWHEAD.filter((_, i) => ix[i] < 0); if (miss.length) throw new Error(`세콤 자료에 필요한 칸이 없습니다: ${miss.join(', ')}`);
  const out = {}, bad = []; let n = 0; for (let i = 1; i < g.length; i++) { const row = ix.map((c, k) => rawText(g[i][c], k)); if (!row[0] && !row[2]) continue; const d = row[0].match(/^(\d{4})[-.\/](\d{1,2})[-.\/](\d{1,2})/); if (!d || !row[2]) { bad.push(i + 1); continue; } const ym = `${d[1]}-${p2(d[2])}`, dd = p2(d[3]); const L = ((out[ym] = out[ym] || {})[dd] = out[ym][dd] || []); if (L.some(x => x[2] === row[2])) throw new Error(`${row[0]} ${row[2]} 자료가 두 번 있습니다`); L.push(row); n++; }
  if (bad.length) throw new Error(`날짜나 이름을 읽지 못한 줄이 있습니다: ${bad.slice(0, 5).join(', ')}번째 줄`); if (!n) throw new Error('세콤 자료에 내용이 없습니다'); return { kind: 'raw', months: out, n };
}
async function readUpload(file) {
  const bytes = new Uint8Array(await file.arrayBuffer()), b = await Book.open(bytes), a = attShape(b) || leaveShape(b); if (a) return { ...a, b, bytes, file: file.name };
  const r = rawFromBook(b); if (r) return { ...r, file: file.name }; throw new Error('세콤 자료, 월 근태 파일, 연차사용대장 중 어느 것인지 알 수 없습니다');
}

// ── 근태의 휴가를 연차대장에 맞춘다 (근태에서 온 기록만 더하고 뺀다)
async function syncLeaves(isos) {
  bk(); const res = { add: [], del: [] }, exp = leaveMap(e => e.src !== 'att'), cur = leaveMap(e => e.src === 'att'), etc = etcMap(), byYm = {}; isos = [...new Set(isos.flatMap(i => [i, satOf(i)]))]; for (const i of isos) (byYm[i.slice(0, 7)] = byYm[i.slice(0, 7)] || []).push(i);
  for (const [ym, list] of Object.entries(byYm)) {
    const raw = S.data.att.raw[ym] || {}; let names = null, field = new Set(); if (S.data.books.att[ym]) { const b = await Book.open(await tplBytes(S.data.books.att[ym].id)), A = attShape(b); names = A.staff.map(p => p.name); for (const p of A.staff) if (Object.values(A.dcol).some(c => b.raw(A.s3, c + p.row) === '외근')) field.add(p.name); }
    for (const iso of list) { const rows = raw[iso.slice(8)] || [], who = new Set([...rows.map(r => r[2]), ...(names || []), ...[...cur.keys(), ...etc.keys()].filter(k => k.endsWith('|' + iso)).map(k => k.split('|')[0])]);
      for (const n of who) { const row = rows.find(r => r[2] === n), fix = S.data.att.fix[`${iso}|${n}`], key = `${n}|${iso}`, had = cur.get(key), o = row || fix ? resolveDay(n, iso, field.has(n) ? '외근' : '정상', row, null) : { st: etc.has(key) ? '기타' : '' }, want = !exp.has(key) && (!offReason(iso) || (fix && fix.st) || etc.has(key)) && LTYPES.includes(o.st) ? o.st : '';
        if (had && had.type === want) continue; if (had) { S.data.leaves = S.data.leaves.filter(e => e !== had); res.del.push(`${mdw(iso)} ${n} ${had.type}`); } if (want) { S.data.leaves.push({ id: uid(), name: n, type: want, dates: [iso], doc: '', note: fix && fix.st ? '근태에서 직접 입력' : row ? `세콤 ${row[5]}` : etc.has(key) ? `세콤 반차+기타 ${mdw(etc.get(key))}분` : '', src: 'att', at: nowIso(), by: S.me.name || S.me.id }); res.add.push(`${mdw(iso)} ${n} ${want}`); } } }
  }
  return res;
}

// ── 파일 올리기: 종류는 내용으로 구분
function pickBooks() { if (!ghReady()) return openGithubHelp(); const i = document.createElement('input'); i.type = 'file'; i.accept = '.xlsx,.xlsb,.xlsm'; i.multiple = true; i.id = 'bkFile'; i.hidden = true; document.body.append(i); i.onchange = () => { const f = [...i.files]; i.remove(); if (f.length) takeFiles(f); }; i.oncancel = () => i.remove(); i.click(); }
async function takeFiles(files) { const got = [], bad = []; toast('파일을 읽는 중입니다…'); for (const f of files) { try { got.push(await readUpload(f)); } catch (e) { console.error(e); bad.push(`${f.name}: ${e.message}`); } } await applyUploads(got, bad); }
const ul = (a, n = 12) => `<ul>${a.slice(0, n).map(x => `<li>${esc(x)}</li>`).join('')}${a.length > n ? `<li>외 ${a.length - n}건</li>` : ''}</ul>`;
async function applyUploads(got, bad) {
  if (saving) return toast('저장이 끝난 뒤 다시 올려 주세요', true);
  const d = bk(), snap = JSON.stringify({ books: d.books, att: d.att, leaves: d.leaves }), lines = [], old = [], pend = [], touch = new Set(), now = nowIso(), me = S.me.name || S.me.id; let dest = '';
  const back = () => { const o = JSON.parse(snap); Object.assign(d, o); pend.forEach(i => { S.pendingMedia.delete(i); TPLBYTES.delete(i); }); };
  try {
    const store = async (g, slot) => { const id = 'bk' + uid(); S.pendingMedia.set(id, await encryptMediaWith(S.dek, id, g.bytes)); TPLBYTES.set(id, g.bytes); pend.push(id); if (slot[g.key]) old.push(slot[g.key].id); const was = !!slot[g.key]; slot[g.key] = { id, name: g.file, at: now }; return was; };
    for (const g of got.filter(x => x.kind === 'leave')) { // 대장을 먼저 등록해야 근태의 휴가와 겹치는지 볼 수 있다
      const have = leaveMap(), f = leaveFilled(g.b, g.A || g), add = f.filter(c => !have.has(`${c.name}|${c.date}`)), was = await store(g, d.books.leave);
      for (const c of add) d.leaves.push({ id: uid(), name: c.name, type: c.type, dates: [c.date], doc: '', note: '엑셀에서 가져옴', src: 'excel', at: now, by: me });
      lines.push(`<b>${g.year}년 연차사용대장</b> 양식 ${was ? '교체' : '등록'} — ${Object.keys(g.staff).length}명${add.length ? `, 적혀 있던 휴가 ${add.length}건 가져옴` : ''}`); dest = dest || `#/ledger/${g.key}`;
    }
    for (const g of got.filter(x => x.kind === 'att')) {
      const was = await store(g, d.books.att), R = d.att.raw[g.key] = d.att.raw[g.key] || {}; let k = 0; for (let i = 1; i <= g.last; i++) { const rows = dayRows(g.b, i); if (rows.length && !R[p2(i)] && rows.every(r => r[0].startsWith(`${g.key}-${p2(i)}`))) { R[p2(i)] = rows; k++; } } if (!Object.keys(R).length) delete d.att.raw[g.key]; else Object.keys(R).forEach(x => touch.add(`${g.key}-${x}`)); const kt = keepTyped(g.b, g); kt.isos.forEach(x => touch.add(x));
      lines.push(`<b>${ymLabel(g.key)} 근태 파일</b> 양식 ${was ? '교체' : '등록'} — ${g.staff.length}명${k ? `, 들어 있던 ${k}일치 자료 가져옴` : ''}${kt.n ? `, 근태현황에 직접 적은 값 ${kt.n}칸 유지` : ''}`); dest = `#/att/${g.key}`;
    }
    for (const g of got.filter(x => x.kind === 'raw')) for (const [ym, days] of Object.entries(g.months).sort()) {
      const R = d.att.raw[ym] = d.att.raw[ym] || {}, ks = Object.keys(days).sort(), rep = ks.filter(k => R[k]); for (const k of ks) { R[k] = days[k]; touch.add(`${ym}-${k}`); }
      lines.push(`<b>${ymLabel(ym)} 세콤 자료</b> ${ks.map(k => +k + '일').join(', ')}${rep.length ? ` (이미 있던 ${rep.map(k => +k + '일').join(', ')}은 새 자료로 교체)` : ''}${d.books.att[ym] ? '' : `<br><span class="bad">${ymLabel(ym)} 근태 파일이 아직 없습니다. 자료는 보관하고, 그 달 파일을 올리면 바로 채웁니다.</span>`}`); dest = `#/att/${ym}`;
    }
    const sy = await syncLeaves([...touch].sort()), noBook = [...new Set([...touch].map(x => x.slice(0, 4)))].filter(y => !d.books.leave[y] && sy.add.length);
    if (!lines.length) { back(); await noticeModal('올릴 수 있는 파일이 없습니다', ul(bad)); return; }
    const ok = await new Promise(res => modal(`<h2>이대로 반영할까요?</h2><div class="md bkprev"><ul>${lines.map(x => `<li>${x}</li>`).join('')}</ul>${sy.add.length ? `<p><b>연차사용대장에 추가 ${sy.add.length}건</b></p>${ul(sy.add)}` : ''}${sy.del.length ? `<p><b>연차사용대장에서 빼기 ${sy.del.length}건</b> (세콤에서 바뀜)</p>${ul(sy.del)}` : ''}${noBook.length ? `<p class="bad">${noBook.join(', ')}년 연차사용대장이 아직 없습니다. 휴가 기록은 보관하고, 대장을 올리면 채웁니다.</p>` : ''}${bad.length ? `<p class="bad"><b>읽지 못한 파일 ${bad.length}개</b></p>${ul(bad)}` : ''}</div><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>반영하고 저장</button></div>`, (box, close) => { box.querySelector('[data-x]').onclick = () => { close(); res(false); }; box.querySelector('[data-ok]').onclick = () => { close(); res(true); }; $('#modal').onclick = null; }));
    if (!ok) { back(); return; }
    markDirty(`근태·연차 자료 반영: ${got.map(g => g.file || '붙여넣기').join(', ')}${sy.add.length ? ` / 연차대장 +${sy.add.length}` : ''}${sy.del.length ? ` -${sy.del.length}` : ''}`);
    if (!await saveAll()) { back(); markDirty(); toast('저장하지 못해 반영하지 않았습니다. 다시 시도해 주세요.', true); route(); return; }
    for (const id of old) { TPLBYTES.delete(id); ghDelete(`media/${id}.bin`, 'media: 이전 양식 삭제').catch(e => console.warn(e)); }
    if (dest && location.hash !== dest) location.hash = dest; else route();
  } catch (e) { console.error(e); back(); await noticeModal('반영하지 못했습니다', `<p>${esc(e.message)}</p><p class="fine">저장된 자료는 바뀌지 않았습니다.</p>`); }
}
const noticeModal = (t, h) => new Promise(res => modal(`<h2>${esc(t)}</h2><div class="md">${h}</div><div class="actions"><button class="btn primary" data-ok>확인</button></div>`, (box, close) => { box.querySelector('[data-ok]').onclick = () => { close(); res(); }; }));
function gridFromPaste(text) { // 엑셀에서 복사한 표(탭 구분). 제목 줄은 있어도 없어도 된다
  const g = []; let row = [], cell = '', q = false; const t = text.replace(/\r\n?/g, '\n').replace(/\n+$/, '');
  for (let i = 0; i < t.length; i++) { const c = t[i]; if (q) { if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; } else if (c === '"' && !cell) q = true; else if (c === '\t') { row.push(cell); cell = ''; } else if (c === '\n') { row.push(cell); g.push(row); row = []; cell = ''; } else cell += c; } row.push(cell); g.push(row);
  const rows = g.map(x => x.map(y => y.trim())).filter(x => x.some(Boolean)); let h = rows.findIndex(x => x.some(y => squash(y) === '근무일자'));
  if (h < 0) { if (!rows.length || !/^\d{4}\s*[-.\/]\s*\d{1,2}\s*[-.\/]\s*\d{1,2}/.test(rows[0][0])) throw new Error('근무일자부터 총근무시간까지 13칸을 모두 선택해 복사해 주세요'); if (rows.some(x => x.length < 13)) throw new Error('칸이 모자랍니다. 근무일자부터 총근무시간까지 13칸을 모두 선택해 복사해 주세요'); rows.unshift(RAWHEAD.slice()); h = 0; }
  const hd = rows[h].map(squash), at = n => hd.indexOf(n), ap = (h12, m) => /오후|pm/i.test(m) ? h12 % 12 + 12 : /오전|am/i.test(m) ? h12 % 12 : h12;
  return rows.slice(h).map((x, k) => k ? x.map((v, c) => { let m; // 엑셀 표시 형식 때문에 모양이 달라진 날짜·시간만 세콤 모양으로 되돌린다
    if (c === at('근무일자') && (m = v.match(/^(\d{4})\s*[-.\/]\s*(\d{1,2})\s*[-.\/]\s*(\d{1,2})/))) return `${m[1]}-${p2(m[2])}-${p2(m[3])}`;
    if ((c === at('출근시간') || c === at('퇴근시간')) && (m = v.match(/^(\d{4})\s*[-.\/]\s*(\d{1,2})\s*[-.\/]\s*(\d{1,2})\.?\s+(오전|오후|AM|PM)?\s*(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/i))) return `${m[1]}-${p2(m[2])}-${p2(m[3])} ${p2(ap(+m[5], m[4] || m[8] || ''))}:${m[6]}:${m[7] || '00'}`;
    if (['지각시간', '야간근무시간', '총근무시간'].some(n => c === at(n)) && (m = v.match(/^(\d{1,2}):(\d{2})(?::\d{2})?$/))) return `${p2(m[1])}:${m[2]}`; return v; }) : x);
}
const rawSummary = r => Object.entries(r.months).sort().map(([ym, d]) => `${ymLabel(ym)} ${Object.keys(d).sort().map(k => +k + '일').join(', ')}`).join(' / ') + ` · 모두 ${r.n}줄`;
function pasteRaw(text) {
  if (!ghReady()) return openGithubHelp();
  modal(`<h2>세콤 자료 붙여넣기</h2><p class="fine">세콤 엑셀을 열어 내용을 선택하고 <b>복사(Ctrl+C)</b>한 뒤, 아래 칸을 눌러 <b>붙여넣기(Ctrl+V)</b>하세요. 전체 선택(Ctrl+A)해서 복사해도 되고, 제목 줄은 없어도 됩니다.</p><textarea id="pRaw" rows="9" class="mono" wrap="off" aria-label="세콤 자료" placeholder="여기에 붙여넣기"></textarea><p class="en-plan" id="pMsg" role="status"></p><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok disabled>다음</button></div>`, (box, close) => {
    const ta = $('#pRaw', box), ok = box.querySelector('[data-ok]'), msg = $('#pMsg', box); let got = null;
    const read = () => { got = null; msg.className = 'en-plan'; msg.textContent = ''; if (ta.value.trim()) { try { got = rawFromGrid(gridFromPaste(ta.value)); msg.textContent = `읽은 자료: ${rawSummary(got)}`; } catch (e) { msg.className = 'en-plan bad'; msg.textContent = e.message; } } ok.disabled = !got; };
    ta.oninput = read; if (text) { ta.value = text; read(); } box.querySelector('[data-x]').onclick = close; ok.onclick = async () => { const g = got; close(); await applyUploads([g], []); };
  }); $('#pRaw').focus();
}
document.addEventListener('paste', e => { // 근태 화면에서는 칸을 누르지 않고 Ctrl+V만 해도 된다
  if (!S.me || !/^#\/(att|s\/attendance)/.test(location.hash) || !canSeeBooks() || !canEdit() || S.editing || !$('#modal').hidden || (e.target.closest && e.target.closest('input,textarea,select,[contenteditable]'))) return;
  const t = e.clipboardData && e.clipboardData.getData('text/plain'); if (!t || !t.includes('\t') || !(/근무일자/.test(t) || /^\s*\d{4}\s*[-.\/]/.test(t))) return; e.preventDefault(); pasteRaw(t);
});

// ── 화면
function booksPanel() { // 근태 페이지 맨 위
  if (!canSeeBooks()) return ''; const ms = attMonths(), ys = leaveYears(), d = S.data;
  return `<section class="section calc bkpanel" id="sec-books"><h2>월 근태현황 · 연차사용대장</h2>
    ${canEdit() ? `<div class="dropzone" id="bkDrop"><p><b>세콤 근태 파일을 여기에 놓거나, 엑셀 내용을 복사해 붙여넣으세요 (Ctrl+V)</b><br>월 근태현황을 채우고, 휴가는 연차사용대장에도 함께 넣습니다.</p><p><button class="btn primary" id="bkPick">파일 선택</button> <button class="btn" id="bkPaste">세콤 내용 붙여넣기</button></p><p class="fine">처음에는 월 근태 파일(여러 달을 한 번에 선택 가능)과 연차사용대장을 올려 양식을 등록하세요. 파일 종류는 자동으로 구분합니다. .xlsx와 .xlsb 모두 됩니다.</p></div>` : ''}
    <h3 class="calc-h">월 근태현황</h3>${ms.length ? `<div class="tiles">${ms.map(m => { const n = Object.keys(((d.att || {}).raw || {})[m] || {}).length, t = ((d.books || {}).att || {})[m]; return `<a class="tile" href="#/att/${m}"><b>${ymLabel(m)}</b><small>${t ? (n ? `세콤 자료 ${n}일` : '자료 없음') : `<span class="bad">근태 파일 필요 · 자료 ${n}일 보관 중</span>`}</small></a>`; }).join('')}</div>` : '<p class="muted">등록된 달이 없습니다.</p>'}
    <h3 class="calc-h">연차사용대장</h3>${ys.length ? `<div class="tiles">${ys.map(y => `<a class="tile" href="#/ledger/${y}"><b>${y}년</b><small>${((d.books || {}).leave || {})[y] ? `휴가 기록 ${(d.leaves || []).filter(e => e.dates[0].startsWith(y)).reduce((a, e) => a + e.dates.length, 0)}일` : '<span class="bad">대장 파일 필요</span>'}</small></a>`).join('')}</div>` : '<p class="muted">등록된 대장이 없습니다.</p>'}</section>`;
}
function wireBooksPanel() {
  const z = $('#bkDrop'); if (!z) return; $('#bkPick').onclick = pickBooks; $('#bkPaste').onclick = () => pasteRaw();
  z.ondragover = e => { e.preventDefault(); z.classList.add('over'); }; z.ondragleave = () => z.classList.remove('over'); z.ondrop = e => { e.preventDefault(); z.classList.remove('over'); const f = [...e.dataTransfer.files]; if (!f.length) return; ghReady() ? takeFiles(f) : openGithubHelp(); };
}
const denyBooks = () => { $('#view').innerHTML = '<div class="wrap"><div class="page-head"><h1>접근 권한이 없습니다</h1><p class="summary">근태현황과 연차사용대장은 관리자·편집자·실무자만 볼 수 있습니다. <a href="#/">홈으로</a></p></div></div>'; };
const bookBtns = ok => `<span class="head-actions">${canEdit() ? '<button class="btn small" id="bkPick">파일 올리기</button>' : ''}${ok}</span>`;
let bookSeq = 0;
async function bookPage(title, load, keep) { // 불러오는 동안 화면이 바뀌면 그리지 않는다
  const v = $('#view'), q = ++bookSeq, pos = keep ? { t: v.scrollTop, x: ($('.xlwrap') || {}).scrollLeft, y: ($('.xlwrap') || {}).scrollTop } : null; if (!keep) v.innerHTML = `<div class="wrap wide"><div class="crumbs"><a href="#/">홈</a> / <a href="#/s/attendance">근태</a></div><div class="page-head"><h1>${title}</h1></div><p class="muted">불러오는 중입니다…</p></div>`;
  try { const h = await load(); if (q !== bookSeq || !/^#\/(att|ledger)/.test(location.hash)) return; v.innerHTML = `<div class="wrap wide"><div class="crumbs"><a href="#/">홈</a> / <a href="#/s/attendance">근태</a></div>${h.html}</div>`; h.wire(); if ($('#bkPick')) $('#bkPick').onclick = pickBooks; if (pos) { v.scrollTop = pos.t; const w = $('.xlwrap'); if (w) { w.scrollLeft = pos.x || 0; w.scrollTop = pos.y || 0; } } }
  catch (e) { console.error(e); if (q === bookSeq) v.innerHTML = `<div class="wrap"><div class="page-head"><h1>${title}</h1></div><p class="calc-warn">${esc(e.message)}</p><p><a href="#/s/attendance">근태 페이지로</a></p></div>`; }
}
const warnBar = () => canEdit() && !ghReady() ? '<div class="warn-banner">GitHub 연결 전이라 바꾼 내용이 저장되지 않습니다. 설정에서 토큰을 먼저 등록해 주세요.</div>' : '';
async function downloadReport(ym, X, t, btn) { // 앞의 세 시트만, 수식 대신 값으로
  const c = X.checks, w = [X.noRaw.length && `세콤 자료가 없는 근무일 ${X.noRaw.length}일 (${X.noRaw.length > 6 ? `${X.noRaw[0]}일 ~ ${X.noRaw[X.noRaw.length - 1]}일` : X.noRaw.map(d => d + '일').join(', ')})`, c.none.length && `출퇴근 기록 없음 ${c.none.length}건`, c.diff.length && `세콤과 연차대장이 다름 ${c.diff.length}건`, c.sched.length && `처음 보는 근무스케줄·상태 ${c.sched.length}건`].filter(Boolean);
  if (w.length && !await new Promise(res => modal(`<h2>보고 전에 확인할 것이 있습니다</h2><div class="md">${ul(w)}</div><p class="fine">지금 화면에 보이는 값 그대로 보고용 파일을 만듭니다.</p><div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>그대로 내려받기</button></div>`, (box, close) => { box.querySelector('[data-x]').onclick = () => { close(); res(false); }; box.querySelector('[data-ok]').onclick = () => { close(); res(true); }; $('#modal').onclick = null; }))) return;
  const ext = X.b.bin ? 'xlsb' : (t.name.match(/\.(xls[xm])$/i) || [, 'xlsx'])[1].toLowerCase();
  await saveBook({ save: async () => { const R = await buildAtt(ym); return R.b.saveReport([R.A.s1, R.A.s2, R.A.s3]); } }, `아톤모빌리티_${ym.slice(2, 4)}년_${ym.slice(5)}월근태현황_보고.${ext}`, btn);
}
async function saveBook(b, name, btn) { const t = btn.textContent; btn.disabled = true; btn.textContent = '만드는 중…'; try { const blob = await b.save(), a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); toast('엑셀을 내려받았습니다.'); } catch (e) { console.error(e); toast('엑셀 만들기 실패: ' + e.message, true); } finally { btn.disabled = false; btn.textContent = t; } }
const unsupNote = (b, sh) => { const u = [...(b.unsup || [])].filter(x => x.startsWith(sh + '!')); return u.length ? `<p class="fine bad">웹에서 계산하지 못하는 수식 ${u.length}칸은 엑셀에 저장돼 있던 값으로 보입니다 (${esc(u.slice(0, 5).map(x => x.split('!').pop()).join(', '))}${u.length > 5 ? ' 등' : ''}). 내려받아 엑셀에서 열면 다시 계산됩니다.</p>` : ''; };
const freezeCol = () => innerWidth > 860;

function renderAtt(ym, tab, keep) {
  if (!canSeeBooks()) return denyBooks(); const title = `${ymLabel(ym)} 근태현황`, d = S.data, t = ((d.books || {}).att || {})[ym], ms = attMonths();
  const nav = `<nav class="toc lgtabs">${ms.map(m => `<a href="#/att/${m}" class="${m === ym ? 'on' : ''}">${ymLabel(m)}</a>`).join('')}</nav>`;
  if (!t) { const days = Object.keys(((d.att || {}).raw || {})[ym] || {}).sort(); $('#view').innerHTML = `<div class="wrap"><div class="crumbs"><a href="#/">홈</a> / <a href="#/s/attendance">근태</a></div><div class="page-head"><h1>${title}${bookBtns('')}</h1></div>${nav}<section class="section"><h2>${ymLabel(ym)} 근태 파일이 필요합니다</h2><div class="md"><p>${days.length ? `세콤 자료 ${days.map(x => +x + '일').join(', ')}은 보관되어 있습니다. ` : ''}${ymLabel(ym)} 근태 엑셀(.xlsx, .xlsb)을 올리면 그 달의 휴일과 서식에 맞춰 바로 채웁니다.</p></div></section></div>`; if ($('#bkPick')) $('#bkPick').onclick = pickBooks; return; }
  return bookPage(title, async () => {
    const X = await buildAtt(ym), { b, A, info, checks, raw } = X, days = Array.from({ length: A.last }, (_, i) => p2(i + 1)), tabs = [A.s3, A.s2, A.s1], cur = days.includes(tab) ? tab : tabs[+tab] || A.s3, ti = tabs.indexOf(cur);
    const opt = cur === A.s3 ? { fx: freezeCol() ? 3 : 0, fy: 0, cell: (ref, r, c, v) => { const o = info[ref]; if (!o) return null; const isSt = A.staff.some(p => p.row === r); return { click: canEdit(), cls: `${isSt ? (o.src === 'fix' ? 'mfix' : '') : o.fixH ? 'mfix' : o.est ? 'mest' : ''} ${isSt && o.warn.some(w => w[0] === 'none' || w[0] === 'diff') ? 'mwarn' : ''}`, label: `${o.name} ${mdw(o.iso)} ${isSt ? '상태' : '총 근무'} ${fmtValue(v, '[h]:mm').text || '비어 있음'}`, tip: o.warn.map(w => w[1]).join('\n') }; } } : cur === A.s2 ? { fx: freezeCol() ? 6 : 0, fy: 5 } : { fy: ti < 0 ? 1 : 0 };
    const CK = [['none', '출퇴근 기록 없음', '8시간으로 보정했습니다. 휴가 누락이나 외근이 아닌지 확인하고, 다르면 칸을 눌러 고치세요.'], ['diff', '세콤과 연차대장이 다름', '연차대장(또는 직접 고친 값)을 따랐습니다. 어느 쪽이 맞는지 확인하세요.'], ['over', '주 48시간 이상', '52시간에 가까운 직원입니다. 보정한 시간도 포함됩니다.'], ['sched', '처음 보는 근무스케줄·상태', '표시한 상태로 넣었습니다. 다르면 칸을 눌러 고치세요.'], ['off', '휴일 출근', '엑셀 양식에서 휴일인 칸이라 근태현황에는 넣지 않았습니다. 날짜 시트에는 있습니다.'], ['stale', '다른 달 자료가 남은 날짜 시트', '아직 이 날짜의 세콤 자료가 없어 엑셀에 남아 있던 자료로 계산되고 있습니다. 세콤 파일을 올리면 바뀝니다.'], ['miss', '출근·퇴근 한쪽 누락', '8시간(반차는 4시간)으로 보정했습니다. 분홍색 칸입니다.']], cnt = CK.reduce((a, [k]) => a + checks[k].length, 0), nd = Object.keys(raw).length;
    return { html: `<div class="page-head"><h1>${title}${bookBtns((canEdit() ? '<button class="btn small" id="bkPaste">세콤 붙여넣기</button>' : '') + '<button class="btn small" id="bkRep" title="근태현황·근무시간통계·본부별 근태현황 시트만">⬇ 보고용 내려받기</button><button class="btn small primary" id="bkDown">⬇ 엑셀 내려받기</button>')}</h1><p class="summary">${nd ? `세콤 자료 ${nd}일 반영 (${+Object.keys(raw).sort()[0]}일 ~ ${+Object.keys(raw).sort().pop()}일)` : '세콤 자료가 아직 없습니다. 파일을 올리면 채워집니다.'} · <a href="#/ledger/${A.y}">${A.y}년 연차사용대장</a></p></div>${warnBar()}${nav}
      <nav class="toc lgtabs sub">${tabs.map((n, i) => `<a href="#/att/${ym}/${i}" class="${n === cur ? 'on' : ''}">${esc(n)}</a>`).join('')}<label class="daysel">날짜 시트 <select id="daySel"><option value="">선택</option>${days.map(x => `<option value="${x}" ${x === cur ? 'selected' : ''}>${+x}일${raw[x] ? '' : ' (비어 있음)'}</option>`).join('')}</select></label></nav>
      <div class="xlwrap" tabindex="0" role="region" aria-label="${esc(cur)} 표">${b.html(cur, opt)}</div>${unsupNote(b, cur)}
      ${cur === A.s3 ? `<p class="fine lgkey"><span class="k mest"></span>8시간·4시간으로 보정 <span class="k mfix"></span>직접 고침 <span class="k mwarn"></span>확인 필요${canEdit() ? ' · 상태나 총 근무 칸을 누르면 고칠 수 있습니다' : ''}</p>` : ''}
      <section class="section"><h2>확인할 것 <span class="fine">${cnt}건</span></h2>${cnt ? CK.filter(([k]) => checks[k].length).map(([k, h, n]) => `<details class="chk" ${k === 'miss' ? '' : 'open'}><summary><b>${h}</b> ${checks[k].length}건</summary><p class="fine">${n}</p><div class="md"><ul>${checks[k].map(x => `<li>${esc(x)}</li>`).join('')}</ul></div></details>`).join('') : '<p class="muted">확인할 항목이 없습니다.</p>'}</section>`,
    wire: () => { if ($('#bkPaste')) $('#bkPaste').onclick = () => pasteRaw(); $('#bkDown').onclick = e => saveBook(b, t.name, e.currentTarget); $('#bkRep').onclick = e => downloadReport(ym, X, t, e.currentTarget); $('#daySel').onchange = e => { if (e.target.value) location.hash = `#/att/${ym}/${e.target.value}`; }; $$('.xl [data-ref]').forEach(x => x.onclick = () => dayModal(info[x.dataset.ref], ym, tab)); } };
  }, keep);
}
function dayModal(o, ym, tab) {
  const r = o.row, k = `${o.iso}|${o.name}`, f = o.fix || {};
  modal(`<h2>${esc(o.name)} · ${mdw(o.iso)}</h2><p class="fine">${r ? `세콤: ${esc(r[5])} · 출근 ${esc((r[6] || '없음').slice(-8, -3) || '없음')} · 퇴근 ${esc((r[7] || '없음').slice(-8, -3) || '없음')} · 총 ${esc(r[12])}` : '세콤 자료 없음'}</p>
    <label>상태<select id="dSt"><option value="">자동 (${esc(f.st ? '고치기 전 값으로' : o.st || '비어 있음')})</option>${(f.st && !ASTATUS.includes(f.st) ? [f.st, ...ASTATUS] : ASTATUS).map(s => `<option ${f.st === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></label>
    <label>총 근무 <span class="fine">(점심 1시간을 뺀 시간. 비우면 자동, '없음'은 빈칸)</span><input id="dH" placeholder="8:00" value="${esc(f.hrs || '')}" autocomplete="off"></label>
    <label>비고 <span class="fine">(날짜 시트의 비고 칸에 들어갑니다)</span><input id="dN" value="${esc(f.note || '')}" ${r ? '' : 'disabled'} autocomplete="off"></label><p class="fine">연차·반차·기타로 바꾸면 연차사용대장에도 넣고, 다른 상태로 바꾸면 근태에서 넣었던 기록을 뺍니다.</p><p class="en-plan bad" id="dE"></p>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>적용</button></div>`, (box, close) => {
    box.querySelector('[data-x]').onclick = close; box.querySelector('[data-ok]').onclick = async () => {
      const st = $('#dSt', box).value, h = $('#dH', box).value.trim(), n = $('#dN', box).value.trim(); if (h && h !== '없음' && (!/^\d{1,2}:[0-5]\d$/.test(h) || textNum(h) >= 1)) { $('#dE', box).textContent = '총 근무는 8:30처럼 시:분으로 적어 주세요.'; return; }
      const d = bk(), x = {}; if (st) x.st = st; if (h) x.hrs = h; if (n) x.note = n; if (Object.keys(x).length) d.att.fix[k] = x; else delete d.att.fix[k]; close();
      try { const s = await syncLeaves([o.iso]); markDirty(`근태 수정: ${o.name} ${mdw(o.iso)} ${[st || '자동', h, n].filter(Boolean).join(' · ')}${s.add.length ? ' / 연차대장 추가' : ''}${s.del.length ? ' / 연차대장에서 뺌' : ''}`); await renderAtt(ym, tab, true); if (s.add.length || s.del.length) toast('연차사용대장도 함께 바꿨습니다.'); } catch (e) { toast(e.message, true); }
    };
  });
}

function renderLedger(year, tab, keep) {
  if (!canSeeBooks()) return denyBooks(); const ys = leaveYears(); year = year || ys[ys.length - 1] || '2027'; const t = ((S.data.books || {}).leave || {})[year], title = `${year}년 연차사용대장`, m = Math.min(12, Math.max(0, parseInt(tab, 10) || 0));
  const es = (S.data.leaves || []).filter(e => e.dates[0].startsWith(year));
  if (!t) { $('#view').innerHTML = `<div class="wrap"><div class="crumbs"><a href="#/">홈</a> / <a href="#/s/attendance">근태</a></div><div class="page-head"><h1>${title}${bookBtns('')}</h1></div><section class="section"><h2>${year}년 연차사용대장 파일이 필요합니다</h2><div class="md"><p>${es.length ? `휴가 기록 ${es.length}건은 보관되어 있습니다. ` : ''}${year}년 대장 엑셀(.xlsx, .xlsb)을 올리면 바로 채웁니다.</p></div></section></div>`; if ($('#bkPick')) $('#bkPick').onclick = pickBooks; return; }
  return bookPage(title, async () => {
    const { b, A, info, orphan, left } = await buildLeave(year), cur = m ? `${m}월` : A.s1, list = es.filter(e => !m || e.dates.some(d => +d.slice(5, 7) === m)).sort((x, y) => x.dates[0] < y.dates[0] ? 1 : x.dates[0] > y.dates[0] ? -1 : 0), SRC = { att: '근태', excel: '엑셀', manual: '직접 등록', dooray: '두레이' };
    const opt = m ? { fx: freezeCol() ? 3 : 0, fy: 5, cell: (ref, r, c, v) => { const o = info[cur + '!' + ref]; return o ? { click: canEdit() || !!o.e, label: `${o.name} ${mdw(o.iso)} ${v || '비어 있음'}`, tip: holidayOf(o.iso) } : null; } } : freezeCol() ? {} : { fx: 0 };
    return { html: `<div class="page-head"><h1>${title}${bookBtns(`${canEdit() ? '<button class="btn small" id="lgAdd">+ 휴가 등록</button>' : ''}<button class="btn small primary" id="bkDown">⬇ 엑셀 내려받기</button>`)}</h1><p class="summary">근태현황의 휴가가 자동으로 들어옵니다. 근태에 없는 휴가나 사진실장 휴가는 직접 등록하세요.</p></div>${warnBar()}${inboxHtml()}
      ${orphan.length ? `<div class="warn-banner">대장에 이름이 없어 표와 엑셀에 들어가지 못한 직원: ${esc(orphan.join(', '))}</div>` : ''}${HOLIDAYS[year] ? '' : `<div class="warn-banner">${year}년 공휴일 정보가 없어, 직접 등록할 때 주말만 제외합니다.</div>`}
      ${ys.length > 1 ? `<nav class="toc lgtabs">${ys.map(y => `<a href="#/ledger/${y}" class="${y === year ? 'on' : ''}">${y}년</a>`).join('')}</nav>` : ''}<nav class="toc lgtabs sub"><a href="#/ledger/${year}" class="${m ? '' : 'on'}">연차사용내역</a>${Array.from({ length: 12 }, (_, i) => `<a href="#/ledger/${year}/${i + 1}" class="${m === i + 1 ? 'on' : ''}">${i + 1}월</a>`).join('')}</nav>
      <div class="xlwrap" tabindex="0" role="region" aria-label="${cur} 표">${b.html(cur, opt)}</div>${unsupNote(b, cur)}${m && canEdit() ? '<p class="fine">빈 칸을 누르면 등록하고, 휴가를 누르면 내용을 보거나 지울 수 있습니다.</p>' : ''}
      <section class="section"><h2>${m ? m + '월 ' : ''}휴가 기록 <span class="fine">${list.length}건</span></h2>${list.length ? `<div class="tbl md"><table><thead><tr><th>직원</th><th>종류</th><th>날짜</th><th>들어온 곳</th><th>문서번호</th><th>메모</th></tr></thead><tbody>${list.map(e => `<tr><td><b>${esc(e.name)}</b></td><td>${esc(e.type)}</td><td>${esc(shortDates(e.dates))}</td><td>${SRC[e.src] || ''}</td><td>${esc(e.doc || '')}</td><td>${esc(e.note || '')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">기록된 휴가가 없습니다.</p>'}</section>`,
    wire: () => { drawInbox(); const redo = () => renderLedger(year, tab, true); $('#bkDown').onclick = e => saveBook(b, t.name, e.currentTarget); if ($('#lgAdd')) $('#lgAdd').onclick = () => entryModal({}, year, A, left, redo); $$('.xl [data-ref]').forEach(x => x.onclick = () => { const o = info[cur + '!' + x.dataset.ref]; o.e ? entryInfo(o.e, o.iso, redo) : entryModal({ name: o.name, from: o.iso, to: o.iso }, year, A, left, redo); }); } };
  }, keep);
}
function entryInfo(e, date, redo) {
  const att = e.src === 'att', del = canEdit() && !att;
  modal(`<h2>${esc(e.name)} · ${esc(e.type)}</h2><p>${esc(shortDates(e.dates))}${e.doc ? `<br>문서번호 ${esc(e.doc)}` : ''}${e.note ? `<br>${esc(e.note)}` : ''}</p><p class="fine">${esc(e.by || '')} ${esc(fmtDate(e.at))} 등록${att ? '<br>근태현황에서 들어온 기록입니다. 근태현황에서 상태를 바꾸면 여기서도 바뀝니다.' : ''}</p>
    <div class="actions">${att ? `<a class="btn" href="#/att/${date.slice(0, 7)}" data-x>근태현황 열기</a>` : ''}${del && e.dates.length > 1 ? `<button class="btn danger" data-one>${mdw(date)}만 삭제</button>` : ''}${del ? `<button class="btn danger" data-all>${e.dates.length > 1 ? '전체 삭제' : '삭제'}</button>` : ''}<button class="btn primary" data-x>닫기</button></div>`, (box, close) => {
    $$('[data-x]', box).forEach(x => x.onclick = close);
    const go = async (ds, msg) => { close(); S.data.leaves = ds.length === e.dates.length ? S.data.leaves.filter(x => x.id !== e.id) : S.data.leaves.map(x => x.id === e.id ? { ...x, dates: x.dates.filter(d => !ds.includes(d)) } : x); await syncLeaves(ds.filter(d => hasAttDay(d))); markDirty(msg); redo(); };
    const o = box.querySelector('[data-one]'), a = box.querySelector('[data-all]'); if (o) o.onclick = () => go([date], `연차대장 삭제: ${e.name} ${e.type} ${mdw(date)}`); if (a) a.onclick = async () => { if (await confirmModal('휴가 기록 삭제', `${e.name} ${e.type} ${shortDates(e.dates)} 기록을 지울까요?`, '삭제', true)) go(e.dates, `연차대장 삭제: ${e.name} ${e.type} ${shortDates(e.dates)}`); };
  });
}
const hasAttDay = d => !!((((S.data.att || {}).raw || {})[d.slice(0, 7)] || {})[d.slice(8)]) || Object.keys((S.data.att || {}).fix || {}).some(k => k.startsWith(d + '|'));

// 두레이 휴가 메일 제목 → { name, doc, from, to, type } (확실하지 않은 값은 비워 둔다)
function parseLeaveMail(text) {
  const t = String(text || '').replace(/\s+/g, ' ').trim(), o = { name: '', doc: '', from: '', to: '', type: '', warn: '' }, doc = t.match(/\d{4}-[A-Z]\d+-\d+/); if (doc) o.doc = doc[0];
  const at = t.indexOf('[휴가신청]'); if (at < 0) { o.warn = '제목에 [휴가신청]이 없습니다.'; return o; } const who = t.slice(0, at).match(/([가-힣]{2,5})\s*-\s*$/);
  if (/수신 문서 완료/.test(t)) o.warn = '완료 메일의 이름은 받은 사람이라 신청자를 채우지 않았습니다. 직원을 직접 골라 주세요.'; else if (who) o.name = who[1];
  const b = t.slice(at + 6).replace(/\d{4}-[A-Z]\d+-\d+/, ''), mk = (y, m, d) => { const x = D(+y, +m - 1, +d); return x.getMonth() === +m - 1 && x.getDate() === +d ? isoD(x) : ''; };
  let m = b.match(/(\d{4})년\s*(\d{1,2})월\s*(\d{1,2})일?\s*(?:\([^)]*\))?\s*[~∼～-]\s*(?:(\d{4})년\s*)?(?:(\d{1,2})월\s*)?(\d{1,2})일/); if (m) { o.from = mk(m[1], m[2], m[3]); o.to = mk(m[4] || m[1], m[5] || m[2], m[6]); } else if ((m = b.match(/(\d{4})년\s*(\d{1,2})월\s*(\d{1,2})일/))) o.from = o.to = mk(m[1], m[2], m[3]);
  const rest = m ? b.replace(m[0], '') : b; if (!o.from || !o.to || o.to < o.from || /\d{1,2}\s*일/.test(rest)) { o.from = o.to = ''; o.warn = '날짜를 정확히 읽지 못했습니다. 직접 입력해 주세요.'; }
  const half = /반차/.test(rest), full = /연차/.test(rest); if (half !== full) o.type = half ? '반차' : '연차'; return o;
}
function planEntry(year, name, type, from, to) {
  const r = { dates: [], off: [], error: '' }; if (!name) return { ...r, error: '직원을 골라 주세요.' }; if (!type) return { ...r, error: '종류를 골라 주세요.' }; if (!from || !to) return { ...r, error: '날짜를 넣어 주세요.' }; if (to < from) return { ...r, error: '종료일이 시작일보다 빠릅니다.' };
  if (from.slice(0, 4) !== year || to.slice(0, 4) !== year) return { ...r, error: `${year}년 날짜만 등록할 수 있습니다. 해를 넘기는 휴가는 나누어 등록해 주세요.` };
  const all = datesBetween(from, to), single = all.length === 1 && type === '기타'; for (const d of all) (offReason(d) && !single ? r.off : r.dates).push(d); if (!r.dates.length) return { ...r, error: `선택한 날짜는 ${offReason(all[0])}입니다. 근무일을 골라 주세요.` };
  const map = leaveMap(), dup = r.dates.filter(d => map.has(`${name}|${d}`)); if (dup.length) r.error = `${dup.map(d => `${mdw(d)} ${map.get(`${name}|${d}`).type}`).join(', ')} 기록이 이미 있습니다. 엑셀은 하루에 한 가지만 적을 수 있습니다. 반차와 기타가 겹치면 기타를 그 주 주말 칸에 등록해 주세요.`; return r;
}
function entryModal(p, year, A, left, redo) {
  modal(`<h2>휴가 등록</h2><label>두레이 메일 제목 붙여넣기 <span class="fine">(선택 — 아래 칸을 채웁니다)</span><input id="enMail" placeholder="[수신 문서 알림] 홍길동 - [휴가신청] ${year}년 1월 5일 연차" autocomplete="off"></label><p class="fine" id="enWarn" hidden></p>
    <label>직원<select id="enName"><option value="">선택</option>${['', 'p'].map(k => `<optgroup label="${k ? '사진실장' : '내부 직원'}">${Object.entries(A.staff).filter(([, s]) => !!s.photo === !!k).map(([n]) => `<option>${esc(n)}</option>`).join('')}</optgroup>`).join('')}</select></label><label>종류<select id="enType"><option value="">선택</option>${LTYPES.map(t => `<option>${t}</option>`).join('')}</select></label>
    <div class="form-grid"><label>시작일<input type="date" id="enFrom" min="${year}-01-01" max="${year}-12-31"></label><label>종료일<input type="date" id="enTo" min="${year}-01-01" max="${year}-12-31"></label></div><label>문서번호 <span class="fine">(선택)</span><input id="enDoc" autocomplete="off"></label><label>메모 <span class="fine">(선택)</span><input id="enNote" autocomplete="off"></label><p class="en-plan" id="enPlan" role="status"></p>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>등록</button></div>`, (box, close) => {
    const q = i => $('#' + i, box); q('enName').value = p.name || ''; q('enFrom').value = p.from || ''; q('enTo').value = p.to || '';
    const calc = () => { const r = planEntry(year, q('enName').value, q('enType').value, q('enFrom').value, q('enTo').value), doc = q('enDoc').value.trim(), same = doc && S.data.leaves.find(e => e.doc === doc); if (!r.error && same) r.error = `문서번호 ${doc}는 이미 등록되어 있습니다 (${same.name} ${shortDates(same.dates)}).`; return r; };
    const show = () => { const r = calc(), el = q('enPlan'), blank = !q('enName').value || !q('enType').value || !q('enFrom').value || !q('enTo').value; el.className = 'en-plan' + (r.error && !blank ? ' bad' : ''); if (r.error) { el.textContent = blank ? '' : r.error; return; } const now = left(q('enName').value), use = q('enType').value === '연차' ? r.dates.length : q('enType').value === '반차' ? r.dates.length / 2 : 0, l = typeof now === 'number' ? now - use : null; el.innerHTML = `기록할 날짜: <b>${esc(r.dates.map(mdw).join(', '))}</b>${r.off.length ? `<br>제외: ${esc(r.off.map(d => `${mdw(d)} ${offReason(d)}`).join(', '))}` : ''}${l == null ? '' : `<br>등록 후 잔여 연차 <b class="${l < 0 ? 'bad' : ''}">${l}일</b>${l < 0 ? ' — 사용가능 연차를 넘습니다' : ''}`}`; };
    q('enMail').oninput = () => { const t = q('enMail').value.trim(), w = q('enWarn'); if (!t) { w.hidden = true; return; } const o = parseLeaveMail(t); if (o.name && !A.staff[o.name]) { o.warn = `${o.name} 님은 대장 명단에 없습니다.`; o.name = ''; } q('enName').value = o.name; q('enType').value = o.type; q('enFrom').value = o.from; q('enTo').value = o.to; if (o.doc) q('enDoc').value = o.doc; if (!o.type && !o.warn) o.warn = '휴가 종류를 읽지 못했습니다. 직접 골라 주세요.'; w.textContent = o.warn; w.hidden = !o.warn; show(); };
    q('enFrom').onchange = () => { if (!q('enTo').value || q('enTo').value < q('enFrom').value) q('enTo').value = q('enFrom').value; show(); }; ['enName', 'enType', 'enTo'].forEach(i => q(i).onchange = show); q('enDoc').oninput = show; if (p.mail) { q('enMail').value = p.mail; q('enMail').oninput(); } show(); box.querySelector('[data-x]').onclick = close;
    box.querySelector('[data-ok]').onclick = () => { const r = calc(); if (r.error) { q('enPlan').className = 'en-plan bad'; q('enPlan').textContent = r.error; return; } const e = { id: uid(), name: q('enName').value, type: q('enType').value, dates: r.dates, doc: q('enDoc').value.trim(), note: q('enNote').value.trim(), src: p.src || 'manual', at: nowIso(), by: S.me.name || S.me.id }; close(); bk().leaves.push(e); if (p.done) p.done(); markDirty(`연차대장 등록: ${e.name} ${e.type} ${shortDates(e.dates)}`); redo(); };
  });
}

// ───────────── 두레이 휴가 신청함 ─────────────
// GitHub Actions(tools/dooray-leave.mjs)가 두레이 업무 제목을 공개키로 잠가 dooray/inbox.json에 둔다.
// 여는 개인키는 금고(S.data.inbox)에만 있다. 이름·날짜는 확인 후에만 대장에 들어간다.
const IBX = { items: null, err: '', run: null, busy: false, at: 0 }, RSA = { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
const canInbox = () => canSeeBooks() && canEdit();
async function newInboxKeys() { const k = await subtle.generateKey(RSA, true, ['encrypt', 'decrypt']); return { pub: b64.to(await subtle.exportKey('spki', k.publicKey)), priv: b64.to(await subtle.exportKey('pkcs8', k.privateKey)) }; }
const pubFile = pub => enc.encode(JSON.stringify({ v: 1, spki: pub }) + '\n');
async function openInboxFile(f, priv) {
  const key = await subtle.importKey('pkcs8', b64.from(priv), RSA, false, ['decrypt']), raw = await subtle.decrypt({ name: 'RSA-OAEP' }, key, b64.from(f.k)), aes = await subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const o = JSON.parse(dec.decode(await aesDec(aes, b64.from(f.iv), b64.from(f.ct), 'hrv-inbox'))); return (o.items || []).map(x => ({ i: String(x.i), s: String(x.s || ''), t: String(x.t || '') }));
}
const ghJson = f => JSON.parse(dec.decode(b64.from(f.content.replace(/\n/g, ''))));
async function putPub() { const f = await ghGetFile('dooray/pub.json'); if (f && ghJson(f).spki === S.data.inbox.pub) return false; await ghPut('dooray/pub.json', pubFile(S.data.inbox.pub), f && f.sha, 'dooray: 공개키'); return true; }
async function loadInbox() {
  if (!canInbox() || !ghReady() || !S.data.inbox || IBX.busy) return; IBX.busy = true; IBX.err = ''; drawInbox();
  try {
    const fresh = isAdmin() && await putPub(), f = await ghGetFile('dooray/inbox.json');
    if (!f) IBX.items = []; else { try { IBX.items = await openInboxFile(ghJson(f), S.data.inbox.priv); } catch (e) { console.warn(e); IBX.items = []; IBX.err = fresh ? '' : '휴가 신청함의 암호를 열지 못했습니다. 다음 자동 확인 때 새로 만들어집니다.'; } }
    try { const g = gh(), r = await fetch(`https://api.github.com/repos/${encodeURIComponent(g.owner)}/${encodeURIComponent(g.repo)}/actions/workflows/dooray-leave.yml/runs?per_page=1`, { cache: 'no-store' }), x = r.ok && (await r.json()).workflow_runs[0]; IBX.run = x ? { at: x.updated_at, st: x.status, ok: x.conclusion === 'success', url: x.html_url } : null; } catch { IBX.run = null; }
  } catch (e) { console.warn(e); IBX.err = '휴가 신청함을 불러오지 못했습니다: ' + e.message; }
  IBX.busy = false; IBX.at = Date.now(); drawInbox();
}
function inboxList() { // 같은 문서의 알림·완료 메일은 한 건으로 묶는다
  const box = S.data.inbox || {}, done = box.done || {}, docs = new Set((S.data.leaves || []).map(e => e.doc).filter(Boolean)), G = new Map(), wait = [], skip = [];
  const all = (IBX.items || []).map(x => ({ ...x, p: parseLeaveMail(x.s), end: /수신 문서 완료/.test(x.s) })), first = all.filter(x => !x.end), same = (a, b) => a.p.from && a.p.from === b.p.from && a.p.to === b.p.to && a.p.type === b.p.type;
  for (const x of all) { if (x.end && !x.p.doc && first.some(y => same(x, y))) continue; const k = x.p.doc || x.i; (G.get(k) || G.set(k, []).get(k)).push(x); }
  for (const [k, xs] of G) { const m = xs.find(x => !x.end) || xs[0], st = xs.map(x => done[x.i]).find(Boolean), o = { ...m, ids: xs.map(x => x.i), st }; if (st && st.s === 'skip') skip.push(o); else if (!st && !docs.has(k)) wait.push(o); }
  const by = (a, b) => a.t < b.t ? -1 : 1; return { wait: wait.sort(by), skip: skip.sort(by).reverse() };
}
const inboxCount = () => canInbox() && S.data.inbox && IBX.items ? inboxList().wait.length : 0;
function markInbox(o, s) { const b = S.data.inbox; b.done = b.done || {}; for (const i of o.ids) { if (s) b.done[i] = { s, at: nowIso(), by: S.me.name || S.me.id }; else delete b.done[i]; } }
const inboxHtml = () => canInbox() ? '<section class="card ibx" id="ibx" aria-live="polite"></section>' : '';
function drawInbox() {
  const n = inboxCount(), bd = $('#ibxN'); if (bd) { bd.textContent = n || ''; bd.hidden = !n; }
  const el = $('#ibx'); if (!el) return;
  if (!S.data.inbox) { el.innerHTML = isAdmin() ? `<h2>두레이 휴가 신청 자동 연결</h2><p>두레이 업무로 들어온 휴가 신청을 이곳에 모아 보여 줍니다. 처음 한 번만 켜 주세요.</p><p><button class="btn primary" id="ibxOn">연결 켜기</button></p>` : ''; el.hidden = !isAdmin(); if ($('#ibxOn')) $('#ibxOn').onclick = turnOnInbox; return; }
  const { wait, skip } = inboxList(), r = IBX.run, when = !ghReady() ? 'GitHub 연결이 필요합니다.' : IBX.busy ? '확인하는 중…' : r ? (r.st !== 'completed' ? '두레이를 확인하는 중입니다.' : r.ok ? `두레이 확인: ${esc(fmtDate(r.at))}` : `<span class="bad">두레이를 읽지 못했습니다 (${esc(fmtDate(r.at))}). 두레이 토큰이 만료되었거나 삭제되지 않았는지 확인해 주세요.</span>`) : '아직 두레이를 확인한 기록이 없습니다.';
  const row = (o, i, k) => { const p = o.p, d = p.from ? shortDates(datesBetween(p.from, p.to)) : '날짜 확인 필요'; return `<li><div><b>${esc(p.name || '이름 확인 필요')}</b> ${esc(p.type || '종류 확인 필요')} · ${esc(d)}<small>${esc(o.s)}<br>${esc(fmtDate(o.t))} 접수${k ? ` · ${esc(o.st.by)} 제외` : ''}</small></div><span class="ibx-b">${k ? `<button class="btn small" data-back="${i}">되돌리기</button>` : `<button class="btn small primary" data-add="${i}">등록</button><button class="btn small" data-skip="${i}">제외</button>`}</span></li>`; };
  el.hidden = false; el.innerHTML = `<h2>새 휴가 신청 <span class="count">${IBX.items ? `${wait.length}건` : ''}</span><button class="btn small" id="ibxRe" ${IBX.busy ? 'disabled' : ''}>새로고침</button></h2>${IBX.err ? `<p class="bad">${esc(IBX.err)}</p>` : ''}${wait.length ? `<ul>${wait.map((o, i) => row(o, i)).join('')}</ul>` : IBX.items && !IBX.err ? '<p class="muted">등록할 휴가 신청이 없습니다.</p>' : ''}
    ${skip.length ? `<details><summary>제외한 신청 ${skip.length}건</summary><ul>${skip.map((o, i) => row(o, i, 1)).join('')}</ul></details>` : ''}<p class="fine">${when} · 평일 9시~18시에 1시간마다 확인합니다. 반려·취소는 알 수 없으니 확인한 뒤 등록하세요.</p>`;
  $('#ibxRe').onclick = loadInbox;
  $$('[data-add]', el).forEach(b => b.onclick = () => addFromInbox(wait[b.dataset.add]));
  $$('[data-skip]', el).forEach(b => b.onclick = () => { const o = wait[b.dataset.skip]; markInbox(o, 'skip'); markDirty(`휴가 신청 제외: ${o.p.name || '이름 미확인'} ${o.p.from || ''}`.trim()); drawInbox(); });
  $$('[data-back]', el).forEach(b => b.onclick = () => { const o = skip[b.dataset.back]; markInbox(o, ''); markDirty(`휴가 신청 제외 취소: ${o.p.name || '이름 미확인'} ${o.p.from || ''}`.trim()); drawInbox(); });
}
async function addFromInbox(o) {
  const y = (o.p.from || isoD(new Date())).slice(0, 4), t = ((S.data.books || {}).leave || {})[y]; if (!t) return noticeModal(`${y}년 연차사용대장이 없습니다`, `<p>${y}년 대장 엑셀을 먼저 올려 주세요. <a href="#/s/attendance">근태 페이지</a>에서 올릴 수 있습니다.</p>`);
  try { const { A, left } = await buildLeave(y); entryModal({ mail: o.s, src: 'dooray', done: () => markInbox(o, 'add') }, y, A, left, () => { drawInbox(); toast('연차사용대장과 근태현황에 등록했습니다.'); if (/^#\/ledger/.test(location.hash)) route(); }); } catch (e) { console.error(e); toast(e.message, true); }
}
async function turnOnInbox() {
  if (!ghReady()) return openGithubHelp(); if (saving) return toast('저장이 끝난 뒤 다시 눌러 주세요', true); const b = $('#ibxOn'); b.disabled = true; b.textContent = '켜는 중…';
  try { S.data.inbox = { ...await newInboxKeys(), done: {} }; markDirty('두레이 휴가 신청 연결 켜기'); if (!await saveAll()) { delete S.data.inbox; markDirty(); drawInbox(); return; } await loadInbox(); if (!IBX.err) toast('연결했습니다. 1~2분 뒤 새로고침을 눌러 주세요.'); }
  catch (e) { console.error(e); toast('연결하지 못했습니다: ' + e.message, true); drawInbox(); }
}
setInterval(() => { if (S.me && !S.shareId && !document.hidden && S.data.inbox && Date.now() - IBX.at > 15 * 60000) loadInbox(); }, 60000);

// ───────────── 공유 링크 (로그인 없이 한 페이지 열람, 계정 비밀번호 제외) ─────────────
const SHAREABLE = ['leave'];
const b64u = { to: u => b64.to(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), from: x => b64.from(x.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - x.length % 4) % 4)) };
const shareUrl = sh => `${location.origin}${location.pathname}#/share/${sh.id}/${sh.key}`;
function redactSheet(sheet) { const c = JSON.parse(JSON.stringify(sheet)); for (const sec of c.sections) sec.secrets = (sec.secrets || []).map(k => ({ ...k, pw: '', hidden: !!k.pw })); return c; }
async function ghDelete(path, message) {
  const f = await ghGetFile(path); if (!f) return;
  const r = await ghApi(`/contents/${path}`, { method: 'DELETE', body: JSON.stringify({ message, sha: f.sha, branch: gh().branch || 'main' }), headers: { 'Content-Type': 'application/json' } });
  if (!r.ok) throw new Error(`GitHub ${r.status}`);
}
async function writeShare(sh, sheet) { // the share copy: one page, passwords removed, locked with the link's own key
  const key = await importDek(b64u.from(sh.key));
  sh.imgs = sh.imgs || [];
  for (const id of new Set(sheet.sections.flatMap(x => x.images || []))) {
    if (sh.imgs.includes(id)) continue;
    const plainImg = await decryptMedia(id, await fetchMediaBytes(id));
    await ghPut(`share/${sh.id}-${id}.bin`, await encryptMediaWith(key, id, plainImg), null, `share media: ${id}`);
    sh.imgs.push(id);
  }
  const body = await encryptDataWith(key, { title: S.data.title, sheet: redactSheet(sheet), at: nowIso() });
  const cur = await ghGetFile(`share/${sh.id}.json`);
  await ghPut(`share/${sh.id}.json`, enc.encode(JSON.stringify(body)), cur && cur.sha, `share: ${sheet.title}`);
}
async function syncShares(prev) {
  for (const sh of S.data.shares || []) {
    const sheet = sheetById(sh.sheet); if (!sheet) continue;
    const old = (prev.sheets || []).find(x => x.id === sh.sheet);
    if (sh.fresh || JSON.stringify(sheet) !== JSON.stringify(old)) { await writeShare(sh, sheet); delete sh.fresh; }
  }
}
function shareModal(s) {
  const sh = (S.data.shares || []).find(x => x.sheet === s.id);
  if (!sh) return modal(`<h2>${esc(s.title)} 공유 링크</h2>
    <p>링크를 받은 사람은 <b>로그인 없이</b> 이 페이지 내용과 계산기를 볼 수 있습니다. 계정 비밀번호는 게스트와 같이 표시되지 않고, 다른 페이지는 열 수 없습니다.</p>
    <p class="fine">링크 자체가 열쇠이므로 필요한 사람에게만 전달하세요. 페이지를 수정해 저장하면 공유 화면도 함께 갱신되고, 언제든 공유를 중지할 수 있습니다.</p>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok ${ghReady() ? '' : 'disabled'}>링크 만들기</button></div>${ghReady() ? '' : '<p class="fine">GitHub 토큰을 먼저 등록해 주세요.</p>'}`, (box, close) => {
    box.querySelector('[data-x]').onclick = close;
    box.querySelector('[data-ok]').onclick = async () => {
      close();
      const n = { id: uid() + uid(), key: b64u.to(rand(32)), sheet: s.id, createdAt: nowIso(), by: S.me.name, imgs: [], fresh: true };
      S.data.shares = [...(S.data.shares || []), n];
      markDirty(`공유 링크 생성: ${s.title}`);
      if (await saveAll()) shareModal(s); else { S.data.shares = S.data.shares.filter(x => x !== n); markDirty(); }
    };
  });
  modal(`<h2>${esc(s.title)} 공유 링크</h2>
    <div class="temp-pw-row"><code>${esc(shareUrl(sh))}</code><button class="btn small" data-copy="${esc(shareUrl(sh))}">URL 복사</button></div>
    <p class="fine">${esc(fmtDate(sh.createdAt))} ${esc(sh.by || '')} 생성 · 새로 만든 링크는 1~2분 뒤부터 열립니다. 로그인 없이 이 페이지만 보이고, 계정 비밀번호는 표시되지 않습니다.</p>
    <div class="actions"><button class="btn danger" data-stop>공유 중지</button><button class="btn primary" data-x>닫기</button></div>`, (box, close) => {
    wireCommon(box);
    box.querySelector('[data-x]').onclick = close;
    box.querySelector('[data-stop]').onclick = async () => {
      close();
      if (!await confirmModal('공유 중지', '이 링크로는 더 이상 열 수 없게 됩니다. 다시 공유하려면 새 링크를 만들어야 합니다.', '공유 중지', true)) return;
      try { for (const p of [`share/${sh.id}.json`, ...(sh.imgs || []).map(i => `share/${sh.id}-${i}.bin`)]) await ghDelete(p, `share stop: ${s.title}`); }
      catch (e) { return toast('공유 중지 실패: ' + e.message, true); }
      S.data.shares = S.data.shares.filter(x => x !== sh);
      markDirty(`공유 중지: ${s.title}`); if (await saveAll()) toast('공유를 중지했습니다. 1~2분 뒤 링크가 열리지 않게 됩니다.');
    };
  });
}
async function bootShare(id, key) {
  const fail = msg => { document.body.innerHTML = `<div class="login"><div class="login-card"><h1>열 수 없는 링크입니다</h1><p class="muted">${msg}</p></div></div>`; };
  try {
    const r = await fetch(`share/${id}.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!r.ok) return fail('공유가 중지되었거나 잘못된 주소입니다. 방금 받은 링크라면 1~2분 뒤 새로고침해 보세요.');
    const k = await importDek(b64u.from(key));
    const p = await decryptData(await r.json(), k);
    S.shareId = id; S.mk = k;
    S.data = { title: p.title, sheets: [p.sheet], schedule: [], checklist: [], history: [], settings: { github: {} }, users: [] };
    S.me = { h: '', id: 'share', name: '공유 링크', role: 'viewer' };
    document.body.classList.add('share-mode');
    $('#login').hidden = true; $('#app').hidden = false;
    renderSheet(p.sheet.id);
  } catch (e) { console.error(e); fail('링크 주소가 손상되었습니다. 받은 URL 전체를 그대로 붙여넣었는지 확인해 주세요.'); }
}

// search
function renderSearch(q) {
  const qq = q.trim().toLowerCase();
  const si = $('#searchInput'); if (si.value.trim() !== q.trim() && document.activeElement !== si) si.value = q;
  const hits = [];
  if (qq) for (const s of S.data.sheets) {
    if (s.title.toLowerCase().includes(qq) || (s.summary || '').toLowerCase().includes(qq)) hits.push({ s, sec: null, text: s.summary || '' });
    for (const sec of s.sections) {
      const hay = [sec.title, plain(sec.body), ...(sec.secrets || []).map(k => `${k.service} ${k.url} ${k.note}`)].join(' ');
      const at = hay.toLowerCase().indexOf(qq);
      if (at >= 0) hits.push({ s, sec, text: hay.slice(Math.max(0, at - 50), at + 90) });
    }
  }
  const hl = t => esc(t).replace(new RegExp(esc(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), m => `<mark>${m}</mark>`);
  $('#view').innerHTML = `<div class="wrap"><div class="page-head"><h1>“${esc(q)}” 검색 결과</h1><p class="summary">${hits.length}건</p></div>
    ${hits.map(h => `<a class="result" href="#/s/${esc(h.s.id)}${h.sec ? '/' + esc(h.sec.id) : ''}"><div class="where">${esc(h.s.group)} › ${esc(h.s.title)}${h.sec ? ' › ' + esc(h.sec.title) : ''}</div><div class="snip">${hl(h.text)}</div></a>`).join('') || '<p class="muted">찾는 내용이 없습니다.</p>'}</div>`;
}

function renderHistory() {
  const h = S.data.history || [];
  $('#view').innerHTML = `<div class="wrap"><div class="page-head"><h1>변경 이력</h1><p class="summary">최근 ${h.length}건 · 저장된 변경은 GitHub 커밋 기록에도 남습니다.</p></div>
    <ul class="hist">${h.map(x => `<li><time>${esc(fmtDate(x.at))}</time><b>${esc(x.user)}</b><span>${esc(x.action)}</span></li>`).join('')}</ul></div>`;
}

// settings
const PW_RULE = '12자 이상, 영문과 숫자 포함, 회사명·아이디·흔한 단어 제외';
function pwPolicy(pw, id) {
  const low = pw.toLowerCase();
  if (pw.length < 12 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return false;
  if (/(aton|carmanager|car-manager|songnam|password|qwer|asdf|1234|1408|admin|hrhandover)/.test(low)) return false;
  if (id && low.includes(id.toLowerCase())) return false;
  if (/(.)\1\1\1/.test(pw)) return false;
  return true;
}
const TOKEN_PATH_HTML = `<div class="callout-box"><b>토큰 메뉴 위치</b> — 저장소(hr-handover)의 Settings가 아니라 <b>내 계정 Settings</b>에 있습니다.<br>
  GitHub 오른쪽 위 <b>프로필 사진</b> → <b>Settings</b> → 왼쪽 메뉴 맨 아래 <b>Developer settings</b> → <b>Personal access tokens</b> → <b>Fine-grained tokens</b><br>
  바로가기: <a href="https://github.com/settings/personal-access-tokens" target="_blank" rel="noopener noreferrer">github.com/settings/personal-access-tokens</a> (삭제는 토큰 오른쪽 <b>Delete</b>)</div>`;
function renderSettings() {
  const g = gh(), guess = guessRepo();
  const users = S.data.users || [];
  const rotated = S.data.keyRotatedAt;
  $('#view').innerHTML = `<div class="wrap"><div class="page-head"><h1>설정 · 계정</h1></div>
    ${isAdmin() && !rotated ? `<div class="warn-banner"><b>보안 키 교체가 필요합니다.</b> 저장소의 이전 기록에 초기 비밀번호로 열리는 파일이 남아 있어, 초기 비밀번호를 아는 사람은 지금 내용도 열 수 있습니다. 아래 <b>보안 키 교체</b>를 한 번 실행해 주세요.</div>` : ''}
    ${!isAdmin() ? `<section class="section"><h2>내 계정</h2><p class="muted" style="margin:0">${esc(S.me.name)} (${esc(S.me.id)}) · ${ROLE[S.me.role]} — 비밀번호 변경은 관리자에게 요청해 주세요.</p></section>` : `
    <section class="section"><h2>내 계정</h2>
      <p class="muted" style="margin:0 0 12px">${esc(S.me.name)} (${esc(S.me.id)}) · ${ROLE[S.me.role]}</p>
      <div class="form-grid"><label>현재 비밀번호<input type="password" id="pwOld" autocomplete="current-password"></label><span></span>
      <label>새 비밀번호<input type="password" id="pwNew" autocomplete="new-password"></label><label>새 비밀번호 확인<input type="password" id="pwNew2" autocomplete="new-password"></label></div>
      <p class="fine">비밀번호 변경은 관리자만 할 수 있습니다. 다른 사용자의 비밀번호는 아래 사용자 관리의 '비밀번호 재설정'으로 바꿔 주세요. ${PW_RULE}. 문장형(예: 단어 3~4개를 이어 붙인 것)이 기억하기 쉽고 안전합니다. 비밀번호는 이 기기에서만 처리되고 어디에도 전송되지 않습니다.</p>
      <button class="btn primary" id="pwChange">비밀번호 변경</button></section>`}
    ${canEdit() ? `
    <section class="section"><h2>GitHub 연결 (저장)</h2>
      <p style="margin-top:0">편집 내용을 저장하려면 이 저장소에만 쓰기 권한이 있는 토큰이 필요합니다. 토큰은 <b>내 비밀번호로만 열리게</b> 따로 암호화되어, 다른 사용자는 볼 수 없습니다. 상태: ${S.token ? '<b>✅ 내 토큰 등록됨</b>' : '<b>토큰 없음</b> (저장 불가)'}</p>
      ${TOKEN_PATH_HTML}
      <ol class="steps"><li><b>Generate new token</b>을 누릅니다</li>
        <li>Repository access: <b>Only select repositories</b> → 이 저장소 하나만 선택</li>
        <li>Permissions → Repository permissions → <b>Contents: Read and write</b> (그 외는 모두 No access)</li>
        <li>만료일은 짧게(90일 권장) → 생성된 토큰을 아래에 붙여넣기</li></ol>
      <div class="form-grid"><label>소유자(owner)<input id="gOwner" value="${esc(g.owner || guess.owner || '')}" ${isAdmin() ? '' : 'disabled'}></label><label>저장소(repo)<input id="gRepo" value="${esc(g.repo || guess.repo || '')}" ${isAdmin() ? '' : 'disabled'}></label>
      <label>브랜치<input id="gBranch" value="${esc(g.branch || 'main')}" ${isAdmin() ? '' : 'disabled'}></label><label>새 토큰<input id="gToken" type="password" autocomplete="off" placeholder="${S.token ? '바꿀 때만 입력' : 'github_pat_…'}"></label>
      <label>현재 비밀번호 (토큰 암호화용)<input id="gPw" type="password" autocomplete="current-password"></label></div>
      <p><button class="btn" id="gTest">연결 테스트</button> <button class="btn primary" id="gSave">적용 후 저장</button> <span id="gMsg" class="fine"></span></p></section>` : ''}
    ${isAdmin() ? `
    <section class="section"><h2>사용자 관리</h2>
      <table class="users"><thead><tr><th>아이디</th><th>이름</th><th>권한</th><th></th></tr></thead><tbody>
      ${users.map(u => `<tr><td>${esc(u.id)}</td><td>${esc(u.name)}</td><td>${ROLE[u.role]}</td><td style="text-align:right">${u.h !== S.me.h ? `<button class="btn small" data-reset="${esc(u.h)}">비밀번호 재설정</button> <button class="btn small danger" data-deluser="${esc(u.h)}">삭제</button>` : '<span class="fine">나</span>'}</td></tr>`).join('')}
      </tbody></table>
      <p><button class="btn" id="addUser">+ 사용자 추가</button></p>
      ${isLegacy() ? '<p class="warn-banner" style="margin:10px 0">지금은 보안 키 교체 전이라 열람자도 기술적으로는 계정 비밀번호를 열 수 있습니다(화면에서만 가려짐). <b>보안 키 교체</b>를 실행하면 열람자에게는 비밀번호를 뺀 사본만 전달됩니다.</p>' : ''}
      <p class="fine"><b>관리자</b> 전체 · <b>편집자</b> 내용 수정과 변경 이력 · <b>실무자</b> 보기와 계정 비밀번호(변경 이력·관리 설정 불가) · <b>열람자</b> 보기만(계정 비밀번호를 뺀 별도 사본만 받음). 권한별로 받는 키가 달라 화면을 우회해도 볼 수 없습니다. 편집자가 저장하려면 본인 GitHub 토큰이 필요합니다. <b>사용자를 삭제한 뒤에는 보안 키 교체를 실행</b>해야 그 사람이 예전에 받은 키로 새 내용을 열 수 없습니다. 그 사람이 알던 공용 계정 비밀번호도 바꿔 주세요.</p></section>
    <section class="section"><h2>보안 키 교체 · 기록 정리</h2>
      <p style="margin-top:0">모든 내용과 이미지를 <b>새 암호화 키</b>로 다시 잠그고, 저장소의 <b>이전 기록(커밋)을 모두 지워</b> 현재 상태 하나만 남깁니다. 예전 비밀번호·예전 키로는 새 내용을 열 수 없게 됩니다.</p>
      <ul class="steps" style="list-style:disc"><li>실행 시점: 처음 한 번 꼭, 그리고 사용자를 삭제했거나 비밀번호 유출이 의심될 때</li>
        <li>나 외의 사용자는 새 임시 비밀번호가 발급됩니다 (화면에 표시)</li>
        <li>교체 후 열람자 계정은 계정 비밀번호가 빠진 사본만 열 수 있게 됩니다</li>
        <li>끝난 뒤 <b>기존 GitHub 토큰은 폐기</b>하고 새로 만들어 등록하세요</li></ul>
      <p class="fine">마지막 교체: ${rotated ? esc(fmtDate(rotated)) : '없음'}</p>
      <p><button class="btn danger" id="rotate" ${S.token ? '' : 'disabled'}>보안 키 교체 실행</button>${S.token ? '' : ' <span class="fine">GitHub 토큰 등록 후 실행할 수 있습니다</span>'}</p></section>` : ''}
    <section class="section info"><h2>보안 안내</h2><div class="md">${md(`- 저장소에는 **암호화된 파일만** 올라가며, 본문·계정 정보·이미지 모두 로그인 비밀번호 없이는 읽을 수 없습니다 (AES-256-GCM, PBKDF2 60만 회).
- 다만 저장소가 공개라 **암호 파일 자체는 누구나 내려받을 수 있습니다.** 안전성은 비밀번호의 길이와 예측 불가능성에 달려 있습니다.
- 로그인 상태는 이 브라우저 탭에만 유지되고, **30분간 활동이 없으면 자동 로그아웃**됩니다.
- 비밀번호를 잊으면 관리자가 재설정해야 합니다. 관리자 비밀번호를 잊으면 복구할 수 없으니 안전한 곳에 보관하세요.
- 공용 PC에서는 사용 후 꼭 로그아웃하고, 복사한 비밀번호가 클립보드에 남지 않게 다른 글자를 한 번 복사해 두세요.`)}</div></section></div>`;

  if ($('#pwChange')) $('#pwChange').onclick = async () => {
    const o = $('#pwOld').value, n = $('#pwNew').value, n2 = $('#pwNew2').value;
    if (n !== n2) return toast('새 비밀번호가 서로 다릅니다', true);
    if (!pwPolicy(n, S.me.id)) return toast(PW_RULE, true);
    if (!ghReady()) return toast('먼저 GitHub 토큰을 등록한 뒤 비밀번호를 변경하세요', true);
    if (S.dirty && !await confirmModal('저장하지 않은 변경이 있습니다', '비밀번호를 바꾸면 지금까지 편집한 내용도 함께 저장됩니다. 계속할까요?', '계속')) return;
    const u = S.vault.users.find(x => x.h === S.me.h);
    try { await unlockUser(u, o); } catch { return toast('현재 비밀번호가 틀립니다', true); }
    const prevUsers = S.vault.users, w = await wrapForUserKey(S.me.h, n, S.keyRaw, S.token);
    S.vault.users = S.vault.users.map(x => x.h === S.me.h ? w : x);
    const meta = S.data.users.find(x => x.h === S.me.h), hadFlag = meta && meta.mustChange; if (meta) delete meta.mustChange;
    const ok = await saveAll();
    if (ok) { ['#pwOld', '#pwNew', '#pwNew2'].forEach(s => $(s).value = ''); S.me = meta || S.me; await confirmModal('비밀번호를 변경했습니다', '다음 로그인부터 새 비밀번호를 사용하세요. 다른 기기에는 1~2분 뒤 반영됩니다.', '확인'); renderSettings(); }
    else { S.vault.users = prevUsers; if (hadFlag) meta.mustChange = true; markDirty(); toast('비밀번호 변경을 저장하지 못해 이전 비밀번호를 유지합니다', true); }
  };
  if (!canEdit()) return;
  const readG = () => isAdmin() ? { owner: $('#gOwner').value.trim(), repo: $('#gRepo').value.trim(), branch: $('#gBranch').value.trim() || 'main' } : { owner: g.owner, repo: g.repo, branch: g.branch };
  const withTemp = async (settings, token, fn) => { const ps = S.data.settings.github, pt = S.token; S.data.settings.github = settings; S.token = token; try { return await fn(); } finally { S.data.settings.github = ps; S.token = pt; } };
  $('#gTest').onclick = async () => {
    const tok = $('#gToken').value.trim() || S.token;
    if (!tok) return ($('#gMsg').textContent = '토큰을 입력하세요');
    await withTemp(readG(), tok, async () => {
      try { const r = await ghApi(''); const j = await r.json(); $('#gMsg').textContent = r.ok ? (j.permissions && j.permissions.push ? '✅ 연결됨 (쓰기 가능)' : '⚠️ 읽기만 가능 — Contents 쓰기 권한 확인') : `❌ ${r.status} ${j.message || ''}`; }
      catch (e) { $('#gMsg').textContent = '❌ ' + e.message; }
    });
  };
  $('#gSave').onclick = async () => {
    const tok = $('#gToken').value.trim(), pw = $('#gPw').value;
    const u = S.vault.users.find(x => x.h === S.me.h);
    if (tok) {
      try { await unlockUser(u, pw); } catch { return toast('현재 비밀번호가 틀립니다 (토큰을 내 비밀번호로 잠그는 데 필요)', true); }
      const w = await wrapForUserKey(S.me.h, pw, S.keyRaw, tok);
      S.vault.users = S.vault.users.map(x => x.h === S.me.h ? w : x); S.token = tok; persistSession();
    }
    if (isAdmin()) S.data.settings.github = readG();
    if (S.data.settings.github.token) delete S.data.settings.github.token;
    if (!ghReady()) return toast('토큰을 입력하세요', true);
    markDirty('GitHub 연결 설정 변경');
    if (await saveAll()) renderSettings();
  };
  if (!isAdmin()) return;
  $('#rotate').onclick = rotateKeys;
  $('#addUser').onclick = () => modal(`<h2>사용자 추가</h2>
    <label>아이디<input id="nuId" autocapitalize="off" spellcheck="false"></label><label>이름<input id="nuName"></label>
    <label>권한<select id="nuRole"><option value="viewer">열람자 — 보기만, 계정 비밀번호·변경 이력 비공개</option><option value="practitioner">실무자 — 보기 + 계정 비밀번호, 변경 이력·관리 불가</option><option value="editor" selected>편집자 — 수정 가능</option><option value="admin">관리자 — 전체</option></select></label>
    <label>임시 비밀번호<input id="nuPw" type="text" value="${esc(genPw())}"></label><p class="fine">임시 비밀번호는 메신저 기록에 남지 않게 직접 전달하고, 첫 로그인 후 변경하도록 안내하세요.</p>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn primary" data-ok>추가 후 저장</button></div>`, (box, close) => {
    box.querySelector('[data-x]').onclick = close;
    box.querySelector('[data-ok]').onclick = async () => {
      const id = $('#nuId', box).value.trim(), name = $('#nuName', box).value.trim() || id, role = $('#nuRole', box).value, pw = $('#nuPw', box).value;
      if (!/^[a-zA-Z0-9._-]{3,}$/.test(id)) return toast('아이디는 영문/숫자 3자 이상', true);
      if (!pwPolicy(pw, id)) return toast(PW_RULE, true);
      const h = await userHash(id); if (S.vault.users.some(x => x.h === h)) return toast('이미 있는 아이디입니다', true);
      S.vault.users.push(await wrapForUserKey(h, pw, keysFor(role)));
      S.data.users.push({ h, id, name, role, mustChange: true });
      close(); await saveVaultOnly(`사용자 추가: ${name} (${ROLE[role]})`); renderSettings();
    };
  });
  $$('[data-deluser]').forEach(b => b.onclick = async () => {
    const u = S.data.users.find(x => x.h === b.dataset.deluser);
    if (!await confirmModal('사용자 삭제', `${u.name}(${u.id}) 계정을 삭제할까요? 삭제 후에는 '보안 키 교체'를 실행해 주세요.`, '삭제', true)) return;
    S.vault.users = S.vault.users.filter(x => x.h !== u.h); S.data.users = S.data.users.filter(x => x.h !== u.h);
    await saveVaultOnly(`사용자 삭제: ${u.name}`); renderSettings();
  });
  $$('[data-reset]').forEach(b => b.onclick = () => {
    const u = S.data.users.find(x => x.h === b.dataset.reset);
    promptModal(`${u.name} 비밀번호 재설정`, '새 임시 비밀번호', genPw(), async pw => {
      if (!pwPolicy(pw, u.id)) return toast(PW_RULE, true);
      const w = await wrapForUserKey(u.h, pw, keysFor(u.role)); S.vault.users = S.vault.users.map(x => x.h === u.h ? w : x); u.mustChange = true;
      if (!await saveVaultOnly(`비밀번호 재설정: ${u.name}`)) return;
      modal(`<h2>${esc(u.name)} 비밀번호를 재설정했습니다</h2><div class="temp-pw"><div><b>${esc(u.name)}</b> <small>${esc(u.id)}</small></div><div class="temp-pw-row"><code>${esc(pw)}</code><button class="btn small" data-copy="${esc(pw)}">복사</button></div></div><p class="fine">GitHub Pages 배포 후(보통 1~2분) 새 비밀번호로 로그인됩니다.</p><div class="actions"><button class="btn primary" data-ok>확인</button></div>`, (box, close) => { wireCommon(box); box.querySelector('[data-ok]').onclick = close; });
    });
  });
}

// new data key + re-encrypt everything + replace the branch with a single history-free commit
async function rotateKeys() {
  const others = S.data.users.filter(u => u.h !== S.me.h);
  const pw = await new Promise(res => modal(`<h2>보안 키 교체</h2>
    <p>모든 내용과 이미지를 새 키로 다시 암호화하고, 저장소 기록을 현재 상태 하나로 정리합니다. 1~2분 걸리며, 끝날 때까지 창을 닫지 마세요.</p>
    ${others.length ? `<p><b>다른 사용자 ${others.length}명</b>(${others.map(u => esc(u.name)).join(', ')})은 새 임시 비밀번호로 바뀝니다.</p>` : ''}
    <label>내 현재 비밀번호<input id="rPw" type="password" autocomplete="current-password"></label>
    <div class="actions"><button class="btn" data-x>취소</button><button class="btn danger" data-ok>교체 실행</button></div>`, (box, close) => {
    box.querySelector('[data-x]').onclick = () => { close(); res(null); };
    box.querySelector('[data-ok]').onclick = () => { const v = $('#rPw', box).value; close(); res(v); };
  }));
  if (!pw) return;
  const me = S.vault.users.find(x => x.h === S.me.h);
  try { await unlockUser(me, pw); } catch { return toast('현재 비밀번호가 틀립니다', true); }
  const btn = $('#rotate'); btn.disabled = true;
  const status = t => { btn.textContent = t; };
  try {
    const NK = { d: rand(32), g: rand(32), m: rand(32), h: rand(32) };
    const newH = await importDek(NK.h);
    const newKey = await importDek(NK.d), newG = await importDek(NK.g), newM = await importDek(NK.m);
    const ids = [...new Set(S.data.sheets.flatMap(s => s.sections.flatMap(x => x.images || [])))];
    const files = [];
    for (let i = 0; i < ids.length; i++) {
      status(`이미지 다시 잠그는 중 ${i + 1}/${ids.length}`);
      const plainImg = await decryptMedia(ids[i], await fetchMediaBytes(ids[i]));
      files.push({ path: `media/${ids[i]}.bin`, bytes: await encryptMediaWith(newM, ids[i], plainImg) });
    }
    for (const id of bookIds()) { status('엑셀 양식 다시 잠그는 중'); files.push({ path: `media/${id}.bin`, bytes: await encryptMediaWith(newKey, id, await tplBytes(id)) }); }
    const data = JSON.parse(JSON.stringify(S.data));
    if (data.settings.github) delete data.settings.github.token;
    data.keyRotatedAt = nowIso();
    if (data.inbox) { Object.assign(data.inbox, await newInboxKeys()); files.push({ path: 'dooray/pub.json', bytes: pubFile(data.inbox.pub) }); }
    const temp = [];
    const myBytes = keyBytesFor(NK, S.me.role);
    const users = [await wrapForUserKey(S.me.h, pw, myBytes, S.token)];
    for (const u of others) { const t = genPw(); temp.push({ name: u.name, id: u.id, pw: t, role: u.role }); users.push(await wrapForUserKey(u.h, t, keyBytesFor(NK, u.role))); const m = data.users.find(x => x.h === u.h); m.mustChange = true; }
    data.history.unshift({ at: nowIso(), user: S.me.name, action: '보안 키 교체 및 저장소 기록 정리' });
    const vault = { format: 'hrvault-2', gdata: await encryptDataWith(newG, redact(data)), kv: [...rand(6)].map(b => b.toString(16).padStart(2, '0')).join(''), users, data: await encryptDataWith(newKey, { ...data, history: [] }), hist: await encryptDataWith(newH, data.history || []), updatedAt: nowIso() };
    files.push({ path: 'vault.json', bytes: enc.encode(JSON.stringify(vault)) });

    status('저장소 정리 중…');
    const branch = gh().branch || 'main';
    const j = async (path, opts) => { const r = await ghApi(path, opts ? { ...opts, body: JSON.stringify(opts.body), headers: { 'Content-Type': 'application/json' } } : undefined); if (!r.ok) { const e = new Error(`GitHub ${r.status} ${path.split('/')[2] || ''}`); e.status = r.status; throw e; } return r.json(); };
    const ref = await j(`/git/ref/heads/${branch}`);
    const head = await j(`/git/commits/${ref.object.sha}`);
    const tree = await j(`/git/trees/${head.tree.sha}?recursive=1`);
    const now = new Set(files.map(f => f.path)), keep = tree.tree.filter(t => t.type === 'blob' && !now.has(t.path) && (t.path.startsWith('media/') || (data.inbox && t.path === 'dooray/inbox.json'))).map(t => ({ path: t.path, mode: '100644', type: 'blob', sha: null })); // 안 쓰는 파일은 지운다
    for (let i = 0; i < files.length; i++) {
      status(`업로드 중 ${i + 1}/${files.length}`);
      const bl = await j('/git/blobs', { method: 'POST', body: { content: b64.to(files[i].bytes), encoding: 'base64' } });
      keep.push({ path: files[i].path, mode: '100644', type: 'blob', sha: bl.sha });
    }
    const nt = await j('/git/trees', { method: 'POST', body: { base_tree: head.tree.sha, tree: keep } });
    const nc = await j('/git/commits', { method: 'POST', body: { message: '인사총무 인수인계 (보안 키 교체 · 기록 정리)', tree: nt.sha, parents: [] } });
    await j(`/git/refs/heads/${branch}`, { method: 'PATCH', body: { sha: nc.sha, force: true } });

    // switch this session to the new key
    await setKeys(myBytes); S.vault = vault; S.data = data; S.saved = JSON.stringify(data); S.pendingMedia.clear();
    localStorage.removeItem(DKEY); persistSession(); markDirty(); IBX.items = data.inbox ? [] : null;
    await new Promise(res => modal(`<h2>보안 키 교체 완료</h2>
      <p>새 키로 모두 다시 잠그고, 저장소 기록을 현재 상태 하나로 정리했습니다.</p>
      <p><b>이제 꼭 해 주세요:</b> 기존 GitHub 토큰을 삭제하고, 새 토큰을 만들어 이 설정 화면에 다시 등록하세요. 기존 토큰은 예전 기록에서 읽혔을 수 있습니다.</p>
      ${TOKEN_PATH_HTML}
      ${temp.length ? `<p><b>다른 사용자의 새 임시 비밀번호</b> — 이 창을 닫으면 다시 볼 수 없으니 지금 복사해 두세요. 놓쳤다면 사용자 관리에서 '비밀번호 재설정'으로 새로 발급하면 됩니다.</p>${temp.map(t => `<div class="temp-pw"><div><b>${esc(t.name)}</b> <small>${esc(t.id)} · ${ROLE[t.role] || ''}</small></div><div class="temp-pw-row"><code>${esc(t.pw)}</code><button class="btn small" data-copy="${esc(t.pw)}">복사</button></div></div>`).join('')}` : ''}
      <div class="actions"><button class="btn primary" data-ok>확인</button></div>`, (box, close) => { wireCommon(box); box.querySelector('[data-ok]').onclick = () => { close(); res(); }; }));
    renderSettings();
  } catch (e) {
    console.error(e);
    if (/403|404/.test(e.message)) noticeModal('키 교체를 마치지 못했습니다', `<p>저장소는 바뀌지 않았습니다. (${esc(e.message)})</p><p>GitHub 토큰에 <b>Workflows: Read and write</b> 권한이 필요할 수 있습니다. 이 권한을 넣은 토큰을 설정에 등록한 뒤 다시 실행해 주세요.</p>`); else toast('키 교체 실패: ' + e.message + ' — 저장소는 바뀌지 않았습니다', true);
    btn.disabled = false; btn.textContent = '보안 키 교체 실행';
  }
}
function genPw() { const a = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789'; const r = rand(14); return [...r].map(x => a[x % a.length]).join('').replace(/^(.{4})(.{5})(.{5})$/, '$1-$2-$3') + '7'; }

// ───────────── boot ─────────────
async function showApp() {
  $('#login').hidden = true; $('#app').hidden = false;
  renderUser(); route(); loadInbox();
  if (S.migrated) { S.migrated = false; if (ghReady()) markDirty('보안 구조 업데이트 (토큰 개인 보관 · 변경 이력 분리)'); }
  // offer draft restore
  try {
    const raw = localStorage.getItem(DKEY);
    if (raw && canEdit()) {
      const d = JSON.parse(raw);
      if (d.base === S.vault.data.iv) {
        const data = await decryptData(d);
        if (JSON.stringify(data) !== S.saved && await confirmModal('저장하지 않은 편집 내용이 있습니다', `${fmtDate(d.at)}에 이 기기에서 편집하다 저장하지 않은 내용이 있습니다. 불러올까요? (새로 추가한 이미지는 포함되지 않습니다)`, '불러오기')) {
          S.data = data; markDirty(); route();
        } else localStorage.removeItem(DKEY);
      } else localStorage.removeItem(DKEY);
    }
  } catch { localStorage.removeItem(DKEY); }
}
async function boot() {
  if (!window.crypto || !crypto.subtle || typeof CompressionStream === 'undefined') {
    document.body.innerHTML = '<p style="padding:40px">이 브라우저는 지원되지 않습니다. 최신 Chrome, Edge, Safari를 사용해 주세요.</p>'; return;
  }
  const sm = location.hash.match(/^#\/share\/([a-z0-9]+)\/([A-Za-z0-9_-]{40,})/);
  if (sm) return bootShare(sm[1], sm[2]);
  try { S.vault = await loadVaultPublic(); } catch (e) { document.body.innerHTML = `<p style="padding:40px">${esc(e.message)}</p>`; return; }
  const sess = JSON.parse(sessionStorage.getItem(SKEY) || 'null');
  if (sess && Date.now() - sess.t < IDLE_MS) {
    try { S.token = sess.tok || ''; await openWith(b64.from(sess.k), sess.h); return showApp(); }
    catch { // published copy may still be behind a key rotation: try the newest copy from GitHub
      try {
        if (!sess.tok || !sess.g) throw 0;
        S.data = { settings: { github: sess.g } };
        const f = await ghGetFile('vault.json'); if (!f) throw 0;
        S.vault = JSON.parse(dec.decode(b64.from(f.content.replace(/\n/g, ''))));
        await openWith(b64.from(sess.k), sess.h); return showApp();
      } catch { sessionStorage.removeItem(SKEY); try { S.vault = await loadVaultPublic(); } catch {} S.data = null; }
    }
  } else sessionStorage.removeItem(SKEY);
  $('#login').hidden = false; $('#loginId').focus();
}
let fails = 0;
$('#loginForm').onsubmit = async e => {
  e.preventDefault();
  const btn = $('#loginBtn'), msg = $('#loginMsg');
  if (fails >= 5) { msg.textContent = '잠시 후 다시 시도하세요.'; return; }
  btn.disabled = true; btn.textContent = '확인 중…'; msg.textContent = '';
  try { await login($('#loginId').value, $('#loginPw').value); $('#loginPw').value = ''; fails = 0; showApp(); }
  catch (err) {
    fails++; msg.textContent = err.message === 'bad' ? '아이디 또는 비밀번호가 올바르지 않습니다.' : '오류: ' + err.message;
    if (fails >= 5) setTimeout(() => { fails = 0; msg.textContent = ''; }, 60000);
  } finally { btn.disabled = false; btn.textContent = '로그인'; }
};
$('#logoutBtn').onclick = async () => { if (S.dirty && !await confirmModal('저장하지 않은 변경', '저장하지 않은 변경이 있습니다. 로그아웃할까요? (텍스트 변경은 이 기기에 임시 보관됩니다)', '로그아웃')) return; if (S.dirty) await saveDraft(); S.dirty = false; logout(); };
$('#userBtn').onclick = e => { e.stopPropagation(); $('#userMenu').hidden = !$('#userMenu').hidden; };
document.addEventListener('click', () => { $('#userMenu').hidden = true; });
$('#menuBtn').onclick = () => $('#sidebar').classList.toggle('open');
$('#editToggle').onchange = e => { if (S.editing && !e.target.checked) { e.target.checked = true; return toast('편집 중인 섹션을 먼저 적용하거나 취소하세요', true); } S.editMode = e.target.checked; route(); };
$('#saveBtn').onclick = saveAll;
$('#discardBtn').onclick = async () => { if (!await confirmModal('변경 되돌리기', '저장하지 않은 모든 변경을 버리고 마지막 저장 상태로 돌아갈까요?', '되돌리기', true)) return; S.data = JSON.parse(S.saved); S.pendingMedia.clear(); localStorage.removeItem(DKEY); markDirty(); route(); };
let sTimer;
$('#searchInput').oninput = e => { clearTimeout(sTimer); sTimer = setTimeout(() => { const q = e.target.value.trim(); location.hash = q ? '#/search?q=' + encodeURIComponent(q) : '#/'; }, 250); };
addEventListener('hashchange', () => { if (!S.me || S.shareId) return; if (S.editing && !confirm('편집 중인 섹션이 있습니다. 적용하지 않고 이동할까요?')) return; route(); });
addEventListener('keydown', e => { if (e.key === 'Escape') { $('#lightbox').hidden = true; } });
boot();
