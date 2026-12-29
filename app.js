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
  c.history = []; delete c.shares;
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
  let h = `<nav class="nav nav-home"><a href="#/" class="${route === '' || route === '#/' ? 'active' : ''}"><span>홈 · 월간 흐름</span></a></nav>`;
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
    ${s.id === 'attendance' ? attendanceCalcHtml() : ''}
    ${s.id === 'leave' ? leaveCalcHtml() : ''}
    <div id="secs">${secs}</div>
    ${S.editMode ? `<div class="add-sec"><button class="btn" data-add="step">+ 절차 섹션</button><button class="btn" data-add="info">+ 참고 섹션</button><button class="btn" data-add="memo">+ 메모 섹션</button></div>` : ''}
  </div>`;
  wireCommon($('#view'));
  if (s.id === 'attendance') wireAttendanceCalc();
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
    const data = JSON.parse(JSON.stringify(S.data));
    if (data.settings.github) delete data.settings.github.token;
    data.keyRotatedAt = nowIso();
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
    const keep = tree.tree.filter(t => t.type === 'blob' && t.path !== 'vault.json' && !t.path.startsWith('media/')).map(t => ({ path: t.path, mode: t.mode, type: 'blob', sha: t.sha }));
    for (let i = 0; i < files.length; i++) {
      status(`업로드 중 ${i + 1}/${files.length}`);
      const bl = await j('/git/blobs', { method: 'POST', body: { content: b64.to(files[i].bytes), encoding: 'base64' } });
      keep.push({ path: files[i].path, mode: '100644', type: 'blob', sha: bl.sha });
    }
    const nt = await j('/git/trees', { method: 'POST', body: { tree: keep } });
    const nc = await j('/git/commits', { method: 'POST', body: { message: '인사총무 인수인계 (보안 키 교체 · 기록 정리)', tree: nt.sha, parents: [] } });
    await j(`/git/refs/heads/${branch}`, { method: 'PATCH', body: { sha: nc.sha, force: true } });

    // switch this session to the new key
    await setKeys(myBytes); S.vault = vault; S.data = data; S.saved = JSON.stringify(data); S.pendingMedia.clear();
    localStorage.removeItem(DKEY); persistSession(); markDirty();
    await new Promise(res => modal(`<h2>보안 키 교체 완료</h2>
      <p>새 키로 모두 다시 잠그고, 저장소 기록을 현재 상태 하나로 정리했습니다.</p>
      <p><b>이제 꼭 해 주세요:</b> 기존 GitHub 토큰을 삭제하고, 새 토큰을 만들어 이 설정 화면에 다시 등록하세요. 기존 토큰은 예전 기록에서 읽혔을 수 있습니다.</p>
      ${TOKEN_PATH_HTML}
      ${temp.length ? `<p><b>다른 사용자의 새 임시 비밀번호</b> — 이 창을 닫으면 다시 볼 수 없으니 지금 복사해 두세요. 놓쳤다면 사용자 관리에서 '비밀번호 재설정'으로 새로 발급하면 됩니다.</p>${temp.map(t => `<div class="temp-pw"><div><b>${esc(t.name)}</b> <small>${esc(t.id)} · ${ROLE[t.role] || ''}</small></div><div class="temp-pw-row"><code>${esc(t.pw)}</code><button class="btn small" data-copy="${esc(t.pw)}">복사</button></div></div>`).join('')}` : ''}
      <div class="actions"><button class="btn primary" data-ok>확인</button></div>`, (box, close) => { wireCommon(box); box.querySelector('[data-ok]').onclick = () => { close(); res(); }; }));
    renderSettings();
  } catch (e) {
    console.error(e);
    toast('키 교체 실패: ' + e.message + ' — 저장소는 바뀌지 않았습니다', true);
    btn.disabled = false; btn.textContent = '보안 키 교체 실행';
  }
}
function genPw() { const a = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789'; const r = rand(14); return [...r].map(x => a[x % a.length]).join('').replace(/^(.{4})(.{5})(.{5})$/, '$1-$2-$3') + '7'; }

// ───────────── boot ─────────────
async function showApp() {
  $('#login').hidden = true; $('#app').hidden = false;
  renderUser(); route();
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
