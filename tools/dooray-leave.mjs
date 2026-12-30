// 두레이 개인 프로젝트(@roh)의 [휴가신청] 업무 제목을 읽어, 사이트만 열 수 있게 잠가 dooray/inbox.json에 둔다.
// 저장소와 실행 기록이 공개되어 있으므로 이름·제목·날짜·건수는 절대 출력하지 않는다. 두레이에는 읽기만 한다.
import { readFile } from 'node:fs/promises';
import { webcrypto as wc, createHmac, hkdfSync } from 'node:crypto';
const { DOORAY_TOKEN = '', GITHUB_TOKEN = '', GITHUB_REPOSITORY = '', DOORAY_BASE = 'https://api.dooray.com', GITHUB_API_URL = 'https://api.github.com' } = process.env;
const T = DOORAY_TOKEN.trim(), DAYS = 180, MAX_PAGES = 20, FILE = 'dooray/inbox.json', b64 = u => Buffer.from(u).toString('base64');
const stop = m => { console.log(`::error title=두레이 휴가 확인::${m}`); process.exit(1); };
const note = m => console.log(`::notice title=두레이 휴가 확인::${m}`);
process.on('unhandledRejection', () => stop('예상하지 못한 오류')); process.on('uncaughtException', () => stop('예상하지 못한 오류'));

let pub; try { pub = JSON.parse(await readFile('dooray/pub.json', 'utf8')).spki; } catch { note('사이트에서 연결을 켜기 전이라 확인하지 않음'); process.exit(0); }
if (!T) stop('DOORAY_TOKEN이 없습니다');

async function get(path) {
  for (let n = 0; ; n++) {
    let r, j = null; try { r = await fetch(DOORAY_BASE + path, { headers: { Authorization: 'dooray-api ' + T }, redirect: 'error', signal: AbortSignal.timeout(20000) }); j = await r.json(); } catch { /* 아래에서 처리 */ }
    if (r && r.ok && j && j.header && j.header.isSuccessful && Array.isArray(j.result)) return j;
    if (r && (r.status === 401 || r.status === 403)) stop('두레이 토큰이 거부되었습니다 (만료 또는 삭제)');
    if (n >= 2) stop(`두레이 응답 오류 (HTTP ${r ? r.status : '연결 실패'})`); await new Promise(z => setTimeout(z, 2000 * (n + 1)));
  }
}
const list = (await get('/project/v1/projects?member=me&type=private&scope=private&state=active&page=0&size=100')).result;
const proj = list.find(p => /^@?roh$/i.test(String(p.code || ''))) || (list.length === 1 ? list[0] : null); if (!proj) stop('개인 프로젝트를 찾지 못했습니다');
const since = Date.now() - DAYS * 864e5, items = new Map();
for (let page = 0; page < MAX_PAGES; page++) {
  const { result } = await get(`/project/v1/projects/${encodeURIComponent(proj.id)}/posts?page=${page}&size=100&order=-createdAt`); let old = false;
  for (const p of result) { const at = Date.parse(p.createdAt); if (at < since) { old = true; continue; } const s = String(p.subject || ''); if (s.includes('[휴가신청]')) items.set(String(p.id), { i: String(p.id), s: s.slice(0, 300), t: String(p.createdAt || '') }); }
  if (old || result.length < 100) break;
}
const plain = JSON.stringify({ items: [...items.values()].sort((a, b) => a.i < b.i ? -1 : 1) });
// 바뀐 것이 있을 때만 저장한다. 지문은 두레이 토큰에서 만든 열쇠로 계산하므로 공개되어도 내용을 짐작해 맞춰 볼 수 없다.
const fp = createHmac('sha256', Buffer.from(hkdfSync('sha256', T, 'hrv-inbox', 'fingerprint', 32))).update(pub).update('\0').update(plain).digest('base64');

const api = (method, body) => fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/contents/${FILE}${method === 'GET' ? '?ref=main' : ''}`, { method, headers: { Authorization: 'Bearer ' + GITHUB_TOKEN, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(20000) });
for (let n = 0; ; n++) {
  const g = await api('GET'); if (!g.ok && g.status !== 404) stop(`저장소 읽기 오류 (HTTP ${g.status})`); const cur = g.ok ? await g.json() : null; let was = ''; try { was = JSON.parse(Buffer.from(cur.content, 'base64')).fp; } catch { /* 처음 */ }
  if (was === fp) { note('새 내용 없음'); break; }
  const pad = Buffer.from(plain), size = Math.ceil((pad.length + 1) / 8192) * 8192, body = Buffer.concat([pad, Buffer.alloc(size - pad.length, 32)]); // 파일 크기로 건수를 짐작하지 못하게 채운다
  const key = await wc.subtle.importKey('spki', Buffer.from(pub, 'base64'), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']), raw = wc.getRandomValues(new Uint8Array(32)), iv = wc.getRandomValues(new Uint8Array(12)), aes = await wc.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const out = { v: 1, k: b64(await wc.subtle.encrypt({ name: 'RSA-OAEP' }, key, raw)), iv: b64(iv), ct: b64(await wc.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: Buffer.from('hrv-inbox') }, aes, body)), fp };
  const p = await api('PUT', { message: 'dooray: 신청함 갱신', content: b64(JSON.stringify(out)), branch: 'main', ...(cur ? { sha: cur.sha } : {}), committer: { name: 'dooray-leave', email: 'actions@users.noreply.github.com' } });
  if (p.ok) { note('신청함을 갱신함'); break; } if ((p.status === 409 || p.status === 422) && n < 3) { await new Promise(z => setTimeout(z, 1500)); continue; } stop(`저장소 저장 오류 (HTTP ${p.status})`);
}
