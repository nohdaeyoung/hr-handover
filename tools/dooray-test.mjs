// 읽기만 한다. 실행 기록이 공개되므로 이름·제목·번호는 출력하지 않고 상태와 건수만 남긴다.
const T = (process.env.DOORAY_TOKEN || '').trim();
const say = (k, v) => console.log(`::notice title=${k}::${v}`);
const stop = m => { console.log(`::error title=중단::${m}`); process.exit(1); };
if (!T) stop('DOORAY_TOKEN 값이 비어 있음');
async function get(label, path) {
  let r, j = null;
  try { r = await fetch('https://api.dooray.com' + path, { headers: { Authorization: 'dooray-api ' + T }, redirect: 'error', signal: AbortSignal.timeout(20000) }); }
  catch (e) { say(label, '연결 실패'); return null; }
  try { j = await r.json(); } catch (e) {}
  const ok = r.ok && j && j.header && j.header.isSuccessful;
  say(label, `HTTP ${r.status} / 성공 ${!!ok} / 코드 ${Number(j?.header?.resultCode ?? NaN)} / 건수 ${Array.isArray(j?.result) ? j.result.length : '-'} / 전체 ${Number(j?.totalCount ?? NaN)}`);
  return ok ? j.result : null;
}
const me = await get('1 본인 확인', '/common/v1/members/me');
let list = await get('2 개인 프로젝트', '/project/v1/projects?member=me&type=private&scope=private&state=active&page=0&size=100');
if (!list || !list.length) list = await get('2-1 개인 프로젝트(조건 줄임)', '/project/v1/projects?member=me&type=private&page=0&size=100');
if (!list || !list.length) stop('개인 프로젝트를 찾지 못함');
const hit = list.find(p => /^@?roh$/i.test(String(p.code || ''))) || (list.length === 1 ? list[0] : null);
if (!hit) stop('@roh 프로젝트를 구분하지 못함');
const posts = await get('3 업무 목록', `/project/v1/projects/${encodeURIComponent(hit.id)}/posts?page=0&size=100&order=-createdAt`);
if (!posts) stop('업무 목록을 읽지 못함');
const leave = posts.filter(p => String(p.subject || '').includes('[휴가신청]'));
say('4 휴가 업무', `${leave.length}건`);
if (leave[0]) {
  const d = await get('5 업무 본문', `/project/v1/projects/${encodeURIComponent(hit.id)}/posts/${encodeURIComponent(leave[0].id)}`);
  if (d) say('5-1 본문', `있음 ${!!(d.body && d.body.content)}`);
}
