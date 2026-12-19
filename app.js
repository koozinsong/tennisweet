/* 테니스윗 분기 대회 일정표 — 순수 JS SPA (빌드 없음)
 * 흐름: ① 선수 → ② 대회 설정(팀전/개인전) → ③ 팀 구성 → ④ 일정 생성·경기 기록 → ⑤ 순위·대진
 * 저장: localStorage (storage 계층 분리, 추후 공유 DB 교체 가능) / 공유: URL 링크 스냅샷(읽기 전용)
 */
(() => {
  'use strict';
  const GROUP_NAMES = 'ABCDEFGHIJKLMNOP'.split('');
  const DEFAULT_SETTINGS = {
    name: '', date: '', mode: 'rotation', discipline: 'doubles', teamCount: 2,
    format: 'groups', groupCount: 2, advance: 2, thirdPlace: true,
    courts: 2, startTime: '09:00', endTime: '', matchMinutes: 30, breakMinutes: 0, minWomenDoubles: 1, maxGames: 6,
    venue: { name: '', time: '', addr: '', phone: '', menu: '', note: '' }, // 회식 장소 (별도 메뉴로 표시)
    fmMenEqual: true, mustFace: '', sameNtrpGame: '', avoidPairs: '', // 특별 규칙(개인전): 혼복 남자 NTRP 동일 / 혼복 필수 대진(이름 2개) / 동일 NTRP 남복 1경기 / 같은 조 금지(이름 쌍 목록)
  };
  const emptyState = () => ({ players: [], settings: { ...DEFAULT_SETTINGS }, units: [], schedule: null, results: {}, editMode: false });

  // ================= 저장 계층 =================
  const storage = {
    key: 'tennisweet.v2',
    load() { try { const raw = localStorage.getItem(this.key); return raw ? JSON.parse(raw) : null; } catch { return null; } },
    save(s) { try { s.savedAt = new Date().toISOString(); localStorage.setItem(this.key, JSON.stringify(s)); } catch {} },
  };
  // ================= 관리자 인증 + NTRP 암호화 (AES-GCM, PBKDF2) =================
  const ADMIN_SALT = 'tennisweet-v1';
  const ADMIN_HASH = 'd662b5254226a2bc02011aa385a0e4c734fe29f7ad067728c76b149ca396fd9e'; // PBKDF2-SHA256(비밀번호, salt 'tennisweet-v1-verify', 120000회) — 느린 검증값 (오프라인 추측 비용 증가)
  const PW_KEY = 'tennisweet.pw';
  let adminKey = null; const ntrp = new Map(); // playerId -> NTRP 평문 (메모리에만)
  const b64 = (u8) => { let r = ''; for (let i = 0; i < u8.length; i += 0x8000) r += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(r); }; // 큰 배열도 안전 (spread 인자 한도 회피)
  const unb64 = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
  async function sha256hex(str) { const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str)); return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
  /** 비밀번호 검증값: PBKDF2 120k 회 (admin.html 과 동일 계산) */
  async function verifierHex(pw) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(ADMIN_SALT + '-verify'), iterations: 120000, hash: 'SHA-256' }, base, 256);
    return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  async function deriveKey(pw) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: new TextEncoder().encode(ADMIN_SALT), iterations: 120000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encStr(str) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, adminKey, new TextEncoder().encode(str)); return b64(iv) + '.' + b64(new Uint8Array(ct)); }
  async function decStr(packed) { const [iv, ct] = packed.split('.'); return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, adminKey, unb64(ct))); }
  async function unlockAdmin(pw) {
    if (!pw || (await verifierHex(pw)) !== ADMIN_HASH) return false;
    adminKey = await deriveKey(pw); await decryptAll(); return true;
  }
  async function decryptAll() { ntrp.clear(); if (!adminKey) return; for (const p of state.players) if (p.ntrpEnc) { try { ntrp.set(p.id, await decStr(p.ntrpEnc)); } catch {} } }
  async function setNtrp(p, value) { const v = String(value ?? '').trim(); if (!v) { ntrp.delete(p.id); delete p.ntrpEnc; return; } ntrp.set(p.id, v); p.ntrpEnc = await encStr(v); }
  const ntrpOf = (id) => parseFloat(ntrp.get(id)) || 0;

  let state = emptyState();
  let viewOnly = false; // 공유 링크로 열린 읽기 전용 모드
  let sharedAt = null;

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const uid = () => Math.random().toString(36).slice(2, 9);
  const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  // 생성용 난수: 매 생성마다 새 시드(mulberry32). 시드는 schedule.seed 에 저장되어 같은 판을 구분·재현할 수 있다
  let rng = Math.random;
  function seedRng(seed) { let a = seed >>> 0; rng = () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  const newSeed = () => ((Date.now() ^ Math.floor(Math.random() * 0xffffffff)) >>> 0) % 1000000;
  const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  function save() { if (!viewOnly) storage.save(state); }
  function commit() { save(); render(); }

  // ================= 공유 링크 (URL 스냅샷) =================
  async function compress(str) {
    const bytes = new TextEncoder().encode(str);
    if (!('CompressionStream' in window)) return 'p' + b64(bytes);
    const cs = new CompressionStream('deflate-raw');
    const buf = await new Response(new Blob([bytes]).stream().pipeThrough(cs)).arrayBuffer();
    return 'z' + b64(new Uint8Array(buf));
  }
  async function decompress(str) {
    const mode = str[0]; const bytes = Uint8Array.from(atob(str.slice(1)), (c) => c.charCodeAt(0));
    if (mode === 'p') return new TextDecoder().decode(bytes);
    const ds = new DecompressionStream('deflate-raw');
    return await new Response(new Blob([bytes]).stream().pipeThrough(ds)).text();
  }
  function typeViolations() { return (state.schedule?.matches || []).filter((m) => m.aPlayers && matchType(m)?.mismatch); }
  function assertTypesOk() { const v = typeViolations(); if (!v.length) return true; alert(`경기 종류가 일치하지 않는 경기가 ${v.length}건 있습니다 (⚠ 종류 불일치). 먼저 수정해 주세요.`); return false; }
  async function makeShareLink() {
    if (!assertTypesOk()) return;
    const snap = { ...state, settings: pubSettings(state.settings), editMode: false, meFilter: undefined, savedAt: undefined, basePublishedAt: undefined, ghTokenEnc: undefined, sharedAt: new Date().toISOString() };
    const enc = await compress(JSON.stringify(snap));
    const url = `${location.origin}${location.pathname}#s=${encodeURIComponent(enc)}`;
    try { await navigator.clipboard.writeText(url); alert(`공유 링크가 복사되었습니다 (${Math.round(url.length / 1024)}KB).\n카톡 등으로 전달하면 누구나 일정·결과를 읽기 전용으로 볼 수 있습니다.\n결과가 바뀌면 다시 공유하세요.`); }
    catch { prompt('아래 링크를 복사하세요', url); }
  }
  async function tryLoadShared() {
    const m = location.hash.match(/^#s=(.+)$/); if (!m) return false;
    try {
      const data = JSON.parse(await decompress(decodeURIComponent(m[1])));
      state = normalize(data); viewOnly = true; sharedAt = data.sharedAt;
      return true;
    } catch (e) { alert('공유 링크를 읽을 수 없습니다: ' + e.message); return false; }
  }

  // ================= 커버 (첫 화면) =================
  function showCover(on) {
    const cv = $('#cover'); if (!cv) return;
    cv.hidden = !on; document.body.classList.toggle('cover-on', on);
    if (on) { updateCover(); window.scrollTo(0, 0); }
  }
  /** 첫 화면 메뉴: 진행 중인 대회가 있으면 큰 버튼이 '경기 일정표', 아니면 '대회'(지난 대회) */
  function updateCover() {
    const live = liveTournament(); const s = state.settings;
    $('#cover-name').textContent = live ? (s.name || '테니스윗 대회') : '테니스윗';
    $('#cover-meta').textContent = live ? [s.date, `${(state.schedule?.matches || []).filter((m) => !m.bye).length}경기`, modeLabel()].filter(Boolean).join(' · ') : coverTourMeta();
    const tb = $('#cover-tour'); if (tb) { tb.dataset.go = live ? 'schedule' : 'tournament'; $('#cover-tour-text').textContent = live ? '경기 일정표' : '대회'; tb.querySelector('use')?.setAttribute('href', live ? '#i-court' : '#i-trophy'); }
    wkUpdateCover();
  }
  /** 진행 중인 대회 = 일정표가 있고 아직 같은 날짜로 보관되지 않은 대회 */
  const liveTournament = () => !!(state.schedule || (document.body.classList.contains('editor') && state.settings.name)) && !(T.index?.events || []).some((e) => e.date && e.date === state.settings.date);
  $('#cover')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-go]'); if (!b) return;
    if (b.dataset.go === 'admin') { adminLogin(); return; }
    showCover(false); showTab(b.dataset.go); history.replaceState(null, '', '#' + (b.dataset.go === 'tournament' && T.open ? 'tournament/' + T.open : b.dataset.go)); // 열어 둔 대회가 있으면 링크 복사·새로고침이 그 대회로
  });
  /** 다른 사람에게 보낼 주소: 지금 보는 탭까지 담고, 관리자 페이지·검색어·공유 스냅샷은 뺀다 (홈 화면 앱은 주소창이 없어 이 버튼으로만 복사할 수 있다) */
  function shareLinkUrl() { const u = new URL(location.href); u.search = ''; u.pathname = u.pathname.replace(/(admin|index|app)\.html$/, ''); u.hash = /^#(weekly|courts|tournament|schedule|standings|players|tournament\/\d{4}-\d{2}-\d{2}t[2-9]?)$/.test(location.hash) && !document.body.classList.contains('cover-on') ? location.hash : ''; return u.href; }
  async function copyShareLink() { const url = shareLinkUrl(); let ok = false; try { await navigator.clipboard.writeText(url); ok = true; } catch { try { const ta = document.createElement('textarea'); ta.value = url; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0'; document.body.appendChild(ta); ta.select(); ta.setSelectionRange(0, url.length); ok = document.execCommand('copy'); ta.remove(); } catch {} } if (ok) toast(`링크를 복사했습니다 · ${url.replace(/^https?:\/\//, '')}`); else prompt('아래 주소를 길게 눌러 복사하세요', url); } // 클립보드 권한이 없으면 예전 방식으로, 그것도 안 되면 직접 복사하도록 보여 준다
  document.addEventListener('click', (e) => { if (e.target.closest?.('[data-copy-link]')) copyShareLink(); });
  $('#btn-home')?.addEventListener('click', () => { showCover(true); history.replaceState(null, '', location.pathname); });
  $('#btn-refresh')?.addEventListener('click', () => { const b = $('#btn-refresh'); b.disabled = true; b.classList.add('spin'); location.reload(); }); // 홈 화면 앱(standalone)에는 브라우저 새로고침이 없으므로

  // ================= 탭 =================
  $$('.tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
  const TAB_GROUP = { schedule: 'tournament', standings: 'tournament', units: 'tournament', setup: 'tournament', venue: 'tournament' }; // 방문자 화면에서 숨긴 탭은 '대회' 탭 소속으로 표시
  function showTab(name) {
    $$('.tabs button').forEach((b) => { const on = b.dataset.tab === name || TAB_GROUP[name] === b.dataset.tab; b.classList.toggle('active', on); b.setAttribute('aria-current', on ? 'page' : 'false'); });
    $$('.tab').forEach((t) => t.classList.toggle('active', t.id === 'tab-' + name));
    if (name === 'weekly' && W.kind === 'tour') wkUse('weekly'); // 정기 모임 화면을 정기 모임 탭으로 되돌린다
    if (name === 'tournament' && T.open) wkUse('tour', T.open); // 열어 둔 대회가 있으면 그 화면을 대회 탭으로
    render();
    if (name === 'weekly') weeklyRefresh(); if (name === 'tournament') tournamentRefresh(); if (name === 'courts') courtsRefresh();
  }

  // ================= ① 선수 =================
  const playerById = (id) => state.players.find((p) => p.id === id);
  const pname = (id) => playerById(id)?.name ?? '?';
  function addPlayer(p) { const name = (p.name || '').trim(); if (!name) return null; const np = { id: uid(), name, gender: p.gender || '', from: p.from || '', until: p.until || '', tag: (p.tag || '').trim(), note: (p.note || '').trim(), active: true }; state.players.push(np); return np; }
  const parseGender = (g) => (/^(M|남)/i.test(g || '') ? 'M' : /^(F|여)/i.test(g || '') ? 'F' : '');
  $('#form-player').addEventListener('submit', async (e) => {
    e.preventDefault(); const f = e.target;
    const np = addPlayer({ name: f.name.value, gender: f.gender.value, from: f.from.value, until: f.until.value, note: f.note.value });
    if (np && adminKey && f.ntrp.value) await setNtrp(np, f.ntrp.value);
    f.reset(); f.name.focus(); commit();
  });
  $('#form-bulk').addEventListener('submit', async (e) => {
    e.preventDefault();
    for (const l of e.target.bulk.value.split('\n').map((l) => l.trim()).filter(Boolean)) {
      const cols = l.split(/[,\t]/).map((x) => (x || '').trim());
      const name = cols[0]; const gender = parseGender(cols[1]);
      const rest = cols.slice(2); const ntrpV = rest.find((x) => /^\d(\.\d)?$/.test(x)); const from = rest.find((x) => /^\d{1,2}:\d{2}$/.test(x));
      const note = rest.filter((x) => x !== ntrpV && x !== from).join(' ');
      const np = addPlayer({ name, gender, from: from ? from.padStart(5, '0') : '', note });
      if (np && adminKey && ntrpV) await setNtrp(np, ntrpV);
    }
    e.target.reset(); commit();
  });
  $('#tbl-players').addEventListener('click', (e) => {
    const del = e.target.closest('button[data-del]');
    if (del) { const p = playerById(del.dataset.del); if (confirm(`${p.name} 선수를 삭제할까요?`)) { state.players = state.players.filter((x) => x.id !== p.id); state.units.forEach((u) => (u.playerIds = u.playerIds.filter((id) => id !== p.id))); commit(); } }
  });
  $('#tbl-players').addEventListener('change', (e) => {
    const el = e.target; const p = playerById(el.dataset.pid); if (!p) return;
    if (el.dataset.field === 'ntrp') { setNtrp(p, el.value).then(() => { save(); render(); }); return; }
    if (el.type === 'checkbox') p.active = el.checked; else p[el.dataset.field] = el.value.trim();
    save(); if (el.type === 'checkbox') render();
  });
  $('#tbl-players').addEventListener('blur', (e) => { if (e.target.dataset?.field) render(); }, true);
  $('#btn-players-all').addEventListener('click', () => { state.players.forEach((p) => (p.active = true)); commit(); });
  $('#btn-players-none').addEventListener('click', () => { state.players.forEach((p) => (p.active = false)); commit(); });
  function renderPlayers() {
    const act = state.players.filter((p) => p.active).length;
    $('#tab-players').classList.toggle('no-tour', !liveTournament()); // 대회 전용 열(참가·합류·퇴장·묶음)은 진행 중인 대회가 있을 때만
    $('#players-title').textContent = viewOnly || !liveTournament() ? `선수 명단 (${state.players.length}명)` : `선수 명단 (${state.players.length}명 · 대회 참가 ${act}명)`;
    if (viewOnly) { // 방문자: 이름·성별만 (대회 참가·합류·퇴장은 관리자 화면에서만)
      const ps = [...state.players].sort((a, b) => a.name.localeCompare(b.name, 'ko'));
      $('#tbl-players tbody').innerHTML = ps.map((p, i) => `<tr><td>${i + 1}</td><td class="only-editor"></td><td><b>${esc(p.name)}</b></td><td>${p.gender === 'M' ? '남' : p.gender === 'F' ? '여' : ''}</td><td class="only-editor"></td><td class="only-editor"></td><td class="only-editor"></td><td class="only-editor"></td><td class="only-editor"></td><td></td></tr>`).join('');
      return;
    }
    $('#tbl-players tbody').innerHTML = state.players.map((p, i) => `<tr class="${p.active ? '' : 'inactive'}">
      <td>${i + 1}</td><td class="tour-col"><input type="checkbox" data-pid="${esc(p.id)}" aria-label="${esc(p.name)} 참가" ${p.active ? 'checked' : ''}></td>
      <td><input class="cell" data-pid="${esc(p.id)}" data-field="name" value="${esc(p.name)}"></td>
      <td><select class="cell" data-pid="${esc(p.id)}" data-field="gender"><option value="">-</option><option value="M" ${p.gender === 'M' ? 'selected' : ''}>남</option><option value="F" ${p.gender === 'F' ? 'selected' : ''}>여</option></select></td>
      <td class="only-editor">${adminKey ? `<input class="cell" type="number" step="0.5" min="1" max="7" data-pid="${esc(p.id)}" data-field="ntrp" value="${esc(ntrp.get(p.id) || '')}">` : '<span class="tbd">🔒</span>'}</td>
      <td class="tour-col"><input class="cell" type="time" data-pid="${esc(p.id)}" data-field="from" value="${esc(p.from || '')}"></td>
      <td class="tour-col"><input class="cell" type="time" data-pid="${esc(p.id)}" data-field="until" value="${esc(p.until || '')}"></td>
      <td class="only-editor tour-col"><input class="cell" data-pid="${esc(p.id)}" data-field="tag" value="${esc(p.tag || '')}" placeholder="예: A" style="max-width:70px"></td>
      <td><input class="cell" data-pid="${esc(p.id)}" data-field="note" value="${esc(p.note)}"></td>
      <td><button class="small" data-del="${esc(p.id)}">삭제</button></td></tr>`).join('');
  }

  // ================= ② 대회 설정 =================
  const formSettings = $('#form-settings');
  function hydrateSettings() {
    const s = state.settings;
    for (const el of formSettings.elements) {
      if (!el.name) continue;
      if (el.type === 'radio') el.checked = el.value === String(s[el.name]);
      else if (el.type === 'checkbox') el.checked = !!s[el.name];
      else el.value = s[el.name] ?? '';
    }
    updateSettingsVisibility();
  }
  function readSettings() {
    const fd = new FormData(formSettings); const s = { ...state.settings };
    for (const [k, v] of fd.entries()) s[k] = v;
    s.thirdPlace = fd.get('thirdPlace') === 'on'; s.fmMenEqual = fd.get('fmMenEqual') === 'on';
    s.mustFace = String(s.mustFace || '').trim().slice(0, 60); s.avoidPairs = String(s.avoidPairs || '').trim().slice(0, 300); { const v = parseFloat(String(s.sameNtrpGame || '').replace(/[^\d.]/g, '')); s.sameNtrpGame = Number.isFinite(v) ? String(v) : ''; }
    for (const k of ['maxGames', 'minWomenDoubles', 'teamCount', 'groupCount', 'advance', 'courts', 'matchMinutes', 'breakMinutes']) s[k] = Math.max(0, parseInt(s[k], 10) || 0);
    s.courts = Math.max(1, s.courts); s.teamCount = Math.max(2, s.teamCount || 2); s.maxGames = Math.max(1, s.maxGames || 6); s.groupCount = Math.max(1, s.groupCount); s.advance = Math.max(1, s.advance); s.matchMinutes = Math.max(5, s.matchMinutes);
    return s;
  }
  function updateSettingsVisibility() {
    const fd = new FormData(formSettings); const mode = fd.get('mode'), format = fd.get('format');
    const rot = mode === 'rotation' || mode === 'team'; // 팀전·로테이션은 시간대 기반 복식 배정 (조/토너먼트 없음)
    $('#lbl-disc').style.display = rot ? 'none' : '';
    $('#lbl-teamcount').style.display = mode === 'team' ? '' : 'none';
    $('#fs-special').style.display = mode === 'rotation' ? '' : 'none';
    $('#fs-format').style.display = rot ? 'none' : '';
    $('#lbl-groups').style.display = !rot && format === 'groups' ? '' : 'none';
    $('#lbl-advance').style.display = !rot && format === 'groups' ? '' : 'none';
    $('#lbl-third').style.display = rot || format === 'rr' ? 'none' : '';
  }
  formSettings.addEventListener('change', updateSettingsVisibility);
  formSettings.addEventListener('submit', (e) => {
    e.preventDefault(); if (viewOnly) return; const ns = readSettings();
    const kindChanged = ns.mode !== state.settings.mode || ns.discipline !== state.settings.discipline;
    state.settings = ns;
    if (kindChanged) state.units = [];
    save(); showTab('units');
  });

  // ================= ③ 팀 구성 =================
  const activePlayers = () => state.players.filter((p) => p.active);
  const isRot = () => state.settings.mode === 'rotation';
  const unitKind = () => state.settings.mode === 'team' ? 'team' : (state.settings.discipline === 'doubles' && !isRot()) ? 'pair' : 'single';
  /** 로테이션: 참가 선수 1명 = 참가 단위 1개 (id 는 'p:'+playerId 로 고정해 재생성에도 안정) */
  function ensureRotationUnits() { state.units = activePlayers().map((p) => ({ id: 'p:' + p.id, name: '', playerIds: [p.id] })); }
  const unitLabel = () => ({ team: '팀', pair: '복식조', single: '선수' }[unitKind()]);
  const unitById = (id) => state.units.find((u) => u.id === id);
  function unitName(u) { return u.name || (u.playerIds.length ? u.playerIds.map(pname).join('·') : '(이름 없음)'); }
  function assignedIds() { return new Set(state.units.flatMap((u) => u.playerIds)); }
  function autoBuild(teamCount) {
    const kind = unitKind(); const ps = shuffle(activePlayers().map((p) => p.id));
    if (kind === 'single') state.units = ps.map((id) => ({ id: uid(), name: '', playerIds: [id] }));
    else if (kind === 'pair') { state.units = []; for (let i = 0; i + 1 < ps.length; i += 2) state.units.push({ id: uid(), name: '', playerIds: [ps[i], ps[i + 1]] }); if (ps.length % 2) state.units.push({ id: uid(), name: '', playerIds: [ps[ps.length - 1]] }); }
    else {
      // 합류 시각 → 급수 → 성별 순으로 정렬 후 지그재그(snake) 배정: 각 팀에 이른 합류자·급수가 고르게
      // 합류 구간(같은 from)별로 짝(2명: 강+약) 단위 배정 → 각 팀이 그 시간대에 복식 2명을 갖춰 코트를 최대한 사용.
      // 첫 구간은 무조건 짝 단위, 이후 구간은 팀 규모 차이가 1을 넘으면 짝을 갈라 작은 팀부터 채움. 팀 선택: 총원 적은 팀 → 구간 인원 적은 팀 → 평균 NTRP 낮은 팀
      const n = Math.max(2, teamCount || 2);
      state.units = Array.from({ length: n }, (_, i) => ({ id: uid(), name: `${i + 1}팀`, playerIds: [] }));
      const sum = Array(n).fill(0), cnt = Array(n).fill(0), fem = Array(n).fill(0);
      const avg = (i) => (cnt[i] ? sum[i] / cnt[i] : 0);
      const put = (t, p) => { state.units[t].playerIds.push(p.id); sum[t] += ntrpOf(p.id); cnt[t]++; if (p.gender === 'F') fem[t]++; };
      const blocks = {}; ps.map(playerById).forEach((p) => (blocks[p.from || ''] ??= []).push(p));
      const blockKeys = Object.keys(blocks).sort((a, b) => (toMin(a) ?? 0) - (toMin(b) ?? 0));
      const tagTeam = {}; // 묶음 태그 -> 배정된 팀
      const teamFor = (people, fallback) => { const tg = people.map((p) => p.tag).find((t) => t && tagTeam[t] != null); return tg ? tagTeam[tg] : fallback; };
      const mark = (t, people) => people.forEach((p) => { if (p.tag) tagTeam[p.tag] = t; });
      blockKeys.forEach((bk, bi) => {
        const list = shuffle(blocks[bk]).sort((a, b) => ntrpOf(b.id) - ntrpOf(a.id));
        const inBlock = Array(n).fill(0);
        let hasF = false;
        const order = () => [...Array(n).keys()].sort((x, y) => (hasF ? fem[x] - fem[y] : 0) || cnt[x] - cnt[y] || inBlock[x] - inBlock[y] || avg(x) - avg(y) || rng() - 0.5);
        // 같은팀 묶음: 같은 구간의 묶음 멤버끼리 먼저 짝 → 나머지는 강+약 짝
        const pairs = [];
        for (const tg of [...new Set(list.map((p) => p.tag).filter(Boolean))]) {
          const mem = list.filter((p) => p.tag === tg);
          while (mem.length >= 2) { const a = mem.shift(), b = mem.shift(); pairs.push([a, b]); list.splice(list.indexOf(a), 1); list.splice(list.indexOf(b), 1); }
        }
        // 여성은 남성과 짝지어(혼합 짝) 팀에 배정 → 여성 수가 팀마다 고르게 나뉘어 여복·혼복 편성이 가능
        const women = list.filter((p) => p.gender === 'F'), men = list.filter((p) => p.gender !== 'F');
        while (women.length && men.length) pairs.push([men.shift(), women.pop()]);
        const rest = [...men, ...women].sort((a, b) => ntrpOf(b.id) - ntrpOf(a.id));
        while (rest.length >= 2) pairs.push([rest.shift(), rest.pop()]); const single = rest[0];
        for (const [hi, lo] of pairs) {
          hasF = hi.gender === 'F' || lo.gender === 'F';
          const forced = teamFor([hi, lo], null);
          const t = forced ?? order()[0];
          const wouldMax = cnt[t] + 2, minOther = Math.min(...cnt.filter((_, i) => i !== t));
          if (forced != null || bi === 0 || wouldMax - minOther <= 1) { put(t, hi); put(t, lo); inBlock[t] += 2; mark(t, [hi, lo]); }
          else { // 짝을 가를 때는 여성부터 여성 수 적은 팀에, 남성은 그다음 팀에
            const [w, m] = hi.gender === 'F' ? [hi, lo] : [lo, hi];
            hasF = w.gender === 'F'; const t1 = order()[0]; put(t1, w); inBlock[t1]++; mark(t1, [w]);
            hasF = false; const t2 = order().find((x) => x !== t1) ?? t1; put(t2, m); inBlock[t2]++; mark(t2, [m]); }
        }
        if (single) { hasF = single.gender === 'F'; const t = teamFor([single], order()[0]); put(t, single); inBlock[t]++; mark(t, [single]); }
      });
    }
  }
  function renderUnits() {
    const kind = unitKind(); const lbl = unitLabel(); const view = $('#units-view');
    if (isRot()) {
      const ps = activePlayers();
      $('#units-title').textContent = '팀 구성';
      $('#units-hint').textContent = '';
      $('#units-tools').innerHTML = '';
      view.innerHTML = `<p class="hint">개인전은 팀 구성이 없습니다. 선수 탭의 참가 선수 ${ps.length}명이 매 경기 파트너·상대를 바꿔 가며 개인 순위로 경쟁합니다.</p>`;
      $('#gen-hint').textContent = ps.length < 4 ? '개인전은 4명 이상 필요합니다.' : `${ps.length}명, 코트 ${state.settings.courts}면, ${state.settings.startTime}~${state.settings.endTime || '제한 없음'} 로 라운드를 생성합니다.`;
      return;
    }
    $('#units-title').textContent = { team: '팀 구성', pair: '복식조 구성', single: '참가 선수 확정' }[kind] + ` (${lbl} ${state.units.length})`;
    $('#units-hint').textContent = {
      team: '참가 선수를 팀에 배정합니다. "균등 배정"은 합류 시각·NTRP·성별이 팀마다 고르게 섞이도록 나눕니다 (NTRP 는 관리자 로그인 시에만 반영). 이후 드롭다운으로 팀원을 옮길 수 있습니다.',
      pair: '참가 선수를 2명씩 복식조로 묶습니다. 랜덤으로 만든 뒤 개별 수정할 수 있습니다.',
      single: '참가 체크된 선수 전원이 참가 단위입니다. 필요하면 개별 제외할 수 있습니다.',
    }[kind];
    const tools = $('#units-tools');
    if (viewOnly) tools.innerHTML = '';
    else if (kind === 'team') tools.innerHTML = `<label class="inline">팀 수 <input id="inp-teamcount" type="number" min="2" value="${state.settings.teamCount || 2}" style="width:70px"></label>
      <button id="btn-auto" class="primary">균등 배정 (합류 시각·NTRP 고려)</button><button id="btn-add-unit">팀 추가</button>`;
    else if (kind === 'pair') tools.innerHTML = `<button id="btn-auto" class="primary">랜덤 복식조 구성</button><button id="btn-add-unit">복식조 추가</button>`;
    else tools.innerHTML = `<button id="btn-auto" class="primary">참가 선수 전원으로 구성</button>`;
    $('#inp-teamcount')?.addEventListener('change', (e) => { state.settings.teamCount = Math.max(2, +e.target.value || 2); save(); });
    $('#btn-auto')?.addEventListener('click', () => { if (state.units.length && !confirm('현재 구성을 지우고 다시 만들까요?')) return; if (kind === 'team') state.settings.teamCount = Math.max(2, +($('#inp-teamcount')?.value || 2)); autoBuild(state.settings.teamCount); commit(); });
    $('#btn-add-unit')?.addEventListener('click', () => { state.units.push({ id: uid(), name: kind === 'team' ? `${state.units.length + 1}팀` : '', playerIds: [] }); commit(); });

    const assigned = assignedIds(); const free = activePlayers().filter((p) => !assigned.has(p.id));
    const opt = (sel) => `<option value="">+ 선수 추가</option>${free.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}${adminKey && ntrp.get(p.id) ? ` (${esc(ntrp.get(p.id))})` : ''}</option>`).join('')}`;
    const pchip = (u, pid) => { const p = playerById(pid); return `<span class="chip">${esc(p?.name ?? '?')}${adminKey && ntrp.get(p.id) ? `<small> ${esc(ntrp.get(p.id))}</small>` : ''}${p?.from ? `<small> ${esc(p.from)}~</small>` : ''}${viewOnly ? '' : `<button class="x" data-rm="${esc(u.id)}:${esc(pid)}" title="빼기" aria-label="${esc(p?.name ?? '')} 빼기">×</button>`}</span>`; };
    const dis = viewOnly ? 'disabled' : '';
    view.innerHTML = `<div class="cards">${state.units.map((u, i) => `<div class="card">
        <div class="card-head">${kind === 'team' ? `<input class="unit-name" data-uid="${esc(u.id)}" value="${esc(u.name)}" placeholder="팀명" ${dis}>` : `<b>${i + 1}. ${esc(unitName(u))}</b>`}
          ${viewOnly ? '' : `<button class="small" data-del-unit="${esc(u.id)}">삭제</button>`}</div>
        <div class="chips">${u.playerIds.map((pid) => pchip(u, pid)).join('') || '<span class="tbd">선수 없음</span>'}</div>
        ${!viewOnly && (kind === 'team' || u.playerIds.length < (kind === 'pair' ? 2 : 1)) && free.length ? `<select class="add-player" data-uid="${esc(u.id)}">${opt()}</select>` : ''}
      </div>`).join('')}</div>
      ${free.length ? `<h3>미배정 참가 선수 (${free.length})</h3><div class="chips">${free.map((p) => `<span class="chip muted">${esc(p.name)}</span>`).join('')}</div>` : ''}`;
    const n = state.units.filter((u) => u.playerIds.length).length;
    const bad = kind === 'pair' ? state.units.filter((u) => u.playerIds.length !== 2).length : kind === 'team' ? state.units.filter((u) => !u.playerIds.length).length : 0;
    $('#gen-hint').textContent = n < 2 ? `${lbl} 2개 이상이 필요합니다.` : bad ? `구성이 완전하지 않은 ${lbl}이 ${bad}개 있습니다 (그대로 진행 가능).` : `${lbl} ${n}개로 일정표를 생성합니다.`;
  }
  $('#units-view').addEventListener('click', (e) => {
    const rm = e.target.closest('button[data-rm]'); const del = e.target.closest('button[data-del-unit]');
    if (rm) { const [uidv, pid] = rm.dataset.rm.split(':'); const u = unitById(uidv); u.playerIds = u.playerIds.filter((x) => x !== pid); commit(); }
    if (del) { state.units = state.units.filter((u) => u.id !== del.dataset.delUnit); commit(); }
  });
  $('#units-view').addEventListener('change', (e) => {
    const el = e.target;
    if (el.classList.contains('add-player') && el.value) { unitById(el.dataset.uid).playerIds.push(el.value); commit(); }
    if (el.classList.contains('unit-name')) { unitById(el.dataset.uid).name = el.value.trim(); save(); }
  });
  $('#btn-generate').addEventListener('click', () => {
    if (state.schedule && Object.keys(state.results).length && !confirm('입력된 결과와 현장 수정 내용이 모두 지워집니다. 일정표를 다시 생성할까요?')) return;
    try { if (isRot()) ensureRotationUnits(); state.schedule = isRot() ? generateRotation(state.settings) : state.settings.mode === 'team' ? generateTeam(state.settings, state.units.filter((u) => u.playerIds.length)) : generate(state.settings, state.units.filter((u) => u.playerIds.length)); state.results = {}; }
    catch (err) { alert(err.message); return; }
    save(); showTab('schedule');
  });

  /** 선수 변경 후 원클릭: 팀(또는 복식조) 재배정 + 일정 재생성 */
  function regenerateAll(mode) {
    const label = { rotation: '개인전', team: '팀전' }[mode] || '';
    const seedIn = $$('.inp-seed').map((el) => el.value.trim()).find((v) => v !== ''); // 생성 번호 지정 시 재현
    const seed = seedIn !== undefined && /^\d{1,6}$/.test(seedIn) ? +seedIn : newSeed();
    if (state.schedule && Object.keys(state.results).length && !confirm(`입력된 결과와 현장 수정 내용이 모두 지워집니다. ${label} 일정을 다시 생성할까요?`)) return;
    if (mode && mode !== state.settings.mode) { state.settings.mode = mode; state.units = []; }
    if (mode === 'team' && !state.settings.endTime) { alert('팀전은 종료 시각이 필요합니다 (대회 설정).'); return; }
    try {
      seedRng(seed);
      if (state.settings.mode === 'team') autoBuild(state.settings.teamCount || 2);
      else if (isRot()) ensureRotationUnits();
      else if (!state.units.length) autoBuild();
      state.schedule = isRot() ? generateRotation(state.settings, seed) : state.settings.mode === 'team' ? generateTeam(state.settings, state.units.filter((u) => u.playerIds.length), seed) : generate(state.settings, state.units.filter((u) => u.playerIds.length));
      state.results = {};
    } catch (err) { alert(err.message); return; }
    if (state.schedule?.notes?.length) alert('일정은 생성했지만 아래 특별 규칙은 지금 인원으로는 성립하지 않아 제외했습니다:\n- ' + state.schedule.notes.join('\n- '));
    $$('.inp-seed').forEach((el) => (el.value = '')); // 다음 생성은 다시 무작위
    save(); showTab('schedule');
  }
  $$('.btn-regen').forEach((b) => b.addEventListener('click', () => {
    const all = $$('.btn-regen'); const labels = all.map((x) => x.innerHTML); all.forEach((x) => { x.disabled = true; x.textContent = '생성 중…'; });
    setTimeout(() => { try { regenerateAll(b.dataset.mode); } finally { all.forEach((x, i) => { x.disabled = false; x.innerHTML = labels[i]; }); } }, 30);
  }));
  $$('.inp-minff').forEach((el) => el.addEventListener('change', () => { state.settings.minWomenDoubles = Math.max(0, parseInt(el.value, 10) || 0); save(); render(); }));

  // ================= 일정 생성 =================
  function roundRobin(ids) {
    const arr = [...ids]; if (arr.length % 2) arr.push(null);
    const n = arr.length, rounds = [];
    for (let r = 0; r < n - 1; r++) {
      const pairs = [];
      for (let i = 0; i < n / 2; i++) { const a = arr[i], b = arr[n - 1 - i]; if (a && b) pairs.push(r % 2 ? [b, a] : [a, b]); }
      rounds.push(pairs); arr.splice(1, 0, arr.pop());
    }
    return rounds;
  }
  function seedOrder(size) { let arr = [1]; while (arr.length < size) { const m = arr.length * 2; const next = []; for (const s of arr) next.push(s, m + 1 - s); arr = next; } return arr; }
  function nextPow2(n) { let p = 1; while (p < n) p *= 2; return p; }
  function roundName(size) { return size === 2 ? '결승' : size === 4 ? '준결승' : `${size}강`; }

  const gOf = (id) => (playerById(id)?.gender === 'F' ? 'F' : 'M');
  const pairType = (a, b) => [gOf(a), gOf(b)].sort().join(''); // 'FF' 여복 / 'FM' 혼복 / 'MM' 남복
  const TYPE_LABEL = { FF: '여복', FM: '혼복', MM: '남복' };
  const sidePl = (m, side) => (m[side + 'Players'] ? m[side + 'Players'] : sideIds(m, side).flatMap((id) => unitById(id)?.playerIds || [])).filter(Boolean); // 한쪽 조의 선수 id
  /** 특별 규칙 이름 목록 파싱: "홍길동, 김영희" / "홍길동-김영희" / "홍길동 김영희" */
  const parseNames = (str) => { const t = String(str || ''); const a = t.split(/[,/·]+/).map((x) => x.trim()).filter(Boolean); return a.length >= 2 ? a : t.split(/[\s\-]+/).map((x) => x.trim()).filter(Boolean); };
  const menDiffer = (a, b) => !!a && !!b && a !== b; // NTRP 미입력(0) 은 어느 쪽과도 짝이 됨
  /** 같은 조 금지 목록: "홍길동-김철수, 이영희/박민수" → [[id, id], …] (참가 선수에 없는 이름은 무시) */
  function avoidPairIds(str, ps = activePlayers()) {
    const out = []; for (const item of String(str || '').split(/[,;\n]+/)) { const names = item.split(/[\s\-/·]+/).map((x) => x.trim()).filter(Boolean); if (names.length !== 2) continue; const P = names.map((nm) => ps.find((p) => p.name === nm)); if (P[0] && P[1] && P[0] !== P[1]) out.push([P[0].id, P[1].id]); }
    return out;
  }
  /** 금지 조합이 파트너로 묶인 경기면 그 쌍 이름, 아니면 '' */
  function avoidedPartner(m, pairs = avoidPairIds(state.settings.avoidPairs)) {
    if (!pairs.length) return ''; for (const side of ['a', 'b']) { const ids = sidePl(m, side); if (ids.length !== 2) continue; for (const [x, y] of pairs) if (ids.includes(x) && ids.includes(y)) return `${playerById(x)?.name}·${playerById(y)?.name}`; }
    return '';
  }
  /** 정기 모임 혼복 원칙: 여자 급과 무관하게 양쪽 남자 급을 맞춘다 (위반이면 true). 미입력(0)은 와일드카드 */
  const fmMixBad = (w1, m1, w2, m2) => menDiffer(m1, m2);
  /** 혼복인데 양쪽 남자 NTRP 가 다르면 true (규칙 fmMenEqual, NTRP 를 모르면 항상 false) */
  function fmMenBad(m) {
    if (state.settings.fmMenEqual === false) return false; const A = sidePl(m, 'a'), B = sidePl(m, 'b'); if (A.length !== 2 || B.length !== 2) return false;
    const men = [...A, ...B].filter((id) => gOf(id) !== 'F'); return men.length === 2 && menDiffer(ntrpOf(men[0]), ntrpOf(men[1]));
  }
  /** 특별 규칙 충족 여부 (관리자 화면 표시용) */
  function specialStatus(ms) {
    const s = state.settings, out = []; const notes = state.schedule?.notes || [];
    for (const nt of notes) out.push(`⚠ ${esc(nt)}`);
    const names = parseNames(s.mustFace);
    if (names.length === 2 && !notes.some((nt) => nt.startsWith('혼복 필수 대진'))) { const P = names.map((nm) => activePlayers().find((p) => p.name === nm)?.id); const ok = P.every(Boolean) && ms.some((m) => { const A = sidePl(m, 'a'), B = sidePl(m, 'b'); if (A.length !== 2 || B.length !== 2) return false; const fm = [...A, ...B].filter((id) => gOf(id) === 'F').length === 2 && A.filter((id) => gOf(id) === 'F').length === 1; return fm && ((A.includes(P[0]) && B.includes(P[1])) || (A.includes(P[1]) && B.includes(P[0]))); }); out.push(`${ok ? '✓' : '✗'} 혼복 ${esc(names.join(' vs '))} 대진`); }
    const v = parseFloat(s.sameNtrpGame);
    if (Number.isFinite(v) && !notes.some((nt) => nt.startsWith(`NTRP ${v} 남복`))) {
      const relaxed = notes.some((nt) => nt.startsWith(`NTRP ${v} 남자가`)); // 상위 4명으로 완화된 경우
      const ok = ms.some((m) => { const ids = [...sidePl(m, 'a'), ...sidePl(m, 'b')]; if (ids.length !== 4 || !ids.every((id) => gOf(id) !== 'F' && ntrpOf(id))) return false; if (!relaxed) return ids.every((id) => ntrpOf(id) === v); const others = activePlayers().filter((p) => p.gender !== 'F' && ntrpOf(p.id) && !ids.includes(p.id)); const low = Math.min(...ids.map(ntrpOf)); return ids.every((id) => ntrpOf(id) <= v) && others.every((p) => ntrpOf(p.id) <= low); });
      out.push(`${ok ? '✓' : '✗'} NTRP ${v}${relaxed ? ' 상위 4명' : ''} 남복`);
    }
    if (s.fmMenEqual !== false) { const bad = ms.filter(fmMenBad).length; out.push(bad ? `✗ 혼복 남자 NTRP 불일치 ${bad}경기` : '✓ 혼복 남자 NTRP 일치'); }
    const fw = {}; for (const m of ms) { const wa = sidePl(m, 'a').filter((id) => gOf(id) === 'F'), wb = sidePl(m, 'b').filter((id) => gOf(id) === 'F'); if (wa.length === 1 && wb.length === 1) { const k = [wa[0], wb[0]].sort().join('|'); fw[k] = (fw[k] || 0) + 1; } }
    const dup = Object.entries(fw).filter(([, v]) => v > 1).map(([k, v]) => k.split('|').map((id) => playerById(id)?.name || '?').join(' vs ') + ` ${v}회`);
    if (Object.keys(fw).length) out.push(dup.length ? `✗ 혼복 여성 상대 중복: ${esc(dup.join(', '))}` : '✓ 혼복 여성 상대 중복 없음');
    const ap = avoidPairIds(s.avoidPairs); if (ap.length) { const bad = ms.map((m) => avoidedPartner(m, ap)).filter(Boolean); out.push(bad.length ? `✗ 금지 조합 편성: ${esc(bad.join(', '))}` : `✓ 금지 조합 없음 (${ap.map(([x, y]) => esc(playerById(x)?.name + '·' + playerById(y)?.name)).join(', ')})`); }
    return out;
  }
  /** 경기 종류 (양쪽 조가 모두 정해졌을 때). mismatch=true 면 규칙 위반 */
  function matchType(m) {
    const a = m.aPlayers, b = m.bPlayers; if (!a || !b || a.some((x) => !x) || b.some((x) => !x)) return null;
    const ta = pairType(a[0], a[1]), tb = pairType(b[0], b[1]);
    return { label: ta === tb ? TYPE_LABEL[ta] : `${TYPE_LABEL[ta]} vs ${TYPE_LABEL[tb]}`, mismatch: ta !== tb, code: ta === tb ? ta.toLowerCase() : '' };
  }
  const toMinCache = new Map(); const toMin = (t) => { if (!t) return null; let v = toMinCache.get(t); if (v === undefined) { const [h, m] = String(t).split(':').map(Number); v = h * 60 + m; toMinCache.set(t, v); } return v; }; // 생성기가 수백만 번 부르므로 문자열 파싱 결과를 캐시
  const slotStartMin = (s, i) => toMin(s.startTime || '09:00') + i * (s.matchMinutes + s.breakMinutes);
  function maxSlots(s) { const end = toMin(s.endTime); if (end == null) return Infinity; const start = toMin(s.startTime || '09:00'); return Math.max(0, Math.floor((end - start + s.breakMinutes) / (s.matchMinutes + s.breakMinutes))); }
  /** 시간대별 코트 수: settings.courtsByHour = { "18": 2, "20": 3 } 이면 그 시각(정시)의 값, 없으면 courts (정기 모임 전용, 대회는 courts 고정) */
  const courtsAtSlot = (s, slot) => { const cb = s.courtsByHour; if (cb && typeof cb === 'object') { const h = String(Math.floor(slotStartMin(s, slot) / 60)); const v = cb[h]; if (Number.isInteger(v) && v >= 0) return v; } return s.courts; };
  function playerAvailable(p, s, slot) {
    const t0 = slotStartMin(s, slot), t1 = t0 + s.matchMinutes;
    const from = toMin(p.from), until = toMin(p.until);
    return (from == null || from <= t0) && (until == null || until >= t1);
  }
  /** 팀전: 시간대마다 코트별로 팀 대 팀 복식 1경기. 대전 횟수 적은 팀끼리, 경기 수 적은 선수부터, 파트너 중복 최소 */
  function generateTeam(s, teams, seed = newSeed(), opts = null) { // opts (정기 모임식 대회): { fromSlot, fixed:[{ slot, court, aId, bId, aPlayers, bPlayers }], hist:{ 'a|b': 지난 대회 같은 조 무게 }, oppW: 같은 상대 1회당 비용 (기본 30), partW: 같은 짝 1회당 비용 (기본 40) }
    seedRng(seed);
    if (teams.length < 2) throw new Error('팀이 2개 이상 필요합니다.');
    const n = maxSlots(s); if (!isFinite(n)) throw new Error('팀전은 종료 시각이 필요합니다 (대회 설정).');
    if (n < 1) throw new Error('시작~종료 사이에 경기 시간이 없습니다.');
    const played = {}, lastPlayed = {}, partner = {}, opp = {}, meet = {}, fmCnt = {}, mmCnt = {}, playedSlots = {};
    const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a);
    teams.forEach((t) => t.playerIds.forEach((id) => { played[id] = 0; lastPlayed[id] = -1; fmCnt[id] = 0; mmCnt[id] = 0; playedSlots[id] = new Set(); }));
    let ffDone = 0; const minFF = s.minWomenDoubles || 0; const maxFF = Number.isInteger(s.maxWomenDoubles) ? s.maxWomenDoubles : null; const hp = opts?.hist || null;
    for (const m of opts?.fixed || []) { // 이미 시작한 시간대의 경기: 카운터에만 반영 (결과에는 넣지 않음)
      const A = m.aPlayers, B = m.bPlayers; if (!A || !B || A.length !== 2 || B.length !== 2 || ![...A, ...B].every((id) => id in played)) continue;
      meet[key(m.aId, m.bId)] = (meet[key(m.aId, m.bId)] || 0) + 1; [A, B].forEach(([x, y]) => { partner[key(x, y)] = (partner[key(x, y)] || 0) + 1; }); for (const u of A) for (const v of B) opp[key(u, v)] = (opp[key(u, v)] || 0) + 1;
      const tpm = pairType(A[0], A[1]); if (tpm === 'FF') ffDone++; [...A, ...B].forEach((id) => { played[id]++; lastPlayed[id] = Math.max(lastPlayed[id], m.slot); playedSlots[id].add(m.slot); if (tpm === 'FM') fmCnt[id]++; else if (tpm === 'MM') mmCnt[id]++; });
    }
    const matches = [];
    for (let slot = opts?.fromSlot | 0; slot < n; slot++) {
      const usedP = new Set(); const usedT = {};
      const availOf = (t) => t.playerIds.filter((id) => !usedP.has(id) && playerById(id) && playerAvailable(playerById(id), s, slot));
      for (let c = 1; c <= courtsAtSlot(s, slot); c++) {
        // 각 팀의 후보 조(경기 수 적은 선수 우선, 파트너 중복 벌점) → 남복/여복/혼복 종류가 같은 조합만 허용
        const restedLast = (id) => slot > 0 && lastPlayed[id] < slot - 1 && playerAvailable(playerById(id), s, slot - 1); // 직전 시간대 휴식 → 최우선
        const twoInRow = (id) => slot >= 2 && playedSlots[id].has(slot - 1) && playedSlots[id].has(slot - 2); // 3연속 방지
        const candPairs = (t) => {
          const cand = availOf(t).sort((a, b) => (restedLast(b) ? 1 : 0) - (restedLast(a) ? 1 : 0) || played[a] - played[b] || (twoInRow(a) ? 1 : 0) - (twoInRow(b) ? 1 : 0) || lastPlayed[a] - lastPlayed[b] || rng() - 0.5).slice(0, 8);
          const out = [];
          for (let i = 0; i < cand.length; i++) for (let j = i + 1; j < cand.length; j++)
          {
            const tp = pairType(cand[i], cand[j]);
            // 남복·혼복 골고루: 이 종류를 이미 많이 한 남성이면 벌점, 적게 했으면 가점
            const mix = [cand[i], cand[j]].filter((id) => gOf(id) === 'M').reduce((c, id) => c + (tp === 'FM' ? fmCnt[id] - mmCnt[id] : tp === 'MM' ? mmCnt[id] - fmCnt[id] : 0), 0) * 4;
            out.push({ p: [cand[i], cand[j]], type: tp, cost: (played[cand[i]] + played[cand[j]]) * 5 + (partner[key(cand[i], cand[j])] || 0) * (opts?.partW || 40) + (hp ? (hp[key(cand[i], cand[j])] || 0) * 60 : 0) + (opts?.adj && opts.adj.has(key(cand[i], cand[j])) ? opts.adjP || 0 : 0) + (opts?.noise ? opts.noise(key(cand[i], cand[j])) : 0) + mix + (twoInRow(cand[i]) ? 10 : 0) + (twoInRow(cand[j]) ? 10 : 0) - (restedLast(cand[i]) ? 40 : 0) - (restedLast(cand[j]) ? 40 : 0) }); // hp: 지난 대회에서 같은 조였던 짝은 피한다
          }
          return out;
        };
        let best = null, bestCost = Infinity;
        for (let i = 0; i < teams.length; i++) for (let j = i + 1; j < teams.length; j++) {
          const A = teams[i], B = teams[j];
          const pa = candPairs(A), pb = candPairs(B); if (!pa.length || !pb.length) continue;
          const teamCost = ((meet[key(A.id, B.id)] || 0) * 10 + (usedT[A.id] || 0) * 4 + (usedT[B.id] || 0) * 4) * 10;
          for (const x of pa) for (const y of pb) {
            if (x.type !== y.type) continue;
            const balCost = Math.abs(ntrpOf(x.p[0]) + ntrpOf(x.p[1]) - ntrpOf(y.p[0]) - ntrpOf(y.p[1])) * 25; // NTRP 균형(기본)
            let oppCost = 0; for (const u of x.p) for (const v of y.p) oppCost += (opts?.oppW || 30) * (opp[key(u, v)] || 0) + (opts?.adj && opts.adj.has(key(u, v)) ? opts.adjO || 0 : 0); // 같은 상대 반복 회피 (대회는 opts.oppW 로 더 무겁게) + 편성 보정(opts.adj)
            const cost = teamCost + x.cost + y.cost + balCost + oppCost + rng() - (x.type === 'FF' && ffDone < minFF ? 500 : 0) + (x.type === 'FF' && maxFF != null && ffDone >= maxFF ? 500 : 0); // 여복 부족하면 여복 우선, 여복 경기 수를 채웠으면 여복은 다른 방법이 없을 때만
            if (cost < bestCost) { bestCost = cost; best = [A, B, x.p, y.p]; }
          }
        }
        if (!best) break;
        const [A, B, pa, pb] = best;
        matches.push({ id: uid(), phase: 'rr', group: 0, round: slot, slot, court: c, aId: A.id, bId: B.id, aPlayers: pa, bPlayers: pb });
        meet[key(A.id, B.id)] = (meet[key(A.id, B.id)] || 0) + 1; usedT[A.id] = (usedT[A.id] || 0) + 1; usedT[B.id] = (usedT[B.id] || 0) + 1;
        [pa, pb].forEach(([x, y]) => { partner[key(x, y)] = (partner[key(x, y)] || 0) + 1; });
        for (const u of pa) for (const v of pb) opp[key(u, v)] = (opp[key(u, v)] || 0) + 1;
        const tpm = pairType(pa[0], pa[1]); if (tpm === 'FF') ffDone++;
        [...pa, ...pb].forEach((id) => { usedP.add(id); played[id]++; lastPlayed[id] = slot; playedSlots[id].add(slot); if (tpm === 'FM') fmCnt[id]++; else if (tpm === 'MM') mmCnt[id]++; });
      }
    }
    if (!matches.length) throw new Error('배정 가능한 경기가 없습니다. 각 팀에 같은 시각 참석 가능 선수가 2명 이상이고, 남복·여복·혼복 중 맞출 수 있는 조합이 있는지 확인하세요.');
    return { groups: [teams.map((t) => t.id)], advance: 0, matches, qualifiers: 0, extraSlots: 0, unitIds: teams.map((t) => t.id), seed };
  }
  /** 경기 종류 제한(정기 모임 생성): 여 t 명을 k 코트에 담는 구성 { ff 여복, fm 혼복, mix1 잡복(여 1), mix3 잡복(여 3), mm 남복 }. 허용된 종류로 못 담으면 null. 남은 자리는 남자 (4k−t 명). wantFF 면 여복 1면을 먼저 생각한다 */
  function typePlan(t, k, ty, wantFF) {
    let best = null, bc = Infinity; if (t < 0 || t > 4 * k) return null;
    for (let ff = 0; ff <= (ty.FF ? Math.min(k, Math.floor(t / 4)) : 0); ff++) for (let mix3 = 0; mix3 <= (ty.MIX ? Math.min(k - ff, Math.floor((t - 4 * ff) / 3)) : 0); mix3++) for (let fm = 0; fm <= (ty.FM ? Math.min(k - ff - mix3, Math.floor((t - 4 * ff - 3 * mix3) / 2)) : 0); fm++) {
      const mix1 = t - 4 * ff - 3 * mix3 - 2 * fm; const mm = k - ff - mix3 - fm - mix1; if (mm < 0 || (mix1 && !ty.MIX) || (mm && !ty.MM)) continue;
      const c = mix3 * 100 + (ty.FM ? mix1 * 10 : 0) + (wantFF ? (ff ? 0 : 50) : ff * 20); if (c < bc) { bc = c; best = { ff, fm, mix1, mix3, mm }; } } // 여 3·남 1 은 다른 방법이 없을 때만, 혼복이 허용되면 잡복보다 혼복, 여복은 원할 때만
    return best;
  }
  /** 여 w·남 m 명이 있을 때 허용된 종류로 세울 수 있는 코트 수 (courts 이하). ty 가 없으면 사람 수로만 */
  function typeCap(w, m, courts, ty) {
    let k = Math.min(courts, Math.floor((w + m) / 4)); if (!ty) return k;
    for (; k >= 1; k--) for (let t = Math.max(0, 4 * k - m); t <= Math.min(w, 4 * k); t++) if (typePlan(t, k, ty)) return k;
    return 0;
  }
  /** 경기 종류를 뺐을 때, 여 w·남 m 명이 있는 시간대에 그 성별이 앉을 코트가 있는가 (없으면 그 시간대는 그 사람의 경기 수 공정에서 뺀다) */
  const typeSeat = (female, w, m, ty) => { if (!ty) return true; if (female ? ty.FF && w >= 4 : ty.MM && m >= 4) return true; if (ty.FM && w >= 2 && m >= 2) return true; return !!ty.MIX && ((w >= 1 && m >= 3) || (w >= 3 && m >= 1)); };
  /** 복식 로테이션: 슬롯마다 가용 선수 중 경기 수 적은 순으로 코트×4 명 선발, 파트너·상대 중복 최소 조합 */
  /** 여러 번 생성해 [상대·파트너 중복 → 연속 휴식 → 경기 수 편차 → NTRP 불균형] 이 가장 적은 판을 고른다 */
  function generateRotation(s, seed = newSeed()) {
    let best = null, bestScore = Infinity, lastErr = null; const pool = [];
    for (let k = 0; k < 60; k++) {
      const sd = (seed + k * 7919) % 1000000;
      try {
        const sch = generateRotationOnce(s, sd);
        const sc = scheduleScore(sch);
        if (GEN_HOOK) pool.push({ sch, sc });
        if (sc < bestScore) { bestScore = sc; best = sch; }
        if (sc === 0) break;
      } catch (e) { lastErr = e; }
    }
    if (!best) throw lastErr || new Error('배정 가능한 경기가 없습니다.');
    if (GEN_HOOK) { // 정기 모임: 상위 12개 판을 각각 교체 탐색으로 보정(시간대별 탐욕 선발이 놓친 판 — 예: 연속 휴식 1회 대신 전원 같은 경기 수)한 뒤 가장 좋은 판
      pool.sort((a, b) => a.sc - b.sc);
      for (const c of pool.slice(0, 12)) { repairSchedule(c.sch, s); c.sc = scheduleScore(c.sch); }
      pool.sort((a, b) => a.sc - b.sc);
      const top = pool.slice(0, 3); for (const c of top) { balanceSchedule(c.sch, s); c.base = scheduleScore(c.sch); c.sc = c.base + balancePenalty(c.sch); } // 마지막 균형 조정: 다 짠 판에서 같은 시간대 안의 자리만 바꿔 양 팀 레벨 합을 맞춘다 (누가 언제 뛰는지는 그대로)
      const minBase = Math.min(...top.map((c) => c.base)); best = top.filter((c) => c.base - minBase < 300).sort((a, b) => a.sc - b.sc)[0].sch; // 균형은 같은 급의 판 사이에서만 가른다 — 상위 남복(1500, 이력이 있으면 4000)·게스트 우선·연속 휴식(300, 이력이 있으면 1300) 같은 윗순위 항목을 균형 때문에 내주지 않는다
    }
    best.seed = seed; // 재현용: 이 번호로 다시 생성하면 같은 판
    return best;
  }
  /** 다시 섞기(대회)의 무작위: 짝(a|b)마다 씨드에서 정해지는 0~w 의 가산점. 씨드가 탐색 순서만 바꾸면 여러 번 섞어도 같은 최적판으로 모이므로, 점수 자체를 씨드마다 조금 다르게 해 다른 판이 뽑히게 한다 (같은 씨드면 어느 기기에서나 같은 값) */
  const pairNoise = (k, w) => { const N = GEN_HOOK && GEN_HOOK.noise; if (!N) return 0; let v = N.map[k]; if (v === undefined) v = N.map[k] = (fnv1a(N.seed + '|' + k) % 1000) / 1000; return v * (w === undefined ? N.w : w); };
  const histUp = () => (GEN_HOOK && GEN_HOOK.hist && GEN_HOOK.hist.sessions > 0 ? WK_HIST_UP : 0); // 이력이 있으면 WK_HIST_UP, 없으면 0
  /** 양 팀 레벨 합(여성은 −0.5 보정된 값) 차이가 큰 경기의 벌점 — 마지막 균형 조정의 목표. 혼복(양쪽 여 1)은 '남자 급 맞추기' 원칙이 먼저라 제외 */
  function balancePenalty(sch) {
    let p = 0; for (const m of sch.matches) { const A = (m.aIds || []).map((x) => x.replace(/^p:/, '')), B = (m.bIds || []).map((x) => x.replace(/^p:/, '')); if (A.length !== 2 || B.length !== 2) continue;
      const wa = A.filter((x) => gOf(x) === 'F').length, wb = B.filter((x) => gOf(x) === 'F').length; const fm = wa === 1 && wb === 1; // 혼복은 남녀 짝 규칙이 따로 있어 가볍게
      if (GEN_HOOK && GEN_HOOK.ffLoose && wa === 2 && wb === 2) continue; // 대회의 여복은 레벨 차이를 보지 않는다
      const d = Math.abs(A.reduce((a, x) => a + ntrpOf(x), 0) - B.reduce((a, x) => a + ntrpOf(x), 0)); if (d >= 1.5) p += fm ? 1200 : 4000; else if (d >= 1) p += fm ? 400 : histUp() ? 300 : 1500; else if (d >= 0.5) p += fm ? 0 : histUp() ? 60 : 150; } // 1.0 이상 차이는 막되, 지난 모임이 있으면 1.0 이상(1500→300)과 0.5 차이(150→60)를 최근 조합 피하기에 양보한다 (1.5 이상은 그대로)
    return p;
  }
  /** 마지막 균형 조정(정기 모임): 누가 어느 시간대에 뛰는지는 그대로 두고, 같은 시간대 안에서 같은 성별 두 사람의 자리를 바꿔 본다 (같은 코트 = 조 변경, 다른 코트 = 맞교환). 판 점수 + 균형 벌점이 가장 많이 줄어드는 교환을 반복 채택. 이미 시작한 시간대는 손대지 않는다 */
  function balanceSchedule(sch, s) {
    const from = GEN_HOOK ? GEN_HOOK.fromSlot | 0 : 0; const J = () => scheduleScore(sch) + balancePenalty(sch); let base = J();
    const slots = [...new Set(sch.matches.map((m) => m.slot))].filter((sl) => sl >= from).sort((a, b) => a - b);
    for (let round = 0; round < 3; round++) { let any = false;
      for (const sl of slots) { const seats = []; for (const m of sch.matches) if (m.slot === sl) for (const side of ['aIds', 'bIds']) for (let i = 0; i < 2; i++) seats.push({ m, side, i });
        for (let guard = 0; guard < 12; guard++) { let bestGain = 1e-9, pick = null; const protect = new Set(topMenGames(sch) || []); // 상위 남복 경기: 같은 코트 안의 조 변경만 허용, 다른 코트와 사람을 바꾸지 않는다 (상위 남복 > NTRP 균형)
          for (let x = 0; x < seats.length; x++) for (let y = x + 1; y < seats.length; y++) { const a = seats[x], b = seats[y]; if (a.m === b.m && a.side === b.side) continue; if (a.m !== b.m && (protect.has(a.m.id) || protect.has(b.m.id))) continue; const pa = a.m[a.side][a.i], pb = b.m[b.side][b.i]; if (gOf(pa.slice(2)) !== gOf(pb.slice(2))) continue; // 성별이 같아야 코트 종류 유지
            a.m[a.side][a.i] = pb; b.m[b.side][b.i] = pa; const sc = J(); a.m[a.side][a.i] = pa; b.m[b.side][b.i] = pb; if (base - sc > bestGain) { bestGain = base - sc; pick = { a, b, sc }; } }
          if (!pick) break; const { a, b, sc } = pick; const pa = a.m[a.side][a.i]; a.m[a.side][a.i] = b.m[b.side][b.i]; b.m[b.side][b.i] = pa; base = sc; any = true; }
      }
      if (!any) break; }
  }
  /** 생성 뒤 보정(정기 모임): 각 시간대에서 쉬는 사람 ↔ 같은 성별의 뛰는 사람을 바꿔 보고 전체 점수(scheduleScore: 경기 수·규칙·중복·휴식)가 좋아지면 채택. 이미 시작한 시간대(fromSlot 이전)는 손대지 않는다 */
  /** 정기 모임 상위 남복: 남자 4명이 모두 상위 4번째 레벨(th) 이상이고 th 보다 높은 남자는 전원 포함된 남복 경기의 id 목록 (규칙이 성립하지 않으면 null) */
  function topMenGames(sch) {
    if (!GEN_HOOK || !Number.isFinite(parseFloat(state.settings.sameNtrpGame))) return null;
    const st = state.settings; const men = activePlayers().filter((p) => p.gender !== 'F').map((p) => ({ id: p.id, lv: ntrpOf(p.id), p })).sort((a, b) => b.lv - a.lv); if (men.length < 4) return null;
    const th = men[3].lv; const lvOf = {}; men.forEach((m) => { lvOf[m.id] = m.lv; }); const nS = maxSlots(st);
    let feasible = false; if (isFinite(nS)) for (let sl = 0; sl < nS && !feasible; sl++) if (courtsAtSlot(st, sl) >= 1 && men.filter((m) => m.lv >= th && playerAvailable(m.p, st, sl)).length >= 4) feasible = true; // 어떤 시간대에 th 이상 남자 4명이 함께 있어야 성립
    if (!feasible) return null;
    return sch.matches.filter((m) => { const all = [...(m.aIds || []), ...(m.bIds || [])].map((x) => (x.startsWith('p:') ? x.slice(2) : x)); if (all.length !== 4 || !all.every((x) => lvOf[x] != null && lvOf[x] >= th)) return false; const lo = Math.min(...all.map((x) => lvOf[x])); return men.every((q) => q.lv <= lo || all.includes(q.id) || !playerAvailable(q.p, st, m.slot)); }).map((m) => m.id); // 그 시간대에 있는 더 높은 남자는 전원 포함 = 그 시간대의 최상위 4명
  }
  let SCORE_LIGHT = false; // 고치기 단계에서는 '종류 골고루'(typeVar)를 점수에서 뺀다 — 작은 개선을 끝없이 찾아 반복 상한까지 도는 것을 막는다 (종류는 초기 배치·최종 후보 선택·균형 조정에서 반영)
  function repairSchedule(sch, s) { SCORE_LIGHT = true; try { repairScheduleInner(sch, s, 40); } finally { SCORE_LIGHT = false; } repairScheduleInner(sch, s, 12); } // 1차: 규칙·반복 (종류 항 없이, 반복 예산이 자잘한 종류 개선에 쓰이지 않게) → 2차: 종류 골고루까지 포함해 짧게
  function repairScheduleInner(sch, s, maxIter) {
    const ps = activePlayers(); const n = maxSlots(s); if (!isFinite(n)) return;
    const from = GEN_HOOK ? GEN_HOOK.fromSlot | 0 : 0;
    let base = scheduleScore(sch), improved = true, guard = 0; let protect = new Set(); // 상위 남복 경기 자리 (1차 탐색에서 보호)
    const gender = (id) => gOf(id.slice(2));
    const slotOf = (m) => m.slot; const seatsOf = (slot) => { const out = []; for (const m of sch.matches) if (m.slot === slot) for (const side of ['aIds', 'bIds']) for (let i = 0; i < 2; i++) out.push({ m, side, i }); return out; };
    const restingAt = (slot) => { const playing = new Set(sch.matches.filter((m) => m.slot === slot).flatMap((m) => [...m.aIds, ...m.bIds])); return ps.filter((p) => playerAvailable(p, s, slot) && !playing.has('p:' + p.id)).map((p) => 'p:' + p.id); };
    const okCourtOf = (m) => { const wa = m.aIds.filter((x) => gOf(x.slice(2)) === 'F').length, wb = m.bIds.filter((x) => gOf(x.slice(2)) === 'F').length; return Math.abs(wa - wb) <= 1; }; // 남복·여복·혼복·잡복(여 1 또는 여 3) — 여자 둘 vs 남자 둘만 불가
    const tryTwo = () => { // 2단계 교체: lo(경기 적음)가 쉬는 시간대 A 에서 X 대신 들어가고, X 는 hi(경기 많음)가 뛰는 시간대 B 에 hi 대신 들어간다
      const games = {}; for (const m of sch.matches) for (const x of [...m.aIds, ...m.bIds]) games[x] = (games[x] || 0) + 1;
      const all = ps.map((p) => 'p:' + p.id); const g = (id) => games[id] || 0; const maxG = Math.max(...all.map(g));
      const guest = new Set(ps.filter((p) => p.guest).map((p) => 'p:' + p.id));
      const late = new Set(); for (const p of ps) { let f = -1; for (let i = 0; i < n; i++) if (playerAvailable(p, s, i)) { f = i; break; } if (f >= from && restingAt(f).includes('p:' + p.id) && sch.matches.some((m) => m.slot === f)) late.add('p:' + p.id); } /* late = 도착한 첫 시간대에 쉬는 사람 */ const yset = new Set(ps.filter((p) => p.yield).map((p) => 'p:' + p.id)); const ny = all.filter((id) => !guest.has(id) && !yset.has(id)); const maxM = Math.max(0, ...ny.map(g)); const minNy = ny.length ? Math.min(...ny.map(g)) : 0; /* 양보 제외 회원 최다·최소 */ const maxNG = Math.max(maxM, ...[...guest].map(g)); const los = all.filter((id) => (guest.has(id) ? g(id) < maxG : !yset.has(id) && g(id) <= maxNG - 2) || late.has(id)), his = all.filter((id) => (guest.has(id) ? g(id) >= minNy + 2 : yset.has(id) ? g(id) >= minNy && g(id) >= 1 : g(id) === maxM)); if (!los.length || (!his.length && !late.size)) return false;
      for (const lo of los) for (let A = from; A < n; A++) { if (!restingAt(A).includes(lo)) continue;
        for (const sa of seatsOf(A)) { if (protect.has(sa.m.id)) continue; const X = sa.m[sa.side][sa.i]; const crossA = gender(X) !== gender(lo); if (crossA && !late.has(lo)) continue; /* 성별이 다른 자리는 도착 직후 쉬는 사람을 옮길 때만 (코트 종류가 유효하게 남아야 함) */
          for (let B = from; B < n; B++) { if (B === A || !restingAt(B).includes(X)) continue;
            for (const sb of seatsOf(B)) { if (protect.has(sb.m.id)) continue; const hi = sb.m[sb.side][sb.i]; const crossB = gender(hi) !== gender(X); if (!(his.includes(hi) || (hi === lo && late.has(lo))) || (crossB && !late.has(lo))) continue;
              sa.m[sa.side][sa.i] = lo; sb.m[sb.side][sb.i] = X; let ok = true; const undo = [];
              for (const [m, cross] of [[sa.m, crossA], [sb.m, crossB]]) { if (!cross || okCourtOf(m)) continue; let fixed = false; for (const j of [0, 1]) { const t = m.aIds[1]; m.aIds[1] = m.bIds[j]; m.bIds[j] = t; if (okCourtOf(m)) { fixed = true; undo.push([m, j]); break; } m.bIds[j] = m.aIds[1]; m.aIds[1] = t; } if (!fixed) { ok = false; break; } } /* 여여 vs 남남이 되면 짝을 다시 맞춰 본다 */
              const sc = ok ? scheduleScore(sch) : Infinity;
              if (sc < base - 1e-9) { base = sc; return true; }
              for (const [m, j] of undo.reverse()) { const t = m.aIds[1]; m.aIds[1] = m.bIds[j]; m.bIds[j] = t; }
              sa.m[sa.side][sa.i] = X; sb.m[sb.side][sb.i] = hi;
            } } } }
      return false;
    };
    let prot = true; // 1차: 상위 남복 경기 보호, 개선이 없으면 2차: 보호 없이
    while (improved && guard++ < maxIter) {
      improved = false; protect = prot ? new Set(topMenGames(sch) || []) : new Set();
      if (tryTwo()) { improved = true; prot = true; continue; }
      for (let slot = from; slot < n && !improved; slot++) {
        const allMs = sch.matches.filter((m) => m.slot === slot); const ms = allMs.filter((m) => !protect.has(m.id)); if (!ms.length) continue;
        const playing = new Set(allMs.flatMap((m) => [...m.aIds, ...m.bIds])); // 보호 중인 경기의 선수도 출전 중 (쉬는 사람으로 세면 같은 시간대 중복이 생긴다)
        const resting = ps.filter((p) => playerAvailable(p, s, slot) && !playing.has('p:' + p.id));
        const okCourt = (m) => { const wa = m.aIds.filter((x) => gOf(x.slice(2)) === 'F').length, wb = m.bIds.filter((x) => gOf(x.slice(2)) === 'F').length; return Math.abs(wa - wb) <= 1; }; // 남복·여복·혼복·잡복(여 1 또는 여 3) — 여자 둘 vs 남자 둘만 불가
        for (const r of resting) {
          const rid = 'p:' + r.id; const rG = r.gender === 'F' ? 'F' : 'M';
          seat: for (const cross of (GEN_HOOK ? [false, true] : [false])) for (const m of ms) { // 1차: 같은 성별 자리(코트 종류 유지)를 그 시간대 전체에서 먼저, 개선이 없을 때만 2차: 성별이 다른 자리 (정기 모임만)
            for (const side of ['aIds', 'bIds']) for (let i = 0; i < 2; i++) {
              const q = m[side][i]; if ((gOf(q.slice(2)) !== rG) !== cross) continue; // 대회: 성별이 같아야 종류 유지. 정기 모임 2차: 코트가 유효한 종류로 남으면 성별이 달라도 교체 (남복↔잡복↔혼복)
              m[side][i] = rid; let sw = null; if (!okCourt(m)) { for (const j of [0, 1]) { const t = m.aIds[1]; m.aIds[1] = m.bIds[j]; m.bIds[j] = t; if (okCourt(m)) { sw = j; break; } m.bIds[j] = m.aIds[1]; m.aIds[1] = t; } if (sw == null) { m[side][i] = q; continue; } } /* 성별이 다른 사람으로 바꿔 여여 vs 남남이 되면 짝을 다시 맞춘다 */
              const sc = scheduleScore(sch);
              if (sc < base - 1e-9) { base = sc; improved = true; break seat; }
              if (sw != null) { const t = m.aIds[1]; m.aIds[1] = m.bIds[sw]; m.bIds[sw] = t; } /* 채택 안 하면 짝 바꾼 것도 되돌림 */ // 한 자리만 바꾸고 다시 계산 (안쪽 for 만 빠져나오면 같은 사람이 같은 경기 두 자리에 들어간다)
              m[side][i] = q;
            }
          }
          if (improved) break;
        }
      }
      if (!improved && prot && protect.size) { prot = false; improved = true; } // 보호를 풀고 한 번 더
      else if (improved) prot = true;
    }
  }
  function scheduleScore(sch) {
    const k2 = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const pc = {}, oc = {}, games = {}; const tcnt = {}; let tgF = 0, tgM = 0, mixCourts = 0; // tcnt: 사람별 코트 종류 횟수, tgF/tgM: 그 성별이 이 판에서 하는 종류(비트), mixCourts: 잡복 코트 수
    const ids = (side) => side.map((x) => (x.startsWith('p:') ? x.slice(2) : x));
    const womenAt = {}; const fewWomen = (sl) => { if (!GEN_HOOK) return false; if (womenAt[sl] == null) womenAt[sl] = activePlayers().filter((p) => p.gender === 'F' && playerAvailable(p, state.settings, sl)).length; return womenAt[sl] <= 2; }; // 그 시간대 여성이 2명 이하면 두 여성이 혼복에서 마주치는 건 피할 수 없다 → 반복으로 안 센다 (안 그러면 잡복으로 갈라놓는다)
    for (const m of sch.matches) {
      const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]);
      if (A.length === 2) pc[k2(A[0], A[1])] = (pc[k2(A[0], A[1])] || 0) + 1; if (B.length === 2) pc[k2(B[0], B[1])] = (pc[k2(B[0], B[1])] || 0) + 1;
      for (const x of A) for (const y of B) { if (gOf(x) === 'F' && gOf(y) === 'F' && fewWomen(m.slot)) continue; oc[k2(x, y)] = (oc[k2(x, y)] || 0) + 1; }
      for (const x of [...A, ...B]) games[x] = (games[x] || 0) + 1;
      if (GEN_HOOK && A.length === 2 && B.length === 2) { const fa = (gOf(A[0]) === 'F') + (gOf(A[1]) === 'F'), fb = (gOf(B[0]) === 'F') + (gOf(B[1]) === 'F'); const ct = fa !== fb || fa === 1 ? 1 : fa === 2 ? 0 : 2; /* 0 여복 1 혼복·잡복(남녀 섞임) 2 남복 — 종류 골고루에서 잡복은 혼복과 같은 묶음 */ if (fa !== fb) mixCourts++; for (const x of [...A, ...B]) { const r = tcnt[x] || (tcnt[x] = [0, 0, 0]); r[ct]++; if (gOf(x) === 'F') tgF |= 1 << ct; else tgM |= 1 << ct; } }
    }
    const rep = (o) => Object.values(o).reduce((a, v) => a + Math.max(0, v - 1), 0);
    let histCost = 0; const HUP = histUp(); const HH = HUP ? GEN_HOOK.hist : null; if (HH) { const topSet = new Set(topMenGames(sch) || []); for (const m of sch.matches) { const A = ids(m.aIds), B = ids(m.bIds); if (A.length === 2 && B.length === 2) { const c = (SCORE_LIGHT ? histRecent : histCourt)(HH, k2, A[0], A[1], B[0], B[1]); histCost += topSet.has(m.id) ? Math.min(c, 2000) : c; } } } // 상위 남복은 매 모임 같은 네 명이라 최근 조합이 겹칠 수밖에 없다: 짝을 고르는 데만 쓰도록 2000 까지만 세어, 그 경기를 없애는 쪽(4000)이 이득이 되지 않게 한다 // 과거 대진: 지난 모임에서 같은 팀·상대였던 쌍을 또 묶는 값 (가까운 모임일수록 큼). 고치기 1단계에서는 최근 두 모임 항(histRecent)만 세고, 오래된 이력(코트당 1600 까지)은 종류 항처럼 뺀다 (자잘한 개선에 반복 예산을 쓰지 않게)
    const rep3 = Object.values(oc).filter((v) => v >= 3).length + Object.values(pc).filter((v) => v >= 3).length; // 같은 상대·같은 팀 3회 이상 조합 수 — 조정이 필요한 수준 (2회는 여성 구성상 불가피할 수 있음)
    const fmW = {}; for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); const wa = A.filter((x) => gOf(x) === 'F'), wb = B.filter((x) => gOf(x) === 'F'); if (wa.length === 1 && wb.length === 1 && !fewWomen(m.slot)) fmW[k2(wa[0], wb[0])] = (fmW[k2(wa[0], wb[0])] || 0) + 1; }
    const fmWomenRep = rep(fmW); // 혼복에서 같은 여성 상대와 다시 붙은 횟수 (골고루 원칙)
    let prevSame = 0; if (GEN_HOOK && GEN_HOOK.prevP && GEN_HOOK.prevW) for (const k of Object.keys(pc)) if (GEN_HOOK.prevP.has(k)) prevSame += pc[k]; // 다시 섞기(대회): 지금 판과 같은 짝 수
    let noiseSum = 0; if (GEN_HOOK && GEN_HOOK.noise) for (const k of Object.keys(pc)) noiseSum += pairNoise(k) * pc[k]; // 다시 섞기(대회): 씨드별 무작위 가산점
    let fmMenGap = 0; if (GEN_HOOK && GEN_HOOK.fmMenW) for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); if (A.length !== 2 || B.length !== 2) continue; const ma = A.filter((x) => gOf(x) !== 'F'), mb = B.filter((x) => gOf(x) !== 'F'); if (ma.length === 1 && mb.length === 1) fmMenGap += Math.abs(ntrpOf(ma[0]) - ntrpOf(mb[0])); } // 대회: 혼복에서 마주 서는 두 남자의 레벨 차이 합
    let adjN = 0, adjM = 0; if (GEN_HOOK && GEN_HOOK.adj) { for (const k of Object.keys(pc)) if (GEN_HOOK.adj.has(k)) adjN += pc[k]; for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); for (const x of A) for (const y of B) if (GEN_HOOK.adj.has(k2(x, y))) adjM++; } } // 편성 보정: 해당 쌍이 같은 조로 묶인 횟수(adjN)·상대로 만난 횟수(adjM)
    let prevMSame = 0; if (GEN_HOOK && (GEN_HOOK.prevM || (GEN_HOOK.noise && GEN_HOOK.noise.mw))) for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); if (A.length !== 2 || B.length !== 2) continue; const ka = k2(A[0], A[1]), kb = k2(B[0], B[1]); const mk = m.slot + ':' + (ka < kb ? ka + '/' + kb : kb + '/' + ka); if (GEN_HOOK.prevM && GEN_HOOK.prevM.has(mk)) prevMSame++; if (GEN_HOOK.noise && GEN_HOOK.noise.mw) noiseSum += pairNoise(mk, GEN_HOOK.noise.mw); } // 다시 섞기(대회): 짝 구성이 사실상 하나로 정해지는 작은 명단은 짝 단위 항으로는 판이 갈리지 않는다 → 같은 시간대의 같은 경기(네 사람·편)를 따로 세고, 경기마다 씨드별 가산점도 준다
    let oppX = 0, partX = 0; if (GEN_HOOK && (GEN_HOOK.oppW || GEN_HOOK.partW)) { for (const [k, v] of Object.entries(oc)) { if (v < 2) continue; const [x, y] = k.split('|'); if (!(gOf(x) === 'F' && gOf(y) === 'F')) oppX += v - 1; } partX = rep(pc); } // 대회: 같은 상대(여자끼리 제외)·같은 짝을 다시 만난 횟수
    const apairs = avoidPairIds(state.settings.avoidPairs); const avoided = apairs.length ? sch.matches.filter((m) => avoidedPartner(m, apairs)).length : 0; // 같은 조 금지 위반
    const st = state.settings, nSl = maxSlots(st); let cap = 0; if (isFinite(nSl)) for (let sl = 0; sl < nSl; sl++) cap += hookCap(activePlayers().filter((p) => playerAvailable(p, st, sl)), courtsAtSlot(st, sl)); // 코트 수 상한 (시도 간 상수) → 경기 수가 적은 판은 크게 불리
    const missing = Math.max(0, cap - sch.matches.length);
    const ffCnt = sch.matches.filter((m) => [...ids(m.aIds || [m.aId]), ...ids(m.bIds || [m.bId])].every((x) => gOf(x) === 'F')).length; const ffShort = Math.max(0, (st.minWomenDoubles || 0) - ffCnt); // 여복 최소 미달
    const ffOver = GEN_HOOK && GEN_HOOK.ffMax != null ? Math.max(0, ffCnt - GEN_HOOK.ffMax) : 0; // 대회: 입력한 여복 경기 수를 넘는 여복 (빈 코트·경기 수 공정·도착 우선보다는 아래)
    let spread, loss = 0, guestLoss = 0, memFar = 0, devL1 = 0, yieldOver = 0, gapOver = 0; if (GEN_HOOK) { // 정기 모임: 전원 경기 수를 같게 (일찍 와서 더 뛴 사람은 공유 시간대에서 양보). 참석 시간대를 다 뛴 사람은 상한이라 제외
      const ps = activePlayers(); const g = (p) => games[p.id] || 0;
      const playable = []; if (isFinite(nSl)) for (let sl = 0; sl < nSl; sl++) playable[sl] = hookCap(ps.filter((p) => playerAvailable(p, st, sl)), courtsAtSlot(st, sl)) >= 1; // 코트가 서는 시간대 (4명 이상 + 코트 1면 이상)
      const TY0 = GEN_HOOK.types; const AVs = {}; ps.forEach((p) => { let av = 0; if (isFinite(nSl)) for (let sl = 0; sl < nSl; sl++) if (playable[sl] && playerAvailable(p, st, sl)) { if (TY0) { const here = ps.filter((q) => playerAvailable(q, st, sl)); const w = here.filter((q) => q.gender === 'F').length; if (!typeSeat(p.gender === 'F', w, here.length - w, TY0)) continue; } av++; } AVs[p.id] = av; }); // 머무는 동안 실제로 뛸 수 있는 시간대 수 (사람이 모자라 코트가 안 서는 시간대는 손해로 세지 않는다)
      const maxG = ps.length ? Math.max(...ps.map(g)) : 0; const mem = ps.filter((p) => !p.guest);
      const byId = {}; for (const p of ps) byId[p.id] = p; const seatsX = seatsOfMatches(sch.matches, (x) => !!byId[x]?.guest);
      const X = expectedGames(ps, isFinite(nSl) ? nSl : 0, (id, sl) => playable[sl] && playerAvailable(byId[id], st, sl), seatsX.seatsAt, seatsX.guestSeatsAt); // 이 판의 실제 자리로 잰 기대 경기 수 (머문 시간대마다 자리/인원 비율 누적, 게스트 우선)
      const ny = mem.filter((p) => !p.yield), yl = mem.filter((p) => p.yield); const openNy = ny.filter((p) => g(p) < AVs[p.id]); // 양보하지 않은 회원끼리 1경기 차이 이내 (하드). 참석 시간대를 다 뛴 사람은 상한이라 제외
      const maxM = ny.length ? Math.max(...ny.map(g)) : 0; const minNy = openNy.length ? Math.min(...openNy.map(g)) : maxM;
      spread = Math.max(0, maxM - minNy); // 양보 제외 회원끼리 경기 수 폭 — 1 이내가 목표
      loss = openNy.reduce((a, p) => a + Math.max(0, Math.min(AVs[p.id], maxM - 1) - g(p)), 0); // 최다보다 2경기 이상 적은 회원 = 손해 (하드, 머무는 시간대 한도)
      for (const p of yl) { const ref = ny.filter((q) => AVs[q.id] >= AVs[p.id]).map(g); if (ref.length) yieldOver += Math.abs(g(p) - Math.max(0, Math.min(...ref) - 1)); } // 양보한 사람은 자기만큼(이상) 머문 회원의 최소보다 딱 1 적게 (더 많이도, 더 적게도 아님 — 양보는 한 경기)
      const devs = mem.map((p) => g(p) - (X.E[p.id] || 0)); devL1 = devs.reduce((a, d) => a + Math.abs(d), 0); // 기대 대비 편차 절대값 합 (소프트): 1경기 차이 안에서 누가 한 경기 더 뛰는지는 오래 머문 사람(기대가 큰 사람) 쪽으로
      const topEq = topEqOf(ps, g, (p) => X.Eq[p.id] || 0, maxG); memFar = mem.reduce((a, p) => a + Math.max(0, hardFloorOf(X.Eq[p.id] || 0, AVs[p.id], maxG, topEq) - (g(p) === 0 && maxG >= 2 ? 1 : 0) - g(p)) + (g(p) === 0 && maxG >= 2 ? 1 : 0), 0); // 회원 하한: 전체 최다(게스트 포함)보다 3경기 이상 적음(최다인 사람이 더 오래 있던 만큼은 빼 줌), 또는 누군가 2경기 뛰는 동안 0경기 — 게스트 보장으로도 넘지 못한다 (게스트가 자리보다 많아도 회원이 계속 쉬지 않게)
      for (const gp of ps.filter((p) => p.guest)) { const sh = Math.max(0, Math.min(AVs[gp.id], maxG) - g(gp)); guestLoss += sh + Math.max(0, sh - 1); } // (2경기 이상 모자라면 가중) 게스트 최대 경기 보장: 최다(뛸 수 있는 시간대 한도)보다 모자란 경기 수 — 여복·회원 공정성보다 위
      if (ps.some((p) => p.guest)) { const nyAll = ps.filter((p) => !p.yield); const maxAll = nyAll.length ? Math.max(...nyAll.map(g)) : 0; gapOver = nyAll.reduce((a, p) => a + Math.max(0, Math.min(AVs[p.id], maxAll - 1) - g(p)), 0); } // 게스트가 있는 날: 양보를 뺀 전 선수 1경기 차이 이내 — 게스트 최대 경기(4e4)보다 무겁게. 머무는 시간대를 다 뛴 사람은 상한. 게스트가 없으면 loss 가 같은 것을 센다
      let below = 0; for (const p of ps) { const need = Math.min(AVs[p.id], 2); if (g(p) < need) below += need - g(p); } spread += below * 20; // 보조 항: 2경기(시간대가 1개면 1)를 채우도록 유도 — 기대 경기 수의 올림 안에서만 (판 점수·고치기가 되돌릴 수 있음)
    } else { const g = Object.values(games); spread = g.length ? Math.max(...g) - Math.min(...g) : 0; }
    // 3연속 출전 횟수
    const bySlot = {}; for (const m of sch.matches) for (const x of [...ids(m.aIds || [m.aId]), ...ids(m.bIds || [m.bId])]) (bySlot[x] ??= new Set()).add(m.slot);
    let dblRest = 0; if (GEN_HOOK && isFinite(nSl)) for (const p of activePlayers()) { const set = bySlot[p.id] || new Set(); for (let sl = 1; sl < nSl; sl++) if (playerAvailable(p, st, sl - 1) && playerAvailable(p, st, sl) && !set.has(sl - 1) && !set.has(sl)) dblRest++; } // 정기 모임 하드 규칙: 참석 중인데 2시간대 연속 휴식
    let lateRest = 0; if (GEN_HOOK && isFinite(nSl)) { const firstOf = (p) => { for (let sl = 0; sl < nSl; sl++) if (playerAvailable(p, st, sl)) return sl; return -1; }; const playedBefore = (q, sl) => [...(bySlot[q.id] || [])].some((x) => x < sl); const inFF = {}; { const ffs = sch.matches.map((m) => ({ m, all: [...ids(m.aIds || [m.aId]), ...ids(m.bIds || [m.bId])] })).filter((x) => x.all.length === 4 && x.all.every((y) => gOf(y) === 'F')).sort((x, y) => x.m.slot - y.m.slot || (x.m.court | 0) - (y.m.court | 0)).slice(0, st.minWomenDoubles || 0); for (const x of ffs) for (const y of x.all) inFF[x.m.slot + '|' + y] = true; } /* 여복 우선은 최소 여복(설정 수)까지만: 그 코트 때문에 막 도착한 남자가 쉬는 것만 허용 */ for (const p of activePlayers()) { const f = firstOf(p); if (f < 0 || (bySlot[p.id] || new Set()).has(f)) continue; const man = p.gender !== 'F'; if (activePlayers().some((q) => q !== p && (bySlot[q.id] || new Set()).has(f) && playedBefore(q, f) && !q.guest && !(man && inFF[f + '|' + q.id]))) lateRest++; } } // 정기 모임 하드 규칙: 도착한 첫 시간대에 쉬는데 먼저 와서 이미 뛴 사람이 그 시간대에 뛰고 있으면 안 된다
    const tg = topMenGames(sch); const topMiss = tg && !tg.length ? 1 : 0; // 정기 모임: 상위 남복 1경기가 없으면 벌점
    let triple = 0, quad = 0; for (const set of Object.values(bySlot)) for (const sl of set) { if (set.has(sl + 1) && set.has(sl + 2)) triple++; if (set.has(sl + 1) && set.has(sl + 2) && set.has(sl + 3)) quad++; }
    let ntrpDiff = 0, sameBig = 0, fmBig = 0, fm15 = 0, same15 = 0; for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); const d = Math.abs(A.reduce((a, x) => a + ntrpOf(x), 0) - B.reduce((a, x) => a + ntrpOf(x), 0)); const ffL = !!(GEN_HOOK && GEN_HOOK.ffLoose) && A.length === 2 && B.length === 2 && A.every((x) => gOf(x) === 'F') && B.every((x) => gOf(x) === 'F'); /* 대회의 여복은 레벨 차이를 보지 않는다 */ ntrpDiff += ffL ? 0 : d; if (GEN_HOOK && d >= 1 && !ffL) { const fm = A.length === 2 && B.length === 2 && A.filter((x) => gOf(x) === 'F').length === 1 && B.filter((x) => gOf(x) === 'F').length === 1; if (fm) { fmBig++; if (d >= 1.5) fm15++; } else { sameBig++; if (d >= 1.5) same15++; } } } // 정기 모임: 팀 합 차이 1.0 이상 — 여복·남복·잡복은 sameBig, 혼복은 fmBig(가볍게)
    const menBad = GEN_HOOK ? sch.matches.filter((m) => { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); const wA = A.filter((x) => gOf(x) === 'F'), wB = B.filter((x) => gOf(x) === 'F'); if (wA.length !== 1 || wB.length !== 1 || A.length !== 2 || B.length !== 2) return false; const mA = A.find((x) => gOf(x) !== 'F'), mB = B.find((x) => gOf(x) !== 'F'); return fmMixBad(ntrpOf(wA[0]), ntrpOf(mA), ntrpOf(wB[0]), ntrpOf(mB)); }).length : state.settings.fmMenEqual === false ? 0 : sch.matches.filter(fmMenBad).length; // 대회: 특별 규칙 위반은 사실상 배제. 정기 모임: 혼복 원칙 위반 ×3000 ('경기 없음' 1e4 보다 가볍게)
    let mixBad = 0, mixSoft = 0; for (const m of sch.matches) { const A = ids(m.aIds || [m.aId]), B = ids(m.bIds || [m.bId]); const wa = A.filter((x) => gOf(x) === 'F').length, wb = B.filter((x) => gOf(x) === 'F').length; if (wa + wb === 3) { mixSoft += 600; continue; } /* 여 3·남 1 코트는 다른 방법이 없을 때만: 혼복 남자 급 300·여 1 잡복 벌점보다 위, 게스트 우선 2000·공정성·빈 코트보다 아래 */ if (wa + wb !== 1) continue; const sumA = A.reduce((a, x) => a + ntrpOf(x), 0), sumB = B.reduce((a, x) => a + ntrpOf(x), 0); const short = (wa ? sumB : sumA) - (wa ? sumA : sumB); if (short >= 1.5) mixBad += 1; else if (short > 0) mixSoft += 60 + 40 * short; const side = wa ? A : B, other = wa ? B : A; const mate = side.find((x) => gOf(x) !== 'F'); if (mate && other.some((x) => ntrpOf(x) > ntrpOf(mate))) mixSoft += 150; } // 잡복 원칙: 여자 쪽(여자 −0.5 반영) 합 ≥ 남자 둘 합
    let typeVar = 0, mixShort = 0; if (GEN_HOOK && !SCORE_LIGHT) { const bits = (b) => ((b & 1) + ((b >> 1) & 1) + ((b >> 2) & 1)) || 1; const kF = bits(tgF), kM = bits(tgM); for (const x in tcnt) { const r = tcnt[x]; const g = r[0] + r[1] + r[2]; const k = gOf(x) === 'F' ? kF : kM; typeVar += Math.max(0, Math.max(r[0], r[1], r[2]) - Math.ceil(g / k)); if (gOf(x) !== 'F' && (tgM & 2)) mixShort += Math.max(0, Math.ceil(g / 2) - r[1]); } } // mixShort: 남자마다 섞인 경기(혼복·잡복)가 경기 수의 절반에 못 미치는 만큼 — 여성이 적은 날은 잡복으로 흩어서라도 채운다 (잡복 1000 보다 작지만 사람 수만큼 쌓인다) // 종류 골고루: 한 사람이 한 종류(여복·혼복·남복·잡복)에 몰린 경기 수 — 그 성별이 이 판에서 실제로 하는 종류 수로 나눈 몫을 넘는 만큼 (소프트)
    let banned = 0; const TY = GEN_HOOK && GEN_HOOK.types; if (TY) for (const m of sch.matches) { const A = ids(m.aIds), B = ids(m.bIds); const wa = A.filter((x) => gOf(x) === 'F').length, wb = B.filter((x) => gOf(x) === 'F').length; if (!TY[wa + wb === 4 ? 'FF' : wa + wb === 0 ? 'MM' : wa === 1 && wb === 1 ? 'FM' : 'MIX']) banned++; } // 뺀 경기 종류: 어떤 규칙보다 앞선다 (이미 시작한 시간대의 경기는 시도 간 상수)
    const spreadW = GEN_HOOK ? 150 : 60; // 정기 모임은 경기 수 균등을 중복 회피·NTRP 균형보다 앞에 둔다 (게임 수에서 손해 보는 사람이 없도록)
    return banned * 1e7 + (GEN_HOOK ? menBad * (300 + HUP / 3) : menBad * 1e5) + mixBad * 2e4 + mixSoft + dblRest * (300 + HUP) + lateRest * 1e5 + avoided * 1e5 + missing * (GEN_HOOK ? 5e4 : 1e4) + ffShort * (GEN_HOOK ? 2.5e4 : 2000) + ffOver * 2.5e4 + loss * (GEN_HOOK ? 3e4 : 400) + yieldOver * 3e4 + gapOver * 6e4 + guestLoss * (GEN_HOOK ? 4e4 : 2000) + memFar * 4.5e4 + fmWomenRep * (500 + (GEN_HOOK && GEN_HOOK.oppW || 0)) + rep3 * (GEN_HOOK ? 1500 + 4.5 * HUP : 150) + rep(oc) * (100 + 0.3 * HUP) + rep(pc) * ((GEN_HOOK ? 300 : 100) + 0.7 * HUP) + (oppX ? oppX * GEN_HOOK.oppW : 0) + (partX ? partX * GEN_HOOK.partW : 0) + (prevSame ? prevSame * GEN_HOOK.prevW : 0) + (prevMSame ? prevMSame * GEN_HOOK.prevMW : 0) + (adjN ? adjN * GEN_HOOK.adjP : 0) + (adjM ? adjM * GEN_HOOK.adjO : 0) + (fmMenGap ? fmMenGap * GEN_HOOK.fmMenW : 0) + noiseSum + histCost + typeVar * 250 + (GEN_HOOK ? mixCourts * 1000 + mixShort * 600 : 0) + spread * spreadW + devL1 * (3000 + 2.5 * HUP) + ntrpDiff * 120 + fm15 * 6 * HUP + same15 * 6 * HUP + sameBig * (800 + 2.5 * HUP) + fmBig * (400 + HUP / 2) + topMiss * (1500 + 2.5 * HUP) + quad * 15 + triple * 8; // 혼복 여성 상대 중복 > 3회 이상 상대 > 중복 회피 ≈ NTRP 균형 > 경기 수 균등 > 연속 출전 완화
  }
  let GEN_HOOK = null; // 정기 모임 생성 시 { fromSlot, fixed:[이미 시작한 시간대의 경기], hist } 주입. 대회 생성은 null (동작 불변)
  /** 그 시간대 사람들로 세울 수 있는 코트 수: 기본은 인원 ÷ 4, 경기 종류를 뺐으면 그 종류로 담을 수 있는 만큼 */
  const hookCap = (list, courts) => { const ty = GEN_HOOK && GEN_HOOK.types; if (!ty) return Math.min(courts, Math.floor(list.length / 4)); const w = list.filter((p) => p.gender === 'F').length; return typeCap(w, list.length - w, courts, ty); };
  const WK_HIST_DAYS = 56, WK_HIST_MAX = 16, WK_HIST_RATIO = 0.5; // 과거 대진 참조: 8주 안 가까운 16회까지. 무게는 날짜가 아니라 모임 순서로: 가장 최근 모임 1, 그 전 0.5, 0.25… (0.5 면 그 앞 모임을 다 합쳐도 가장 최근 한 번보다 가볍다)
  // 과거 대진의 값 (tools/wk_season.js 로 정함): 같은 팀 800 · 상대 250 × 무게. 쌍마다 무게를 1 로 묶어 오래 쌓인 쌍이 판을 지배하지 않게 한다 (코트 단위로 자르면 참석이 같은 날 모든 코트가 상한에 걸려 효과가 사라진다)
  // 이력이 있는 생성에서는 그보다 위에 있어야 할 항목을 WK_HIST_UP 만큼 올린다: 팀 합 1.0 이상 800→3300(1.5 이상은 9300), 혼복 400→900(1.5 이상은 6900), 상위 남복 1500→4000, 같은 조합 3회 1500→6000, 기대 경기 수 편차 3000→5500, 연속 휴식 300→1300, 혼복 남자 급 300→633, 그날 안의 같은 팀 300→1000·상대 100→400. 이력이 없으면 값이 그대로라 예전과 같은 판이 나온다
  const WK_HIST_TEAM = 800, WK_HIST_OPP = 250, WK_HIST_COURT = 1600, WK_HIST_UP = 1000, WK_HIST_PAIR = 1;
  // 가장 최근 조합은 실력 균형보다 앞선다 (사용자 요청): 직전 모임의 같은 팀 1쌍이 팀 합 1.0 이상 벌점(3300)보다 무겁다. 1.5 이상 벌어지는 경기(혼복 6900·그 밖 9300)·같은 조합 3회(6000)·상위 남복(4000)·경기 수 공정은 그대로 위 — 같은 팀과 상대가 함께 겹친 코트(약 7000)보다도 1.5 이상 차이를 먼저 피한다. 상대는 사람마다 많이 겹칠 수밖에 없어 가볍게. RECENT_2ND = 그 전 모임의 무게 (목요일·금요일처럼 한 주에 두 번 모이므로 직전 두 모임을 같게 본다)
  const WK_RECENT_TEAM = 4000, WK_RECENT_OPP = 800, WK_RECENT_2ND = 1;
  /** 이 코트가 가장 최근 조합을 다시 묶는 값 */
  const histRecent = (H, k, a1, a2, b1, b2) => { const r = (o, x, y) => o[k(x, y)] || 0; return WK_RECENT_TEAM * (r(H.recentP, a1, a2) + r(H.recentP, b1, b2)) + WK_RECENT_OPP * (r(H.recentO, a1, b1) + r(H.recentO, a1, b2) + r(H.recentO, a2, b1) + r(H.recentO, a2, b2)); };
  /** 이 코트가 지난 모임의 같은 팀·상대를 다시 묶는 값 (판 점수·코트 구성 공통). 코트당 1600 까지: 두 코트를 맞바꿔 아낄 수 있는 값(3200)이 팀 합 1.0 이상 벌점(3300)보다 작다. 그 위에 가장 최근 조합의 값을 더한다 */
  const histCourt = (H, k, a1, a2, b1, b2) => { const hp = (o, x, y) => Math.min(WK_HIST_PAIR, o[k(x, y)] || 0); return histRecent(H, k, a1, a2, b1, b2) + Math.min(WK_HIST_COURT, WK_HIST_TEAM * (hp(H.partner, a1, a2) + hp(H.partner, b1, b2)) + WK_HIST_OPP * (hp(H.opp, a1, b1) + hp(H.opp, a1, b2) + hp(H.opp, a2, b1) + hp(H.opp, a2, b2))); };
  function generateRotationOnce(s, seed) {
    seedRng(seed);
    const ps = activePlayers(); if (ps.length < 4) throw new Error('개인전은 참가 선수 4명 이상이 필요합니다.');
    const n = maxSlots(s); if (!isFinite(n)) throw new Error('개인전은 종료 시각이 필요합니다 (대회 설정).');
    if (n < 1) throw new Error('시작~종료 사이에 경기 시간이 없습니다.');
    const played = {}, lastPlayed = {}, partner = {}, opp = {}, fmCnt = {}, mmCnt = {}, playedSlots = {}, NT = {}, isF = {}, fmWomen = {}, ctCnt = {}; // fmWomen: 혼복에서 여성끼리 상대한 횟수, ctCnt: 사람별 코트 종류(FF 여복·FM 혼복·MM 남복·MIX 잡복) 횟수 — 골고루
    const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a);
    const fmWomenKey = (c) => { const wa = c.slice(0, 2).find((x) => isF[x]), wb = c.slice(2).find((x) => isF[x]); return wa && wb && c.filter((x) => isF[x]).length === 2 ? key(wa, wb) : null; }; // 혼복 코트의 여성 상대 쌍
    ps.forEach((p) => { played[p.id] = 0; lastPlayed[p.id] = -1; fmCnt[p.id] = 0; mmCnt[p.id] = 0; playedSlots[p.id] = new Set(); NT[p.id] = ntrpOf(p.id); isF[p.id] = p.gender === 'F'; ctCnt[p.id] = { FF: 0, FM: 0, MM: 0, MIX: 0 }; });
    const courtTypeOf = (c) => { const ta = pairType(c[0], c[1]), tb = pairType(c[2], c[3]); return ta === tb ? ta : 'MIX'; }; // [a1, a2, b1, b2]
    const typeBias = (x) => (isF[x] ? ctCnt[x].FF - ctCnt[x].FM - ctCnt[x].MIX : ctCnt[x].FM + ctCnt[x].MIX - ctCnt[x].MM); // 클수록 '기본 종류'(여복/남복 아닌 쪽)를 많이 한 사람 → 뒤에서 뽑는 순서상 먼저 뽑히지 않게 앞에 둔다
    let ffDone = 0; const minFF = s.minWomenDoubles || 0; // 여복 최소 경기 수
    const HIST_UP = histUp(); // 과거 대진 (courtCost 에서 씀)
    if (GEN_HOOK) { // 정기 모임: 혼복 여성 상대 이력과 이미 시작한 시간대의 경기를 카운터에 미리 반영
      const H = GEN_HOOK.hist || {}; for (const [k, v] of Object.entries(H.fmWomen || {})) fmWomen[k] = (fmWomen[k] || 0) + v * 0.25;
      for (const m of GEN_HOOK.fixed) { const [a1, a2] = m.aIds.map((x) => x.slice(2)), [b1, b2] = m.bIds.map((x) => x.slice(2)); partner[key(a1, a2)] = (partner[key(a1, a2)] || 0) + 1; partner[key(b1, b2)] = (partner[key(b1, b2)] || 0) + 1; for (const x of [a1, a2]) for (const y of [b1, b2]) opp[key(x, y)] = (opp[key(x, y)] || 0) + 1; const tp = pairType(a1, a2); if (tp === 'FF' && pairType(b1, b2) === 'FF') ffDone++; const wk = fmWomenKey([a1, a2, b1, b2]); if (wk) fmWomen[wk] = (fmWomen[wk] || 0) + 1; const ctF = courtTypeOf([a1, a2, b1, b2]); for (const x of [a1, a2, b1, b2]) { if (played[x] == null) continue; played[x]++; lastPlayed[x] = m.slot; playedSlots[x].add(m.slot); ctCnt[x][ctF]++; const tpx = pairType(...([a1, a2].includes(x) ? [a1, a2] : [b1, b2])); if (tpx === 'FM') fmCnt[x]++; else if (tpx === 'MM') mmCnt[x]++; } }
    }
    let menEq = s.fmMenEqual !== false && !GEN_HOOK; // 특별 규칙: 혼복은 양쪽 남자 NTRP 동일 (대회, 기본 켬). 정기 모임은 대신 '혼복 원칙'(courtCost) 으로 유도. 어떤 시간대에서 도저히 못 지키면 그 시간대만 풀고 경기를 만든다 (아래 slot 루프)
    const AVOID = new Set(avoidPairIds(s.avoidPairs, ps).map(([x, y]) => key(x, y))); // 특별 규칙: 같은 조 금지 (파트너로 묶지 않음)
    const avoidedCourt = (c) => AVOID.has(key(c[0], c[1])) || AVOID.has(key(c[2], c[3]));
    // 코트 비용: 파트너·상대 중복, NTRP 균형(기본), 암묵적 편성 선호, 혼복 남자 NTRP 불일치(사실상 금지)
    const nsum = (a, b) => NT[a] + NT[b];
    // 암묵적 편성 선호(데이터 필드 pref, 화면 표시 없음): p=파트너·상대가 본인 수준에 가깝게, s=파트너가 본인 이상, e=상대 조 합이 본인 조 이하
    const DEFAULT_PREF = { 3129387676: 'p' }; // 데이터에 표시가 없어도 기본 적용 (화면 표시 없음). 열쇠 = fnv1a('pref|' + 이름) — 코드에 이름을 적지 않는다
    const CARE = {}; if (!GEN_HOOK) ps.forEach((p) => { const pr = p.pref || DEFAULT_PREF[fnv1a('pref|' + p.name)] || ''; if (pr) CARE[p.id] = { p: 'peers', s: 'strongPartner', e: 'easyOpp' }[pr]; }); // 정기 모임은 개인 선호 없이 레벨 균형만
    const careCost = (me, mate, o1, o2) => { const c = CARE[me]; if (!c) return 0; const nm = NT[me], np = NT[mate], no = (NT[o1] + NT[o2]) / 2; if (c === 'peers') return 18 * (Math.abs(np - nm) + Math.abs(no - nm)); if (c === 'strongPartner') return np < nm ? 30 * (nm - np) : 0; if (c === 'easyOpp') return (NT[o1] + NT[o2]) > (nm + np) ? 30 * ((NT[o1] + NT[o2]) - (nm + np)) : 0; return 0; };
    const OPP_W = GEN_HOOK && GEN_HOOK.oppW || 0, PART_W = GEN_HOOK && GEN_HOOK.partW || 0; // 대회: 같은 상대·같은 짝을 다시 만나는 것을 더 무겁게 (정기 모임은 0 = 기존 그대로)
    const PREV_P = GEN_HOOK && GEN_HOOK.prevP || null, PREV_W = PREV_P ? GEN_HOOK.prevW || 0 : 0; // 다시 섞기(대회): 지금 판의 짝은 피해 다른 판이 나오게
    const NOISE = !!(GEN_HOOK && GEN_HOOK.noise);
    const FF_LOOSE = !!(GEN_HOOK && GEN_HOOK.ffLoose); // 대회의 여복: 레벨 차이를 보지 않는다 (여성 수가 적어 균형을 앞세우면 늘 같은 조가 된다 — 11/22 사용자 결정)
    const ADJ_H = (GEN_HOOK && GEN_HOOK.adj) || null, ADJ_P = ADJ_H ? GEN_HOOK.adjP || 0 : 0, ADJ_O = ADJ_H ? GEN_HOOK.adjO || 0 : 0; // 편성 보정: 같은 조 ADJ_P, 상대 ADJ_O
    const courtCost = (c) => { const [a1, a2, b1, b2] = c; let cost = ((GEN_HOOK ? 350 + HIST_UP : 150) + PART_W) * ((partner[key(a1, a2)] || 0) + (partner[key(b1, b2)] || 0)); for (const x of [a1, a2]) for (const y of [b1, b2]) cost += (120 + 0.3 * HIST_UP + (OPP_W && !(isF[x] && isF[y]) ? OPP_W : 0)) * (opp[key(x, y)] || 0); /* 여자끼리 상대는 여성 수 때문에 겹칠 수밖에 없어 기본 무게 */ if (PREV_W) cost += PREV_W * ((PREV_P.has(key(a1, a2)) ? 1 : 0) + (PREV_P.has(key(b1, b2)) ? 1 : 0)); /* 다시 섞기: 지금 판의 짝 */ if (NOISE) cost += pairNoise(key(a1, a2)) + pairNoise(key(b1, b2)); /* 다시 섞기: 씨드별 무작위 가산점 */ if (ADJ_H) { if (ADJ_H.has(key(a1, a2))) cost += ADJ_P; if (ADJ_H.has(key(b1, b2))) cost += ADJ_P; for (const x of [a1, a2]) for (const y of [b1, b2]) if (ADJ_H.has(key(x, y))) cost += ADJ_O; } /* 편성 보정 */ const d = Math.abs(nsum(a1, a2) - nsum(b1, b2)); cost += careCost(a1, a2, b1, b2) + careCost(a2, a1, b1, b2) + careCost(b1, b2, a1, a2) + careCost(b2, b1, a1, a2); if (GEN_HOOK) { if (isF[a1] !== isF[a2] && isF[b1] !== isF[b2]) { const w1 = isF[a1] ? a1 : a2, m1 = isF[a1] ? a2 : a1, w2 = isF[b1] ? b1 : b2, m2 = isF[b1] ? b2 : b1; if (fmMixBad(NT[w1], NT[m1], NT[w2], NT[m2])) cost += 300 + HIST_UP / 3; if (GEN_HOOK.fmMenW) cost += GEN_HOOK.fmMenW * Math.abs(NT[m1] - NT[m2]); /* 대회: 혼복에서 마주 서는 두 남자의 레벨 차이 */ } } // 정기 모임 혼복 원칙 (약한 여자에게 강한 남자, 여자 동급이면 남자 동급)
      else if (menEq) { const men = c.filter((x) => !isF[x]); if (men.length === 2 && menDiffer(NT[men[0]], NT[men[1]])) cost += 1e5; } const wk = fmWomenKey(c); if (wk) cost += (600 + OPP_W) * (fmWomen[wk] || 0); /* 대회(OPP_W): 혼복에서 같은 여성 상대를 다시 만나는 것도 다른 상대 반복만큼 무겁게 */ if (avoidedCourt(c)) cost += 1e5; const mixed = c.filter((x) => isF[x]).length === 1; if (mixed) { const wi = c.findIndex((x) => isF[x]); const mate = c[wi ^ 1]; const wSide = NT[c[wi]] + NT[mate], mSide = NT[c[(wi + 2) % 4]] + NT[c[(wi + 3) % 4]]; const short = mSide - wSide; if (short >= 1.5) cost += 2e4; else if (short > 0) cost += 60 + 40 * short; if (c.some((x, i) => i !== wi && NT[x] > NT[mate])) cost += 150; } if (GEN_HOOK) { const fa = (isF[a1] ? 1 : 0) + (isF[a2] ? 1 : 0), fb = (isF[b1] ? 1 : 0) + (isF[b2] ? 1 : 0); const mixedC = fa !== fb || fa === 1; const cnt = (x) => (mixedC ? ctCnt[x].FM + ctCnt[x].MIX : fa === 2 ? ctCnt[x].FF : ctCnt[x].MM); cost += 90 * (cnt(a1) + cnt(a2) + cnt(b1) + cnt(b2)); } /* 혼복·잡복은 같은 묶음 */ /* 종류 골고루: 이미 한 종류를 또 하면 1회당 90 (파트너 반복 350·상대 반복 120 사이) — 문자열 연산 없이 (수백만 번 호출) */ const same = c.every((x) => isF[x]) || c.every((x) => !isF[x]); const fmCourt = !same && !mixed; const ffL = FF_LOOSE && c.every((x) => isF[x]); return cost + (ffL ? 0 : d * 120 + (d > 0.5 && !mixed ? 100 : 0) + (GEN_HOOK && d >= 1 ? (fmCourt ? 400 + HIST_UP / 2 + (d >= 1.5 ? 6 * HIST_UP : 0) : 800 + 2.5 * HIST_UP + (d >= 1.5 ? 6 * HIST_UP : 0)) : 0)) + (HIST_UP ? histCourt(GEN_HOOK.hist, key, a1, a2, b1, b2) : 0); }; // 정기 모임: 팀 합 차이 1.0 이상은 상대 반복(120)·종류(90)보다 훨씬 무겁게, 혼복은 절반 // 정기 모임: 여복·남복은 팀 합 차이 1.0 이상이면 상대 반복보다 무겁게 (NTRP 균형 > 다양성) // 잡복은 위의 부족분 벌점이 균형을 담당 // 잡복: 균형이 같다면 여성 파트너는 최고 남자 // 잡복(여 1명)은 균형 벌점 2배: 파트너·상대를 NTRP 로 최대한 맞춘다 // 혼복 여성 상대는 골고루: 같은 여성과 다시 붙는 혼복은 강한 벌점 // NTRP 균형(기본, 우선): 양쪽 조 합 차이 0.5 = 30, 1.0 = 160 (상대 중복 120 보다 큼)
    // 선발 우선순위 (낮을수록 먼저): 경기 수 균등 > 직전 휴식자 우선 > 연속 출전 완화 > 오래 쉰 순
    const availAt = (slot) => ps.filter((p) => playerAvailable(p, s, slot));
    // 정기 모임 공정성: (a) 기대 경기 수(참석 시간대마다 자리/인원 비율 누적) 대비 부족한 사람 먼저, (b) 남은 시간대가 적은 사람(곧 가는 사람) 먼저
    const weekly = !!GEN_HOOK; let AVG_REMAIN = 0; let MIN_MEM = Infinity; // MIN_MEM = 그 시간대에 있는 회원 중 가장 적게 뛴 경기 수 (게스트 우선의 한도)
    const slotPlayable = []; for (let i = 0; i < n; i++) slotPlayable[i] = !weekly || hookCap(ps.filter((p) => playerAvailable(p, s, i)), courtsAtSlot(s, i)) >= 1; // 정기 모임: 코트가 서는 시간대만 '남은 시간대'로 센다
    const remainOf = (p, slot) => { let r = 0; for (let i = slot; i < n; i++) if (slotPlayable[i] && playerAvailable(p, s, i)) r++; return r; };
    const AV = {}; if (weekly) ps.forEach((p) => { AV[p.id] = remainOf(p, 0); }); // 참석 시간대 수
    const byIdP = {}; for (const p of ps) byIdP[p.id] = p; const EXP = weekly ? expectedGames(ps, n, (id, sl) => slotPlayable[sl] && playerAvailable(byIdP[id], s, sl), (sl) => 4 * hookCap(availAt(sl), courtsAtSlot(s, sl)), null) : null; // 기대 경기 수(계획: 코트가 다 서는 전제) — '뛴 경기 − 기대'가 적은 사람부터 고르면 오래 있는 사람이 그만큼 더 뛴다
    // 보조 항: 참석 시간대가 2개 이상이면 2경기, 1개면 1경기를 채우도록 유도 (남은 시간대를 다 뛰어야 채울 수 있으면 −300). 기대 경기 수의 올림을 넘지는 못한다 (판 점수·고치기가 되돌림)
    const urgent = (p, slot) => { const need = Math.min(AV[p.id], 2) - played[p.id]; return need > 0 && remainOf(p, slot) <= need ? 300 : 0; };
    const eTie = (p, slot) => Math.min(50, 15 * Math.max(0, EXP.upTo(p.id, slot) + (p.yield ? 1 : 0))); // 같은 경기 수면 기대(지금까지 머문 시간대의 자리 비율 누적)가 큰 사람 먼저 — 1경기(100)는 못 넘는다
    const prio = (p, slot) => played[p.id] * 100 + (weekly ? (p.yield ? 100 : 0) - (p.guest ? 0 : eTie(p, slot)) : 0) + (weekly ? -100 * Math.max(0, AVG_REMAIN - remainOf(p, slot)) - urgent(p, slot) - (p.guest && played[p.id] < MIN_MEM + 1 ? 2e4 : 0) - (played[p.id] === 0 ? (remainOf(p, slot) <= 1 ? 4e4 : 1e4) : 0) : 0) + (weekly && slot > 0 && lastPlayed[p.id] < slot - 1 && playerAvailable(p, s, slot - 1) ? -80 : 0) + (weekly ? 0.6 : 1) * ((slot > 0 && lastPlayed[p.id] < slot - 1 && playerAvailable(p, s, slot - 1) ? -60 : 0) + (slot >= 2 && playedSlots[p.id].has(slot - 1) && playedSlots[p.id].has(slot - 2) ? 40 : 0) - (slot - lastPlayed[p.id])); // 정기 모임: 아직 안 뛴 사람(막 도착)은 이미 뛴 사람보다 무조건 먼저(하드), 곧 가는 사람은 1경기 차이를 뒤집을 만큼(−100/시간대) 우선, 휴식·연속 항은 1경기(100)를 넘지 못하게 0.6 배
    const capAt = (slot) => (GEN_HOOK ? hookCap(availAt(slot), courtsAtSlot(s, slot)) : Math.min(courtsAtSlot(s, slot), Math.floor(availAt(slot).length / 4)));
    const byPrio = (arr, slot) => shuffle([...arr]).sort((a, b) => prio(a, slot) - prio(b, slot));
    const pairings4 = ([a, b, c, d]) => [[a, b, c, d], [a, c, b, d], [a, d, b, c]]; // 같은 성별 4명의 조 편성 3가지
    const bestOf = (cs) => { let best = null, bc = Infinity; for (const c of cs) { if (avoidedCourt(c)) continue; const v = courtCost(c); if (v < bc) { bc = v; best = c; } } return best; };

    // ---- 특별 규칙(필수 대진): 시도마다 가능한 시간대를 무작위로 골라, 그 시간대에 먼저 확정하고 나머지를 채운다 ----
    const forced = []; // { slot, kind: 'FM'|'MM', label, build(used) → 코트 [a1,a2,b1,b2] | null, feasibleWith(used) }
    const notes = []; // 적용하지 못한 특별 규칙 안내 (규칙이 성립하지 않으면 생성을 막지 않고 그 규칙만 뺀다)
    // 혼복 필수 대진 선수 파싱 (다른 필수 대진이 같은 시간대에 이 두 사람을 쓰지 않도록 먼저 확정)
    const faceNames = parseNames(s.mustFace); let faceIds = null;
    if (faceNames.length) {
      if (faceNames.length !== 2) throw new Error('혼복 필수 대진은 선수 2명의 이름이어야 합니다 (예: 홍길동, 김영희).');
      const P = faceNames.map((nm) => ps.find((p) => p.name === nm));
      const miss = faceNames.filter((_, i) => !P[i]);
      if (miss.length) notes.push(`혼복 필수 대진 제외: ${miss.join(', ')} 이(가) 참가 선수에 없음`);
      else { faceIds = P.map((p) => p.id); if (faceIds[0] === faceIds[1]) throw new Error('혼복 필수 대진은 서로 다른 두 선수여야 합니다.'); }
    }
    // (2) 동일 NTRP 남복: 그 NTRP 남자 4명으로 남복 1경기. 4명이 안 되면 바로 아래 등급에서 상위로 채워 '상위 4명' 남복
    const sameV = parseFloat(s.sameNtrpGame);
    if (Number.isFinite(sameV)) {
      const pool = (slot, used) => availAt(slot).filter((p) => NT[p.id] === sameV && !isF[p.id] && !used.has(p.id)); // 지정 등급 남자
      const below = (slot, used) => availAt(slot).filter((p) => !isF[p.id] && !used.has(p.id) && NT[p.id] && NT[p.id] <= sameV); // 지정 등급 이하 남자
      /** 지정 등급이 4명 이상이면 그 안에서, 모자라면 다음 등급을 포함한 상위 4명 (NTRP 내림차순, 동점은 선발 우선순위) */
      const top4 = (slot, used) => { const ex = pool(slot, used); if (ex.length >= 4) return byPrio(ex, slot).slice(0, 4).map((p) => p.id); const M = byPrio(below(slot, used), slot).sort((a, b) => NT[b.id] - NT[a.id]); return M.length >= 4 ? M.slice(0, 4).map((p) => p.id) : null; };
      const exactCnt = (slot, used) => pool(slot, used).length;
      const can = (sl, used) => pool(sl, used).length >= 4 || below(sl, used).length >= 4; // 난수를 쓰지 않는 가능 여부 판정 (생성 번호 재현성 유지)
      const slots = []; for (let sl = 0; sl < n; sl++) if (capAt(sl) >= 1 && can(sl, new Set())) slots.push(sl);
      if (!slots.length) notes.push(`NTRP ${sameV} 남복 제외: 같은 시간대에 NTRP ${sameV} 이하 남자가 4명 이상 없음${adminKey ? '' : ' (관리자 로그인 필요)'}`);
      else { const full = slots.filter((sl) => exactCnt(sl, new Set()) >= 4); const pick = (full.length ? full : slots); const slot = pick[Math.floor(rng() * pick.length)]; // 지정 등급만으로 되는 시간대를 우선
      if (!full.length) notes.push(`NTRP ${sameV} 남자가 4명이 안 되어 상위 4명(다음 등급 포함)으로 남복을 편성했습니다`);
      forced.push({ slot, kind: 'MM', label: `NTRP ${sameV} 남복`, feasibleWith: (used) => can(slot, used), build(used) { const M = top4(slot, used); return M ? bestOf(pairings4(M)) : null; } }); }
    }
    // (1) 혼복 필수 대진: 두 선수가 서로 상대편 (각 조 = 여 1 + 남 1, 남자는 menEq 면 NTRP 동일)
    if (faceIds) {
      const [p1, p2] = faceIds;
      const options = (slot, used, ignoreMenEq = false) => { // 완성 후보: A 조 = p1 + 반대 성별 1명, B 조 = p2 + 반대 성별 1명
        if (used.has(p1) || used.has(p2)) return [];
        const av = availAt(slot).map((p) => p.id).filter((x) => !used.has(x) && x !== p1 && x !== p2); const out = [];
        for (const xa of av) { if (isF[xa] === isF[p1]) continue; for (const xb of av) { if (xb === xa || isF[xb] === isF[p2]) continue; const c = [p1, xa, p2, xb]; const men = c.filter((x) => !isF[x]); if (men.length !== 2) continue; if (menEq && !ignoreMenEq && menDiffer(NT[men[0]], NT[men[1]])) continue; if (avoidedCourt(c)) continue; out.push(c); } }
        return out; };
      const taken = forced.map((f) => f.slot);
      // 같은 시간대를 다른 필수 대진과 나눠 쓰려면 코트가 2면 이상이고, 이 두 사람을 뺀 뒤에도 그 대진이 성립해야 한다
      const shareOk = (sl) => !taken.includes(sl) || (capAt(sl) >= 1 + taken.filter((t) => t === sl).length && forced.every((f) => f.slot !== sl || f.feasibleWith(new Set([p1, p2]))));
      let slots = [], slotsNoRule = [];
      for (let sl = 0; sl < n; sl++) { if (![p1, p2].every((x) => playerAvailable(playerById(x), s, sl)) || capAt(sl) < 1 || !shareOk(sl)) continue; if (options(sl, new Set(), true).length) slotsNoRule.push(sl); if (options(sl, new Set()).length) slots.push(sl); }
      if (slots.some((sl) => !taken.includes(sl))) slots = slots.filter((sl) => !taken.includes(sl)); // 다른 필수 대진과 같은 시간대는 대안이 없을 때만
      if (!slots.length) notes.push(slotsNoRule.length ? `혼복 필수 대진(${faceNames.join(' vs ')}) 제외: 남자 짝을 NTRP 가 같은 남자로 채울 수 없음 (특별 규칙 '혼복 남자 NTRP 동일' 과 충돌)` : `혼복 필수 대진(${faceNames.join(' vs ')}) 제외: 두 선수가 함께 있는 시간대에 코트·상대 선수가 없음`);
      else { const slot = slots[Math.floor(rng() * slots.length)];
      forced.push({ slot, kind: 'FM', label: `혼복 필수 대진(${faceNames.join(' vs ')})`, feasibleWith: (used) => options(slot, used).length > 0, build(used) { let best = null, bc = Infinity; for (const c of shuffle(options(slot, used))) { const v = courtCost(c) + prio(playerById(c[1]), slot) + prio(playerById(c[3]), slot); if (v < bc) { bc = v; best = c; } } return best; } }); }
    }
    forced.sort((a, b) => (a.kind === 'FM' ? 0 : 1) - (b.kind === 'FM' ? 0 : 1)); // 선수가 고정된 혼복 필수 대진을 먼저 놓고, 남복은 남은 선수로
    const forcedWomenAt = (sl) => forced.filter((f) => f.slot === sl && f.kind === 'FM').length * 2; // 필수 혼복이 쓰는 여성 수 (여복 가능 시간대 계산용)

    /** 일반 편성: 가용 선수 avail 중 k 코트 분량을 선발해 코트 구성 (성별 규칙·혼복 남자 NTRP 동일·여복 최소 반영) */
    const buildCourts = (avail, k, slot) => {
      const score = (p) => prio(p, slot);
      const Wav = byPrio(avail.filter((p) => isF[p.id]), slot), Mav = byPrio(avail.filter((p) => !isF[p.id]), slot);
      // 여복 최소 경기: 남은 시간대 중 여성 4명이 모이는 슬롯 수가 부족분 이하이면 강제, 아니면 가점만 (연속 편성·편중 방지)
      const ffNeed = minFF - ffDone;
      const ffSlotsLeft = ffNeed > 0 ? Array.from({ length: n - slot }, (_, i) => slot + i).filter((sl) => (sl === slot ? Wav.length : ps.filter((p) => p.gender === 'F' && playerAvailable(p, s, sl)).length - forcedWomenAt(sl)) >= 4).length : 0; // 필수 혼복이 쓰는 여성은 제외
      const ffPossible = ffNeed > 0 && Wav.length >= 4;
      const guestMen = weekly ? avail.filter((p) => p.guest && !isF[p.id]).length : 0;
      const ffForce = ffPossible && ffSlotsLeft <= ffNeed && guestMen <= k * 4 - 4; // 여복 최소 경기는 마지막 기회인 시간대에 강제한다 — 막 도착한 남자가 그 때문에 한 번 쉬더라도 여복이 먼저 (여복 > 도착 우선)
      const ffCount = (t, kSel, asFF) => { let ff = asFF ? 1 : 0; while (t - ff * 4 > 2 * (kSel - ff)) ff++; return ff; }; // 혼복 코트로 다 못 담으면 여복 코트 수 증가
      const pairsOf = (M) => { const cnt = {}; let wild = 0; for (const x of M) { if (!NT[x]) wild++; else cnt[NT[x]] = (cnt[NT[x]] || 0) + 1; } let pairs = 0, odd = 0; for (const v of Object.values(cnt)) { pairs += Math.floor(v / 2); odd += v % 2; } const w = Math.min(wild, odd); return pairs + w + Math.floor((wild - w) / 2); }; // 같은 NTRP 남자 짝 수 (미입력은 아무와도 짝)
      // 남자 선발: 우선순위 상위 cnt 명. menEq 면 혼복 코트 수만큼 같은 NTRP 짝이 나오도록 후순위 남자와 교체 보정
      const menFor = (t, kSel, asFF) => {
        const cnt = kSel * 4 - t; const M = Mav.slice(0, cnt).map((p) => p.id); if (!menEq || !cnt) return M;
        const fm = (t - 4 * ffCount(t, kSel, asFF)) / 2; const rest = Mav.slice(cnt).map((p) => p.id); const sc = (id) => prio(playerById(id), slot);
        for (let guard = 0; pairsOf(M) < fm && guard < 8; guard++) {
          let best = null; for (let i = 0; i < M.length; i++) for (const y of rest) { const cand = [...M]; cand[i] = y; const gain = pairsOf(cand) - pairsOf(M); if (gain <= 0) continue; const d = sc(y) - sc(M[i]); if (!best || gain > best.gain || (gain === best.gain && d < best.d)) best = { i, y, gain, d }; }
          if (!best) return null; rest.splice(rest.indexOf(best.y), 1, M[best.i]); M[best.i] = best.y;
        }
        return pairsOf(M) >= fm ? M : null;
      };
      // 1) 선발: 여성 수(짝수) 분할 후보 중 선발 우선순위 합이 최선에 가까운 것들에서 무작위 선택 (시도마다 다른 구성 탐색)
      const TYPES = GEN_HOOK && GEN_HOOK.types; let kSel = k, pick = null; const mixOk = !!(GEN_HOOK && GEN_HOOK.mixOk); // 정기 모임: 여성이 홀수로 남으면 잡복(여+상위 남자 vs 남+남)도 허용해 코트를 최대한 채운다
      for (; kSel >= 1; kSel--) {
        const need = kSel * 4;
        const ideal = need * Wav.length / avail.length; // 동률이면 성별 비율에 가까운 분할
        const cands = [];
        if (TYPES) { // 경기 종류를 뺐을 때: 허용된 종류로 담을 수 있는 여성 수만 후보로 (전부 고른 기본 생성은 아래의 기존 경로 그대로)
          let forceFF = false; if (ffForce) for (let t = 4; t <= Wav.length && !forceFF; t++) if (need - t >= 0 && need - t <= Mav.length && typePlan(t, kSel, TYPES, true)?.ff) forceFF = true; // 여복을 넣으면 고른 종류로 코트를 다 못 채우는 경우엔 강제하지 않는다 (빈 코트 > 여복 최소)
          for (let t = forceFF ? 4 : 0; t <= Wav.length; t++) { if (need - t < 0 || need - t > Mav.length) continue;
            for (const asFF of (ffPossible && t >= 4 ? [false, true] : [false])) { const plan = typePlan(t, kSel, TYPES, asFF); if (!plan || (asFF && !plan.ff) || (forceFF && !plan.ff)) continue;
              const M = Mav.slice(0, need - t).map((p) => p.id); const sum = Wav.slice(0, t).reduce((a, p) => a + score(p), 0) + M.reduce((a, id) => a + score(playerById(id)), 0);
              const ffEx = GEN_HOOK.ffMax != null ? Math.max(0, ffDone + plan.ff - GEN_HOOK.ffMax) : 0; // 대회: 여복 경기 수를 넘기는 분할은 다른 방법이 없을 때만
              cands.push({ t, asFF, M, plan, sum: sum - (asFF ? (forceFF ? 1e9 : 150) : 0) + (TYPES.FM && t % 2 ? 300 : 0) + plan.mix3 * 60 + ffEx * 3000, dist: Math.abs(t - ideal) }); } }
        } else
        for (let t = ffForce ? 4 : 0; t <= Wav.length; t += mixOk ? 1 : 2) {
          if (need - t < 0 || need - t > Mav.length) continue;
          const fmOk = !!menFor(t, kSel, false); // 혼복 남자 짝이 안 나오면 여복 코트로 여성을 담는 변형도 후보에 (가점 없이)
          for (const asFF of ((ffPossible || !fmOk) && t >= 4 ? [false, true] : [false])) {
            if (ffCount(t, kSel, asFF) * 4 > t && !(mixOk && t === 4 * kSel - 1)) continue; // 여복 4·혼복 2·잡복 1 로 못 담는 여성 수. 정기 모임은 여 3 + 남 1 코트(여+남 vs 여+여 잡복)도 만들어 코트를 비우지 않는다
            const M = menFor(t, kSel, asFF); if (!M) continue;
            const sum = Wav.slice(0, t).reduce((a, p) => a + score(p), 0) + M.reduce((a, id) => a + score(playerById(id)), 0);
            cands.push({ t, asFF, M, sum: sum - (asFF ? (ffForce ? 1e9 : 150) : 0) + (t % 2 ? 300 : 0) + (t === 4 * kSel - 1 ? 60 : 0), dist: Math.abs(t - ideal) }); // 잡복이 되는 홀수 분할은 200 뒤로 — 혼복 우선, 잡복은 경기 수 공정에 2경기 가까이 유리할 때만 (2경기 뒤진 사람은 urgent·판 점수가 따로 챙긴다)
          }
        }
        if (cands.length) {
          cands.sort((a, b) => a.sum - b.sum || a.dist - b.dist);
          const bestSum = cands[0].sum;
          const near = cands.filter((c) => c.sum - bestSum <= 120); // 경기 수 1 차이(100) 안쪽이면 동급 후보
          pick = near[Math.floor(rng() * near.length)]; break;
        }
      }
      if (!pick) return [];
      const W = Wav.slice(0, pick.t).map((p) => p.id), M = pick.M, wantFF = pick.asFF;
      const kk = Math.floor((W.length + M.length) / 4); if (kk < 1) return [];
      // 2) 구성: 여성 2명씩 혼복 코트(양쪽 1명씩, 남자는 같은 NTRP 짝), 코트가 모자라면 여성 4명 여복 코트, 나머지는 남복 코트. 여러 번 섞어 파트너·상대 중복 최소 조합 선택
      const totalCost = (cs) => cs.reduce((a, c) => a + courtCost(c), 0);
      let best = null, bestCost = Infinity;
      for (let t = 0; t < 40; t++) {
        // 무작위 초기 배치: 남성은 혼복을 덜 한 사람이 뒤(=먼저 뽑히는 쪽)에 오도록 정렬 → 혼복 코트에 우선 배치
        const w = shuffle([...W]).sort((a, b) => typeBias(b) - typeBias(a) + (rng() - 0.5) * 0.5), m = shuffle([...M]).sort((a, b) => typeBias(b) - typeBias(a) + (rng() - 0.5) * 0.5); const courts = []; // 뒤에서부터 여복(여성)·혼복(남성) 코트에 뽑히므로, 그 종류를 덜 한 사람을 뒤에
        if (TYPES) { const P = { ...pick.plan }; if (TYPES.MIX && P.fm === 1 && !P.mix1 && P.mm >= 1 && Wav.length <= 2 && m.length >= 6) { P.fm = 0; P.mix1 = 2; P.mm--; } // 경기 종류를 뺐을 때: 정해 둔 구성대로 앉힌다 (교환 탐색은 같은 성별끼리라 종류가 유지된다). 여성이 2명뿐이면 기본 경로처럼 혼복 1면 대신 잡복 2면
          for (let c = 0; c < P.ff; c++) courts.push([w.pop(), w.pop(), w.pop(), w.pop()]);
          for (let c = 0; c < P.fm; c++) { const x = m.pop(), y = m.pop(); courts.push([w.pop(), x, w.pop(), y]); }
          for (let c = 0; c < P.mix3; c++) courts.push([w.pop(), m.pop(), w.pop(), w.pop()]);
          for (let c = 0; c < P.mix1; c++) { let pi = 0; for (let i = 1; i < m.length; i++) if (NT[m[i]] > NT[m[pi]]) pi = i; const mate = m.splice(pi, 1)[0]; courts.push([w.pop(), mate, m.pop(), m.pop()]); } // 잡복은 여성 + 남은 남자 중 최고 (아래 기본 경로와 같은 원칙)
          for (let c = 0; c < P.mm; c++) courts.push([m.pop(), m.pop(), m.pop(), m.pop()]);
        }
        const ff0 = TYPES ? 0 : ffCount(W.length, kk, wantFF); const three = !TYPES && mixOk && ff0 * 4 > W.length; const ff = three ? ff0 - 1 : ff0; // three = 여성이 4kk−1 명: 여복 (kk−1)면 + 여 3·남 1 코트 1면
        for (let c = 0; c < ff; c++) courts.push([w.pop(), w.pop(), w.pop(), w.pop()]);
        if (!TYPES && mixOk && GEN_HOOK && w.length === 2 && Wav.length <= 2 && kk >= 2 && m.length >= 6) { courts.push([w.pop(), m.pop(), m.pop(), m.pop()]); courts.push([w.pop(), m.pop(), m.pop(), m.pop()]); } // 여성이 2명뿐이면 혼복 1면 대신 잡복 2면 — 남자 6명이 섞인 경기를 하게 (섞인 경기 절반 보장 > 혼복 우선)
        const aside = [];
        while (w.length >= 2 && m.length) { // 혼복: 남자 x 와 같은 NTRP 의 남자 y 를 짝으로 (menEq), 짝이 없으면 남복으로
          const x = m.pop(); let j = m.length - 1;
          if (menEq) { // pairsOf 와 같은 순서로 짝을 고른다: NTRP 가 같은 남자 → (없으면) 미입력 남자. 미입력 남자는 홀수 남은 등급 → 다른 미입력 → 아무나
            j = -1; const cnt = {}; for (const y of m) if (NT[y]) cnt[NT[y]] = (cnt[NT[y]] || 0) + 1;
            const prefs = NT[x] ? [(y) => NT[y] === NT[x], (y) => !NT[y]] : [(y) => NT[y] && cnt[NT[y]] % 2 === 1, (y) => !NT[y], () => true];
            for (const ok of prefs) { for (let i = m.length - 1; i >= 0; i--) if (ok(m[i])) { j = i; break; } if (j >= 0) break; }
          }
          if (j < 0) { aside.push(x); continue; }
          const y = m.splice(j, 1)[0]; courts.push([w.pop(), x, w.pop(), y]);
        }
        if (three && w.length === 3 && m.length + aside.length >= 1) { m.push(...aside); aside.length = 0; courts.push([w.pop(), m.pop(), w.pop(), w.pop()]); } // 여 3 + 남 1: [여, 남] vs [여, 여] — 남자 자리는 고정, 여자끼리 교환 탐색으로 팀 합을 맞춘다
        if (w.length === 1 && mixOk && m.length + aside.length >= 3) {
          m.push(...aside); aside.length = 0;
          let pi = 0; for (let i = 1; i < m.length; i++) if (NT[m[i]] > NT[m[pi]] || (NT[m[i]] === NT[m[pi]] && fmCnt[m[i]] - mmCnt[m[i]] < fmCnt[m[pi]] - mmCnt[m[pi]])) pi = i;
          const partner = m.splice(pi, 1)[0]; courts.push([w.pop(), partner, m.pop(), m.pop()]);
        } // 잡복 초기 배치: 여성은 남은 남성 중 최고 NTRP와 같은 조 (이후 교환 탐색이 NTRP 균형으로 조정)
        if (w.length) continue; // 여성이 남음 → 이 배치는 실패
        m.push(...aside);
        while (courts.length < kk && m.length >= 4) courts.push([m.pop(), m.pop(), m.pop(), m.pop()]);
        if (courts.length < kk || courts.some((c) => c.some((x) => x == null))) continue;
        // 교환 탐색: 같은 성별의 두 자리를 바꿔 비용이 줄면 채택 (파트너·상대 중복, NTRP 불균형 감소; 혼복 남자 NTRP 불일치는 비용이 커서 채택되지 않음)
        const slots = []; courts.forEach((c, ci) => c.forEach((_, pi) => slots.push([ci, pi])));
        let cost = totalCost(courts);
        for (let it = 0; it < 300 && cost > 0; it++) {
          const [c1, p1] = slots[Math.floor(rng() * slots.length)], [c2, p2] = slots[Math.floor(rng() * slots.length)];
          if (c1 === c2 && p1 === p2) continue;
          const x = courts[c1][p1], y = courts[c2][p2]; if (isF[x] !== isF[y]) continue; // 성별이 같아야 종류(남복/여복/혼복) 유지
          const before = courtCost(courts[c1]) + (c1 !== c2 ? courtCost(courts[c2]) : 0);
          courts[c1][p1] = y; courts[c2][p2] = x;
          const after = courtCost(courts[c1]) + (c1 !== c2 ? courtCost(courts[c2]) : 0);
          if (after <= before) cost += after - before; else { courts[c1][p1] = x; courts[c2][p2] = y; }
        }
        if (cost < bestCost) { bestCost = cost; best = courts.map((c) => [...c]); if (cost === 0) break; }
      }
      return best || [];
    };

    const matches = []; let round = 0;
    for (let slot = 0; slot < n; slot++) {
      if (weekly) { const av = availAt(slot); AVG_REMAIN = av.length ? av.reduce((a, p) => a + remainOf(p, slot), 0) / av.length : 0; const mm = av.filter((p) => !p.guest).map((p) => played[p.id]); MIN_MEM = mm.length ? Math.min(...mm) : Infinity; }
      if (GEN_HOOK && slot < GEN_HOOK.fromSlot) { const fx = GEN_HOOK.fixed.filter((m) => m.slot === slot); if (fx.length) { for (const m of fx) matches.push({ id: uid(), phase: 'rot', round, slot, court: m.court, aIds: m.aIds, bIds: m.bIds }); round++; } continue; } // 이미 시작한 시간대는 그대로
      const avail = availAt(slot);
      const used = new Set(); const courts = [];
      for (const f of forced) if (f.slot === slot) { const c = f.build(used); if (!c) throw new Error(`${f.label}을(를) 편성하지 못했습니다 (같은 시간대에 다른 필수 대진과 선수가 겹쳐 인원이 부족합니다).`);
        if (weekly) { // 도착 우선 하드 룰: 이 코트 때문에 아직 안 뛴 사람이 (성별 구성까지 고려해) 자리를 못 얻는데 코트에 이미 뛴 사람이 있거나 코트가 없었으면 다 앉을 수 있었다면, 이 시간대의 강제 코트는 포기한다
          const seatable = (list, kk) => { const Wt = list.filter((p) => isF[p.id]).length, Mt = list.length - Wt; const must = (p) => played[p.id] === 0 || p.guest; const zW = list.filter((p) => must(p) && isF[p.id]).length, zM = list.filter((p) => must(p) && !isF[p.id]).length; if (kk <= 0) return zW + zM === 0; const lo = Math.max(zW, 4 * kk - Mt), hi = Math.min(Wt, 4 * kk - zM); return lo <= hi; }; // kk 코트의 여자 수 합 x 는 0..4kk 중 4kk−1 만 불가 (여복 4·혼복 2·잡복 1·남복 0); 안 뛴 사람 전원이 들어가는 x 가 있는가
          const rest0 = avail.filter((p) => !used.has(p.id)); const k0 = Math.min(courtsAtSlot(s, slot) - courts.length, Math.floor(rest0.length / 4));
          const rest1 = rest0.filter((p) => !c.includes(p.id)); const k1 = Math.min(courtsAtSlot(s, slot) - courts.length - 1, Math.floor(rest1.length / 4));
          if (!seatable(rest1, k1) && (c.some((x) => played[x] > 0) || seatable(rest0, k0))) { f.skipped = true; continue; }
          if (GEN_HOOK.types && 1 + hookCap(rest1, courtsAtSlot(s, slot) - courts.length - 1) < hookCap(rest0, courtsAtSlot(s, slot) - courts.length)) { f.skipped = true; continue; } // 경기 종류를 뺐을 때: 이 코트를 세우면 남은 사람으로 고른 종류의 코트를 못 채우는 경우 (빈 코트 > 상위 남복)
        }
        courts.push(c); c.forEach((x) => used.add(x)); }
      const rest = avail.filter((p) => !used.has(p.id));
      const k = Math.min(courtsAtSlot(s, slot) - courts.length, Math.floor(rest.length / 4));
      if (k >= 1) { let built = buildCourts(rest, k, slot); if (!built.length && menEq) { menEq = false; try { built = buildCourts(rest, k, slot); } finally { menEq = true; } } courts.push(...built); } // 남자 NTRP 동일 규칙으로 코트가 하나도 안 나오면(예: 남자 2명뿐) 그 시간대는 규칙 없이
      if (!courts.length) continue;
      { const seen = new Set(); for (const c of courts) for (const x of c) { if (x == null || seen.has(x)) throw new Error('같은 시간대에 선수가 겹쳤습니다 (내부 오류). 다시 생성하세요.'); seen.add(x); } }
      courts.forEach(([a1, a2, b1, b2], c) => {
        matches.push({ id: uid(), phase: 'rot', round, slot, court: c + 1, aIds: ['p:' + a1, 'p:' + a2], bIds: ['p:' + b1, 'p:' + b2] });
        partner[key(a1, a2)] = (partner[key(a1, a2)] || 0) + 1; partner[key(b1, b2)] = (partner[key(b1, b2)] || 0) + 1;
        for (const x of [a1, a2]) for (const y of [b1, b2]) opp[key(x, y)] = (opp[key(x, y)] || 0) + 1;
        const tp = pairType(a1, a2); if (tp === 'FF' && pairType(b1, b2) === 'FF') ffDone++; const wk = fmWomenKey([a1, a2, b1, b2]); if (wk) fmWomen[wk] = (fmWomen[wk] || 0) + 1; // 여복 = 양쪽 다 여자 둘 (여 3·남 1 잡복은 세지 않는다)
        const ctC = courtTypeOf([a1, a2, b1, b2]); for (const x of [a1, a2, b1, b2]) { played[x]++; lastPlayed[x] = slot; playedSlots[x].add(slot); ctCnt[x][ctC]++; const tpx = GEN_HOOK ? pairType(...([a1, a2].includes(x) ? [a1, a2] : [b1, b2])) : tp; if (tpx === 'FM') fmCnt[x]++; else if (tpx === 'MM') mmCnt[x]++; } // 정기 모임: 자기 조의 종류로 센다 (대회는 기존대로 코트 단위)
      });
      round++;
    }
    if (!matches.length) throw new Error(GEN_HOOK && GEN_HOOK.types ? '고른 경기 종류로 만들 수 있는 경기가 없습니다. 종류를 더 고르거나 참석 구성을 확인해 주세요.' : '배정 가능한 경기가 없습니다. 합류 시각과 종료 시각을 확인하세요.');
    const bad = forced.filter((f) => !f.skipped && !matches.some((m) => m.slot === f.slot)); if (bad.length) throw new Error(`${bad[0].label} 편성 실패`);
    return { groups: [], advance: 0, matches, qualifiers: 0, extraSlots: 0, unitIds: ps.map((p) => 'p:' + p.id), seed, ...(notes.length ? { notes } : {}) };
  }
  function generate(s, units) {
    const ids = units.map((u) => u.id);
    if (ids.length < 2) throw new Error(`${unitLabel()}이(가) 2개 이상 필요합니다.`);
    const matches = []; let groups = []; let advance = 0; let qualifiers = 0;
    if (s.format === 'rr') {
      groups = [ids];
      roundRobin(ids).forEach((pairs, r) => pairs.forEach(([a, b]) => matches.push({ id: uid(), phase: 'rr', group: 0, round: r, aId: a, bId: b })));
    } else if (s.format === 'groups') {
      const gc = Math.max(1, Math.min(s.groupCount, Math.floor(ids.length / 2)));
      groups = Array.from({ length: gc }, () => []);
      ids.forEach((id, i) => { const c = i % (gc * 2); groups[c < gc ? c : gc * 2 - 1 - c].push(id); });
      groups.forEach((g, gi) => roundRobin(g).forEach((pairs, r) => pairs.forEach(([a, b]) => matches.push({ id: uid(), phase: 'group', group: gi, round: r, aId: a, bId: b }))));
      advance = Math.min(s.advance, Math.min(...groups.map((g) => g.length)));
      qualifiers = gc > 1 || advance > 1 ? gc * advance : 0;
      if (qualifiers < 2) qualifiers = 0;
    } else qualifiers = ids.length;

    if (qualifiers >= 2) {
      const size = nextPow2(qualifiers); const order = seedOrder(size);
      const seedSrc = (seed) => s.format === 'groups' ? { type: 'group', g: (seed - 1) % groups.length, pos: Math.floor((seed - 1) / groups.length) } : { type: 'seed', i: seed - 1 };
      let prev = [], rIdx = 0;
      for (let rs = size; rs >= 2; rs /= 2, rIdx++) {
        const cur = [];
        for (let i = 0; i < rs / 2; i++) {
          const m = { id: uid(), phase: 'ko', koRound: rIdx, koSize: rs, koIndex: i, aId: null, bId: null };
          if (rs === size) {
            const sa = order[2 * i], sb = order[2 * i + 1];
            m.aFrom = sa <= qualifiers ? seedSrc(sa) : { type: 'bye' };
            m.bFrom = sb <= qualifiers ? seedSrc(sb) : { type: 'bye' };
            m.bye = m.aFrom.type === 'bye' || m.bFrom.type === 'bye';
          } else { m.aFrom = { type: 'winner', id: prev[2 * i].id }; m.bFrom = { type: 'winner', id: prev[2 * i + 1].id }; }
          cur.push(m);
        }
        matches.push(...cur);
        if (rs === 4 && s.thirdPlace) matches.push({ id: uid(), phase: 'ko', koRound: rIdx + 1, koSize: 2, koIndex: 0, third: true, aFrom: { type: 'loser', id: cur[0].id }, bFrom: { type: 'loser', id: cur[1].id }, aId: null, bId: null });
        prev = cur;
      }
    }
    assignSlots(s, matches);
    return { groups, advance, matches, qualifiers, extraSlots: 0, unitIds: ids };
  }
  function assignSlots(s, matches) {
    const slots = []; const ensure = (i) => { while (slots.length <= i) slots.push({ used: 0, busy: new Set() }); return slots[i]; };
    const koMax = {}; let groupMax = -1;
    const ordered = [
      ...matches.filter((m) => m.phase !== 'ko').sort((a, b) => a.round - b.round || a.group - b.group),
      ...matches.filter((m) => m.phase === 'ko' && !m.bye).sort((a, b) => a.koRound - b.koRound || a.koIndex - b.koIndex),
    ];
    for (const m of ordered) {
      let earliest = 0;
      if (m.phase === 'ko') earliest = (m.koRound === 0 ? groupMax : (koMax[m.koRound - 1] ?? groupMax)) + 1;
      const parts = [m.aId, m.bId].filter(Boolean);
      let i = earliest;
      for (;; i++) { const sl = ensure(i); if (sl.used < s.courts && parts.every((p) => !sl.busy.has(p))) break; }
      const sl = slots[i]; m.slot = i; m.court = sl.used + 1; sl.used++; parts.forEach((p) => sl.busy.add(p));
      if (m.phase !== 'ko') groupMax = Math.max(groupMax, i); else koMax[m.koRound] = Math.max(koMax[m.koRound] ?? -1, i);
    }
  }

  // ================= 결과/순위 =================
  const subCount = () => 1;
  function getResult(mid) {
    const n = subCount(); let r = state.results[mid];
    if (!r || r.length !== n) r = state.results[mid] = Array.from({ length: n }, (_, i) => r?.[i] ?? { a: '', b: '' });
    return r;
  }
  const num = (v) => (v === '' || v == null ? null : Number(v));
  function matchOutcome(m) {
    if (m.bye) return { aw: 0, bw: 0, ag: 0, bg: 0, filled: 0, winner: 'a', winnerId: m.aId, loserId: null };
    const r = getResult(m.id); let aw = 0, bw = 0, ag = 0, bg = 0, filled = 0;
    for (const sub of r) { const a = num(sub.a), b = num(sub.b); if (a == null || b == null) continue; filled++; ag += a; bg += b; if (a > b) aw++; else if (b > a) bw++; }
    const n = r.length; let winner = null;
    if (aw > n / 2) winner = 'a'; else if (bw > n / 2) winner = 'b';
    else if (filled === n) winner = aw > bw ? 'a' : bw > aw ? 'b' : ag > bg ? 'a' : bg > ag ? 'b' : null;
    return { aw, bw, ag, bg, filled, winner, winnerId: winner === 'a' ? m.aId : winner === 'b' ? m.bId : null, loserId: winner === 'a' ? m.bId : winner === 'b' ? m.aId : null };
  }
  function groupStandings(gi) {
    const sch = state.schedule; const ids = sch.groups[gi];
    const rows = Object.fromEntries(ids.map((id) => [id, { id, p: 0, w: 0, l: 0, sw: 0, sl: 0, gf: 0, ga: 0 }]));
    let complete = true;
    for (const m of sch.matches.filter((m) => (m.phase === 'group' || m.phase === 'rr') && m.group === gi)) {
      const o = matchOutcome(m); const A = rows[m.aId], B = rows[m.bId];
      if (!o.winnerId || !A || !B) { complete = false; continue; }
      A.p++; B.p++; A.sw += o.aw; A.sl += o.bw; B.sw += o.bw; B.sl += o.aw; A.gf += o.ag; A.ga += o.bg; B.gf += o.bg; B.ga += o.ag;
      if (o.winner === 'a') { A.w++; B.l++; } else { B.w++; A.l++; }
    }
    const list = Object.values(rows).sort((x, y) => y.w - x.w || (y.sw - y.sl) - (x.sw - x.sl) || (y.gf - y.ga) - (x.gf - x.ga) || y.gf - x.gf || ids.indexOf(x.id) - ids.indexOf(y.id));
    return { list, complete };
  }
  function koLabel(m) { return m.third ? '3·4위전' : `${roundName(m.koSize)}${m.koSize > 2 ? ' ' + (m.koIndex + 1) : ''}`; }
  function resolveSource(src) {
    if (!src) return { id: null, label: '' };
    if (src.type === 'bye') return { id: null, label: '부전승', bye: true };
    if (src.type === 'seed') return { id: state.schedule.unitIds[src.i] ?? null, label: `시드 ${src.i + 1}` };
    if (src.type === 'group') { const st = groupStandings(src.g); return { id: st.complete ? st.list[src.pos]?.id ?? null : null, label: `${GROUP_NAMES[src.g]}조 ${src.pos + 1}위` }; }
    const m = state.schedule.matches.find((x) => x.id === src.id); if (!m) return { id: null, label: '' };
    const o = matchOutcome(m);
    return { id: src.type === 'winner' ? o.winnerId : o.loserId, label: `${koLabel(m)} ${src.type === 'winner' ? '승자' : '패자'}` };
  }
  function resolveKO() {
    const sch = state.schedule; if (!sch) return;
    for (const m of sch.matches.filter((m) => m.phase === 'ko').sort((a, b) => a.koRound - b.koRound || a.koIndex - b.koIndex)) {
      const a = resolveSource(m.aFrom), b = resolveSource(m.bFrom);
      m.aId = m.aManual ?? a.id; m.bId = m.bManual ?? b.id; m.aLabel = a.label; m.bLabel = b.label;
      if (m.bye) { m.aId = a.bye ? m.bId : m.aId; m.bId = null; }
    }
  }
  function conflicts() {
    const bySlot = {}; const bad = new Set();
    for (const m of state.schedule.matches.filter((m) => !m.bye)) (bySlot[m.slot] ??= []).push(m);
    for (const ms of Object.values(bySlot)) {
      const seenU = {}, seenC = {};
      for (const m of ms) {
        const people = m.aPlayers ? [...m.aPlayers, ...m.bPlayers] : [...sideIds(m, 'a'), ...sideIds(m, 'b')];
        for (const u of people.filter(Boolean)) { if (seenU[u]) { bad.add(m.id); bad.add(seenU[u]); } seenU[u] = m.id; }
        if (seenC[m.court]) { bad.add(m.id); bad.add(seenC[m.court]); } seenC[m.court] = m.id;
      }
    }
    return bad;
  }

  // ================= 표시 =================
  function unitHtml(id, fallback) {
    const u = unitById(id);
    if (!u) return `<span class="tbd">${esc(fallback || '미정')}</span>`;
    const mem = unitKind() !== 'single' && u.playerIds.length ? `<div class="sub">${esc(u.playerIds.map(pname).join(' · '))}</div>` : '';
    return `<div><b>${esc(unitName(u))}</b>${mem}</div>`;
  }
  const sideIds = (m, side) => m[side + 'Ids'] ? m[side + 'Ids'].filter(Boolean) : [m[side + 'Id']].filter(Boolean);
  const sideName = (m, side) => sideIds(m, side).map((id) => unitById(id) ? unitName(unitById(id)) : '?').join(' · ');
  const pnameHtml = (id) => { const p = playerById(id); return p ? `<span class="pname ${p.gender === 'F' ? 'f' : 'm'}">${esc(p.name)}</span>` : '<i>미정</i>'; }; // 이름 색으로 남녀 구분
  function sideHtml(m, side) {
    if (m[side + 'Players']) {
      const u = unitById(m[side + 'Id']);
      return `<div><b>${u ? esc(unitName(u)) : '<span class="tbd">미정</span>'}</b><div class="sub">${m[side + 'Players'].map((id) => pnameHtml(id)).join(' · ')}</div></div>`;
    }
    if (!m[side + 'Ids']) return unitHtml(m[side + 'Id'], m[side + 'Label']);
    const ids = m[side + 'Ids'];
    return `<div>${ids.map((id) => { const u = unitById(id); if (!u) return '<span class="tbd">미정</span>'; return u.playerIds?.length === 1 ? `<b>${pnameHtml(u.playerIds[0])}</b>` : `<b>${esc(unitName(u))}</b>`; }).join(' · ')}</div>`;
  }
  function slotTime(i) {
    const s = state.settings; const [h, m] = (s.startTime || '09:00').split(':').map(Number);
    const t = h * 60 + m + i * (s.matchMinutes + s.breakMinutes);
    return `${String(Math.floor(t / 60) % 24).padStart(2, '0')}:${String(t % 60).padStart(2, '0')}`;
  }
  function phaseTag(m) {
    if (m.phase === 'rr') return state.settings.mode === 'team' ? `<span class="tag">팀전 ${m.slot + 1}R</span>` : `<span class="tag">풀리그 ${m.round + 1}R</span>`;
    if (m.phase === 'group') return `<span class="tag">${GROUP_NAMES[m.group]}조 ${m.round + 1}R</span>`;
    if (m.phase === 'extra') return `<span class="tag extra">추가 경기</span>`;
    if (m.phase === 'rot') return `<span class="tag">${m.round + 1}R</span>`;
    return `<span class="tag">${esc(koLabel(m))}</span>`;
  }
  function totalSlots() { const ms = state.schedule.matches.filter((m) => !m.bye); return (ms.length ? Math.max(...ms.map((m) => m.slot)) : -1) + 1 + (state.schedule.extraSlots || 0); }

  // ================= ⑥ 회식 장소 =================
  const VENUE_FIELDS = ['name', 'time', 'addr', 'phone', 'menu', 'note'];
  const venueOf = () => ({ ...{ name: '', time: '', addr: '', phone: '', menu: '', note: '' }, ...(state.settings.venue || {}) });
  const telHref = (p) => 'tel:' + String(p).replace(/[^0-9+]/g, '');
  function renderVenue() {
    const box = $('#venue-view'); if (!box) return;
    const v = venueOf(); const f = $('#form-venue');
    if (f) for (const k of VENUE_FIELDS) { const el = f.elements[k]; if (el) el.value = v[k]; }
    if (!v.name && !v.addr && !v.note) { box.innerHTML = `<p class="hint">${viewOnly ? '회식 장소는 아직 안내되지 않았습니다.' : '아래에서 회식 장소를 입력하세요. 입력한 내용이 대회 화면에 표시됩니다.'}</p>`; return; }
    box.innerHTML = venueCardHtml(v);
  }
  /** 회식 장소 카드 (대회 화면·보관본 공용) */
  function venueCardHtml(v) {
    const q = encodeURIComponent([v.name, v.addr].filter(Boolean).join(' '));
    const row = (label, val, extra = '') => (val ? `<div class="vrow"><span class="vk">${esc(label)}</span><span class="vv">${extra || esc(val)}</span></div>` : '');
    return `<div class="venue-card">
      <div class="venue-head"><svg class="ic"><use href="#i-cup"/></svg><b>${esc(v.name || '회식')}</b>${v.time ? `<span class="venue-time">${esc(v.time)}</span>` : ''}</div>
      ${row('주소', v.addr)}${row('전화', v.phone, `<a href="${esc(telHref(v.phone))}">${esc(v.phone)}</a>`)}${row('메뉴·회비', v.menu)}${row('안내', v.note)}
      <div class="venue-map no-print"><iframe src="https://maps.google.com/maps?q=${q}&z=16&hl=ko&output=embed" title="${esc(v.name || '회식 장소')} 지도" loading="lazy" referrerpolicy="no-referrer-when-downgrade" allowfullscreen></iframe></div>
      <div class="venue-maps no-print">
        <a class="mapbtn" target="_blank" rel="noopener noreferrer" href="https://map.naver.com/p/search/${q}"><svg class="ic"><use href="#i-pin"/></svg>네이버 지도</a>
        <a class="mapbtn" target="_blank" rel="noopener noreferrer" href="https://map.kakao.com/?q=${q}"><svg class="ic"><use href="#i-pin"/></svg>카카오맵</a>
        <a class="mapbtn" target="_blank" rel="noopener noreferrer" href="https://www.google.com/maps/search/?api=1&query=${q}"><svg class="ic"><use href="#i-pin"/></svg>구글 지도</a>
      </div>
      <p class="hint no-print">${v.addr ? '지도와 버튼은 주소 기준입니다.' : '지도와 버튼은 장소 이름 검색 결과입니다.'}</p>
    </div>`;
  }
  $('#form-venue')?.addEventListener('submit', (e) => {
    e.preventDefault(); if (viewOnly) return;
    const fd = new FormData(e.target); const v = {};
    for (const k of VENUE_FIELDS) v[k] = String(fd.get(k) || '').trim().slice(0, k === 'note' ? 200 : k === 'addr' ? 120 : 60);
    state.settings.venue = v; save(); renderTournament(); toast('회식 장소를 저장했습니다 · 게시하기를 누르면 모두에게 반영됩니다');
  });

  function renderHeader() { const admin = document.body.dataset.page === 'admin'; const live = liveTournament(); $('#hdr-title').textContent = [live ? state.settings.name : '', admin ? '관리자' : ''].filter(Boolean).join(' · '); document.title = admin ? '테니스윗 관리자' : '테니스윗'; }
  function render() {
    hydrateSettings();
    renderHeader();
    $$('.inp-minff').forEach((el) => { el.value = state.settings.minWomenDoubles ?? 1; });
    const ap = $('#chk-autopub'); if (ap) ap.checked = localStorage.getItem('tennisweet.autopub') === '1';
    renderPlayers(); renderUnits();
    if (state.schedule) resolveKO();
    renderSchedule(); renderStandings(); renderBracket(); renderVenue(); renderWeeklyView(); renderTournament();
  }
  /** 대회 당일에만: 지금 시각이 이 시간대 안이면 'live', 지났으면 'past', 아니면 '' */
  function slotStatus(i) {
    const s = state.settings; if (!s.date) return '';
    const now = new Date(); const ymd = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    if (ymd !== s.date) return '';
    const cur = now.getHours() * 60 + now.getMinutes(); const t0 = slotStartMin(s, i), t1 = t0 + s.matchMinutes;
    return cur >= t0 && cur < t1 ? 'live' : cur >= t1 ? 'past' : '';
  }
  function matchPeople(m) { return m.aPlayers ? [...m.aPlayers, ...m.bPlayers] : [...sideIds(m, 'a'), ...sideIds(m, 'b')].flatMap((id) => unitById(id)?.playerIds || []); }
  const modeLabel = () => ({ team: '팀전', rotation: '개인전', individual: '고정조 대회' }[state.settings.mode] || '');
  function renderSchedule() {
    const s = state.settings; const view = $('#schedule-view'); const sch = state.schedule;
    $('#mode-badge').textContent = modeLabel(); $('#mode-badge2').textContent = modeLabel();
    $('#print-title').textContent = s.name || '테니스윗 분기 대회';
    const edit = state.editMode && !viewOnly;
    $('#chk-edit').checked = edit; $('#chk-edit').disabled = viewOnly || !sch;
    for (const id of ['#btn-add-match', '#btn-add-slot', '#btn-compact']) $(id).hidden = !edit;
    if (!sch) { view.innerHTML = '<p class="hint">아직 일정표가 없습니다. 팀 구성 탭에서 생성하세요.</p>'; $('#print-meta').textContent = ''; $('#sel-me').innerHTML = ''; return; }
    const ms = sch.matches.filter((m) => !m.bye).sort((a, b) => a.slot - b.slot || a.court - b.court);
    const nSlots = totalSlots(); const bad = conflicts(); const n = subCount();
    $('#print-meta').textContent = `${s.date || ''}  ·  ${s.mode === 'team' ? '팀전' : s.mode === 'rotation' ? '개인전' : '고정조 대회'} ${s.mode === 'individual' && s.discipline === 'singles' ? '단식' : '복식'}  ·  코트 ${s.courts}면  ·  ${slotTime(0)}~${slotTime(nSlots)} (경기 ${ms.length})`;
    // 선수 필터 (모바일에서 내 경기만 보기)
    const sel = $('#sel-me'); const cur = state.meFilter || '';
    const inSched = new Set(ms.flatMap(matchPeople));
    sel.innerHTML = `<option value="">전체 경기</option>${state.players.filter((p) => inSched.has(p.id)).sort((a, b) => a.name.localeCompare(b.name, 'ko')).map((p) => `<option value="${esc(p.id)}" ${p.id === cur ? 'selected' : ''}>${esc(p.name)} 경기만</option>`).join('')}`;
    const unitOpts = (selId) => `<option value="">(미정)</option>${sch.unitIds.map((id) => `<option value="${esc(id)}" ${id === selId ? 'selected' : ''}>${esc(unitName(unitById(id) || { playerIds: [] }))}</option>`).join('')}`;
    const slotOpts = (selI) => Array.from({ length: nSlots }, (_, i) => `<option value="${i}" ${i === selI ? 'selected' : ''}>${slotTime(i)}</option>`).join('');
    const courtOpts = (selC) => Array.from({ length: s.courts }, (_, i) => `<option value="${i + 1}" ${i + 1 === selC ? 'selected' : ''}>${i + 1}코트</option>`).join('');
    const cell = (m, side) => {
      if (!edit) return sideHtml(m, side);
      if (m[side + 'Ids']) return m[side + 'Ids'].map((id, i) => `<select class="ed" data-mid="${esc(m.id)}" data-f="${side}${i}">${unitOpts(id)}</select>`).join('');
      if (m[side + 'Players']) {
        const team = unitById(m[side + 'Id']); const pool = team ? team.playerIds : state.players.map((p) => p.id);
        // 나머지 3명이 정해져 있으면 남복·여복·혼복 종류가 유지되는 선수만 선택지에 표시
        const okFor = (i, cand) => { const t = { aPlayers: [...m.aPlayers], bPlayers: [...m.bPlayers] }; t[side + 'Players'][i] = cand; const mt = matchType(t); return !mt || !mt.mismatch; };
        const popts = (selP, i) => `<option value="">(미정)</option>${pool.filter((id) => id === selP || okFor(i, id)).map((id) => `<option value="${esc(id)}" ${id === selP ? 'selected' : ''}>${esc(pname(id))}</option>`).join('')}`;
        return `<select class="ed" data-mid="${esc(m.id)}" data-f="${side}">${unitOpts(m[side + 'Id'])}</select>` + m[side + 'Players'].map((id, i) => `<select class="ed" data-mid="${esc(m.id)}" data-f="p${side}${i}">${popts(id, i)}</select>`).join('');
      }
      return `<select class="ed" data-mid="${esc(m.id)}" data-f="${side}">${unitOpts(m[side + 'Id'])}</select>${m.phase === 'ko' && m[side + 'Manual'] ? '<div class="sub">수동 지정</div>' : ''}`;
    };
    let html = '<div class="legend"><span class="tag type fm">혼복</span><span class="tag type mm">남복</span><span class="tag type ff">여복</span><span class="sub">카드 왼쪽 띠 색도 같은 뜻</span></div>';
    for (let slot = 0; slot < nSlots; slot++) {
      let rows = ms.filter((m) => m.slot === slot);
      if (cur) rows = rows.filter((m) => matchPeople(m).includes(cur));
      if (!rows.length && !(edit && !cur)) continue;
      const st8 = slotStatus(slot);
      html += `<div class="slot ${st8}"><div class="slot-title"><span class="t">${slotTime(slot)}</span><span class="to">~ ${slotTime(slot + 1)}</span>${rows.length ? '' : ' <span class="sub">(비어 있음)</span>'}${st8 === 'live' ? '<span class="live">진행 중</span>' : ''}</div><div class="cards match-cards">`;
      for (const m of rows) {
        const o = matchOutcome(m); const r = getResult(m.id); const canInput = sideIds(m, 'a').length && sideIds(m, 'b').length && !viewOnly;
        const scores = r.map((sub, i) => `<div class="score">${n > 1 ? `<span class="sub">${i + 1}</span>` : ''}
          <input type="number" min="0" max="${s.maxGames || 6}" inputmode="numeric" data-mid="${esc(m.id)}" data-i="${i}" data-side="a" value="${esc(sub.a)}" aria-label="${esc(sideName(m, 'a') || 'A')} 게임 수" ${canInput ? '' : 'disabled'}><span class="colon">:</span>
          <input type="number" min="0" max="${s.maxGames || 6}" inputmode="numeric" data-mid="${esc(m.id)}" data-i="${i}" data-side="b" value="${esc(sub.b)}" aria-label="${esc(sideName(m, 'b') || 'B')} 게임 수" ${canInput ? '' : 'disabled'}></div>`).join('');
        const res = o.winner ? `<div class="done">${esc(sideName(m, o.winner))} 승${n > 1 ? ` (${o.aw}:${o.bw})` : ''}</div>` : '';
        const clearBtn = !viewOnly && r.some((x) => x.a !== '' || x.b !== '') ? `<button class="small clear-score" data-clear="${esc(m.id)}" title="이 경기 점수 지우기">지우기</button>` : '';
        const mt = m.aPlayers ? matchType(m) : (m.aIds && m.bIds && [...m.aIds, ...m.bIds].every(Boolean) ? matchType({ aPlayers: m.aIds.map((id) => unitById(id)?.playerIds[0]), bPlayers: m.bIds.map((id) => unitById(id)?.playerIds[0]) }) : null);
        const typeTag = mt ? `<span class="tag ${mt.mismatch ? 'bad' : 'type ' + mt.code}">${esc(mt.label)}</span>` : '';
        const warn = (bad.has(m.id) ? '<span class="warn" title="같은 시간대에 참가자 또는 코트가 겹칩니다">⚠ 겹침</span>' : '') + (mt?.mismatch ? '<span class="warn" title="남복·여복·혼복은 양쪽 조 종류가 같아야 합니다">⚠ 종류 불일치</span>' : '') + (!viewOnly && isRot() && fmMenBad(m) ? '<span class="warn" title="혼복은 양쪽 남자 NTRP 가 같아야 합니다 (특별 규칙)">⚠ 남자 NTRP</span>' : '') + (!viewOnly && isRot() && avoidedPartner(m) ? `<span class="warn" title="같은 조 금지 (특별 규칙)">⚠ 금지 조합 ${esc(avoidedPartner(m))}</span>` : '');
        const mine = ''; // '내 경기' 필터는 목록 자체를 걸러서 보여주므로 별도 강조 불필요
        html += `<div class="mcard ${mt && !mt.mismatch ? 't-' + mt.code : ''} ${o.winner ? 'decided' : ''} ${bad.has(m.id) || mt?.mismatch ? 'conflict' : ''} ${mine}" data-card="${esc(m.id)}">
          <div class="mhead">${edit ? `<select class="ed" data-mid="${esc(m.id)}" data-f="slot">${slotOpts(m.slot)}</select><select class="ed" data-mid="${esc(m.id)}" data-f="court">${courtOpts(m.court)}</select>` : `<b class="court">${m.court}<small>코트</small></b>`} ${phaseTag(m)}${typeTag} ${warn}${edit ? `<button class="small x" data-del-match="${esc(m.id)}">삭제</button>` : ''}</div>
          <div class="mbody"><div class="side side-a ${o.winner === 'a' ? 'w' : ''}">${cell(m, 'a')}</div><div class="vs" aria-hidden="true"></div><div class="side side-b ${o.winner === 'b' ? 'w' : ''}">${cell(m, 'b')}</div></div>
          <div class="mfoot">${scores}<span class="res">${res}</span>${clearBtn}</div></div>`;
      }
      html += '</div></div>';
    }
    view.innerHTML = html || '<p class="hint">표시할 경기가 없습니다.</p>';
    renderGamesSummary(ms);
  }
  /** 일정표 아래: 선수별 경기 수 · 남복/여복/혼복 횟수 · 연속 휴식 표 (골고루 참여 확인용) */
  function renderGamesSummary(ms) {
    const box = $('#games-summary'); const games = {};
    ms.forEach((m) => matchPeople(m).filter(Boolean).forEach((id) => (games[id] = (games[id] || 0) + 1)));
    const ps = activePlayers();
    if (!ps.length || !ms.length) { box.innerHTML = ''; return; }
    const counts = ps.map((p) => games[p.id] || 0); const min = Math.min(...counts), max = Math.max(...counts);
    const teamOf = {}; if (state.settings.mode === 'team') state.units.forEach((u) => u.playerIds.forEach((id) => (teamOf[id] = unitName(u))));
    // 종류별 횟수
    const tc = {}; ms.forEach((m) => {
      const mt = m.aPlayers ? matchType(m) : (m.aIds && m.bIds && [...m.aIds, ...m.bIds].every(Boolean) ? matchType({ aPlayers: m.aIds.map((id) => unitById(id)?.playerIds[0]), bPlayers: m.bIds.map((id) => unitById(id)?.playerIds[0]) }) : null);
      if (!mt || mt.mismatch) return;
      matchPeople(m).filter(Boolean).forEach((id) => { (tc[id] ??= { 남복: 0, 여복: 0, 혼복: 0 })[mt.label]++; });
    });
    // 2회 연속 휴식 (참석 가능한 시간대 기준)
    const slotsOf = {}; ms.forEach((m) => matchPeople(m).filter(Boolean).forEach((id) => (slotsOf[id] ??= new Set()).add(m.slot)));
    const nSlotsAll = totalSlots(); const dblRest = {}, triple = {};
    const quad = {};
    for (const p of ps) { let run = 0, playRun = 0; for (let i = 0; i < nSlotsAll; i++) { if (!playerAvailable(p, state.settings, i)) { run = 0; playRun = 0; continue; } if (slotsOf[p.id]?.has(i)) { run = 0; playRun++; if (playRun >= 3) triple[p.id] = (triple[p.id] || 0) + 1; if (playRun >= 4) quad[p.id] = (quad[p.id] || 0) + 1; } else { playRun = 0; run++; if (run >= 2) dblRest[p.id] = (dblRest[p.id] || 0) + 1; } } }
    // 파트너·상대 중복 검사
    const pc = {}, oc = {}; const k2 = (a, b) => (a < b ? a + '|' + b : b + '|' + a);
    ms.forEach((m) => { const A = m.aPlayers || (m.aIds || []).map((id) => unitById(id)?.playerIds[0]), B = m.bPlayers || (m.bIds || []).map((id) => unitById(id)?.playerIds[0]); if (!A || !B || A.some((x) => !x) || B.some((x) => !x)) return;
      if (A.length === 2) pc[k2(A[0], A[1])] = (pc[k2(A[0], A[1])] || 0) + 1; if (B.length === 2) pc[k2(B[0], B[1])] = (pc[k2(B[0], B[1])] || 0) + 1;
      for (const x of A) for (const y of B) oc[k2(x, y)] = (oc[k2(x, y)] || 0) + 1; });
    const repP = Object.entries(pc).filter(([, v]) => v > 1).map(([k]) => k.split('|').map(pname).join('·'));
    const repOPairs = Object.entries(oc).filter(([, v]) => v > 1).map(([k, v]) => ({ ids: k.split('|'), v }));
    const repO = repOPairs.map(({ ids, v }) => ids.map(pname).join(' vs ') + (v > 2 ? ` ×${v}` : ''));
    const womenOnly = repOPairs.length > 0 && repOPairs.every(({ ids }) => ids.every((id) => gOf(id) === 'F'));
    const nWomen = ps.filter((p) => p.gender === 'F').length;
    const sorted = [...ps].sort((a, b) => (games[b.id] || 0) - (games[a.id] || 0) || (teamOf[a.id] || '').localeCompare(teamOf[b.id] || '') || a.name.localeCompare(b.name));
    const team = state.settings.mode === 'team';
    const cell = (v, cls) => `<td class="num ${cls || ''}">${v || '-'}</td>`;
    box.innerHTML = `<h3>인당 경기 수 <span class="sub">(최소 ${min} · 최대 ${max} · 총 ${ms.length}경기${state.schedule?.seed != null ? ` · 생성 #${state.schedule.seed}` : ''})</span></h3>
      <div class="table-wrap"><table class="stand summary"><thead><tr><th>선수</th>${team ? '<th>팀</th>' : ''}<th>합류</th><th class="num">경기</th><th class="num">남복</th><th class="num">여복</th><th class="num">혼복</th><th>비고</th></tr></thead><tbody>
      ${sorted.map((p) => { const g = games[p.id] || 0; const t = tc[p.id] || {}; return `<tr class="${g === max && max !== min ? 'hi' : ''} ${g === min && max !== min ? 'lo' : ''}">
        <td><b class="pname ${p.gender === 'F' ? 'f' : 'm'}">${esc(p.name)}</b></td>${team ? `<td class="sub">${esc(teamOf[p.id] || '')}</td>` : ''}<td class="sub">${esc(p.from || '')}${p.until ? '~' + esc(p.until) : ''}</td>
        <td class="num"><b>${g}</b></td>${cell(t.남복)}${cell(t.여복)}${cell(t.혼복)}<td class="sub">${[dblRest[p.id] ? '⚠ 2회 연속 휴식' : '', quad[p.id] ? '⚠ 4경기 연속' : triple[p.id] ? '3경기 연속' : ''].filter(Boolean).join(' · ')}</td></tr>`; }).join('')}</tbody></table></div>
      ${Object.keys(triple).length ? `<p class="hint">연속 출전 ${Object.keys(triple).length}명: 코트 ${state.settings.courts}면에 참석 ${ps.length}명이면 시간대마다 ${Math.max(0, ps.length - state.settings.courts * 4)}명만 쉬므로, 경기 수를 고르게 맞추려면 연속 출전은 불가피합니다.</p>` : ''}
      ${max - min > 1 ? '<p class="hint">경기 수 차이가 2 이상입니다. 합류 시각 차이 때문이면 정상이며, 그렇지 않으면 현장 편집으로 조정하세요.</p>' : ''}
      ${Object.keys(dblRest).length ? '<p class="hint">⚠ 표시: 참석 가능한 시간대에 2회 연속 쉬는 구간이 있습니다. 인원·성별 구성상 불가피한 경우(예: 19시대 코트 1면)가 아니면 다시 생성하거나 현장 편집으로 조정하세요.</p>' : ''}
      ${!viewOnly && isRot() && specialStatus(ms).length ? `<p class="hint">특별 규칙: ${specialStatus(ms).join(' · ')}</p>` : ''}
      <p class="hint">${repP.length ? `⚠ 같은 파트너 2회: ${esc(repP.join(', '))}` : '✓ 같은 파트너 반복 없음'} · ${repO.length ? `⚠ 같은 상대 2회 이상: ${esc(repO.join(', '))}` : '✓ 같은 상대 반복 없음'}${womenOnly ? ` <span class="sub">(여성 ${nWomen}명이 혼복·여복으로만 만나는 구성상 여성끼리 중복은 불가피)</span>` : ''}</p>`;
  }
  $('#sel-me').addEventListener('change', (e) => { state.meFilter = e.target.value; renderSchedule(); });
  setInterval(() => { if (state.schedule && !document.hidden && slotStatus(0) !== '' || (state.schedule && [...Array(totalSlots()).keys()].some((i) => slotStatus(i)))) renderSchedule(); }, 60000); // 당일 '진행 중' 표시 갱신
  /** 점수 입력 후 해당 카드만 갱신 (전체 재렌더 X → 다음 칸 포커스 유지) */
  function refreshCard(m) {
    const card = $(`#schedule-view .mcard[data-card="${CSS.escape(m.id)}"]`); if (!card) return;
    const o = matchOutcome(m); const n = subCount();
    card.classList.toggle('decided', !!o.winner);
    card.querySelector('.side-a')?.classList.toggle('w', o.winner === 'a');
    card.querySelector('.side-b')?.classList.toggle('w', o.winner === 'b');
    const res = card.querySelector('.res'); if (res) res.innerHTML = o.winner ? `<div class="done">${esc(sideName(m, o.winner))} 승${n > 1 ? ` (${o.aw}:${o.bw})` : ''}</div>` : '';
    const r = getResult(m.id); const has = r.some((x) => x.a !== '' || x.b !== ''); let cb = card.querySelector('.clear-score');
    if (has && !cb && !viewOnly) { cb = document.createElement('button'); cb.className = 'small clear-score'; cb.dataset.clear = m.id; cb.title = '이 경기 점수 지우기'; cb.textContent = '지우기'; card.querySelector('.mfoot').appendChild(cb); }
    if (!has && cb) cb.remove();
    renderStandings(); renderGamesSummary(state.schedule.matches.filter((x) => !x.bye));
  }
  const clampScore = (el) => { const mx = state.settings.maxGames || 6; if (el.value !== '' && Number(el.value) > mx) el.value = String(mx); if (el.value !== '' && Number(el.value) < 0) el.value = '0'; return el.value; };
  $('#schedule-view').addEventListener('input', (e) => { // 타이핑 즉시 저장 (포커스 이동 전에 게시해도 반영)
    const el = e.target; if (!el.dataset?.side) return;
    const m = state.schedule?.matches.find((x) => x.id === el.dataset.mid); if (!m) return;
    getResult(m.id)[+el.dataset.i][el.dataset.side] = clampScore(el); save();
  });
  $('#schedule-view').addEventListener('change', (e) => {
    const el = e.target; const m = state.schedule?.matches.find((x) => x.id === el.dataset.mid); if (!m) return;
    if (el.dataset.side) { getResult(m.id)[+el.dataset.i][el.dataset.side] = clampScore(el); save(); refreshCard(m); scheduleAutoPublish(); return; }
    const f = el.dataset.f;
    if (f === 'slot') m.slot = +el.value; else if (f === 'court') m.court = +el.value;
    else if (/^[ab]\d$/.test(f)) { m[f[0] + 'Ids'][+f[1]] = el.value || null; }
    else if (/^p[ab]\d$/.test(f)) {
      const arr = m[f[1] + 'Players']; const prev = arr[+f[2]]; arr[+f[2]] = el.value || null;
      const mt = matchType(m);
      if (mt?.mismatch) { arr[+f[2]] = prev; alert('경기 종류(남복·여복·혼복)는 양쪽 조가 반드시 같아야 합니다.\n' + mt.label + ' 조합은 편성할 수 없습니다.'); render(); return; }
    }
    else if (f === 'a' || f === 'b') { const v = el.value || null; if (m.phase === 'ko') m[f + 'Manual'] = v; else { m[f + 'Id'] = v; if (m[f + 'Players']) m[f + 'Players'] = [null, null]; } }
    commit();
  });
  $('#schedule-view').addEventListener('click', (e) => {
    const clr = e.target.closest('button[data-clear]');
    if (clr) {
      const m = state.schedule?.matches.find((x) => x.id === clr.dataset.clear); if (!m) return;
      getResult(m.id).forEach((x) => { x.a = ''; x.b = ''; });
      $$(`#schedule-view .mcard[data-card="${CSS.escape(m.id)}"] .score input`).forEach((inp) => (inp.value = ''));
      save(); refreshCard(m); scheduleAutoPublish(); return;
    }
    const del = e.target.closest('button[data-del-match]'); if (!del) return;
    if (!confirm('이 경기를 삭제할까요?')) return;
    state.schedule.matches = state.schedule.matches.filter((m) => m.id !== del.dataset.delMatch); delete state.results[del.dataset.delMatch]; commit();
  });
  $('#chk-edit').addEventListener('change', (e) => { state.editMode = e.target.checked; commit(); });
  $('#btn-clear-results')?.addEventListener('click', () => {
    if (!state.schedule) return;
    const n = Object.values(state.results).flat().filter((x) => x.a !== '' || x.b !== '').length;
    if (!n) { toast('지울 기록이 없습니다'); return; }
    if (!confirm(`입력된 점수 ${n}건을 모두 지웁니다. 일정은 그대로 남습니다. 계속할까요?`)) return;
    state.results = {}; commit(); toast('기록을 모두 지웠습니다 · 게시하기를 눌러야 반영됩니다');
  });
  $('#btn-add-match').addEventListener('click', () => { state.schedule.matches.push(isRot() ? { id: uid(), phase: 'extra', slot: totalSlots() - 1, court: 1, aIds: [null, null], bIds: [null, null] } : state.settings.mode === 'team' ? { id: uid(), phase: 'rr', group: 0, round: 0, slot: totalSlots() - 1, court: 1, aId: null, bId: null, aPlayers: [null, null], bPlayers: [null, null] } : { id: uid(), phase: 'extra', slot: totalSlots() - 1, court: 1, aId: null, bId: null }); commit(); });
  $('#btn-add-slot').addEventListener('click', () => { state.schedule.extraSlots = (state.schedule.extraSlots || 0) + 1; commit(); });
  $('#btn-compact').addEventListener('click', () => {
    const ms = state.schedule.matches.filter((m) => !m.bye); const used = [...new Set(ms.map((m) => m.slot))].sort((a, b) => a - b);
    ms.forEach((m) => (m.slot = used.indexOf(m.slot))); state.schedule.extraSlots = 0; commit();
  });

  /** 공정 순위: 승률 → 경기당 평균 득실 → 승수 → 득게임 (경기 수가 달라도 비교 가능) */
  const winRate = (r) => (r.p ? r.w / r.p : 0), avgDiff = (r) => (r.p ? (r.gf - r.ga) / r.p : 0);
  const fairCmp = (x, y) => winRate(y) - winRate(x) || avgDiff(y) - avgDiff(x) || y.w - x.w || y.gf - x.gf || y.p - x.p;
  const pct = (r) => (r.p ? Math.round(winRate(r) * 100) + '%' : '-'), avgStr = (r) => (r.p ? (avgDiff(r) >= 0 ? '+' : '') + avgDiff(r).toFixed(1) : '-');
  function rotationStandings() {
    const rows = Object.fromEntries(state.schedule.unitIds.map((id) => [id, { id, p: 0, w: 0, l: 0, d: 0, gf: 0, ga: 0 }]));
    for (const m of state.schedule.matches) {
      if (!m.aIds) continue; const o = matchOutcome(m); if (!o.filled) continue;
      const A = sideIds(m, 'a').map((id) => rows[id]).filter(Boolean), B = sideIds(m, 'b').map((id) => rows[id]).filter(Boolean);
      A.forEach((r) => { r.p++; r.gf += o.ag; r.ga += o.bg; if (o.winner === 'a') r.w++; else if (o.winner === 'b') r.l++; else r.d++; });
      B.forEach((r) => { r.p++; r.gf += o.bg; r.ga += o.ag; if (o.winner === 'b') r.w++; else if (o.winner === 'a') r.l++; else r.d++; });
    }
    return Object.values(rows).sort(fairCmp);
  }
  /** 방문자용 순위: 3위까지만 (상세 순위는 관리자 화면) */
  function podiumHtml(list, title, nameOf = (id) => unitName(unitById(id) || { playerIds: [] })) {
    const played = list.filter((r) => r.p > 0);
    if (!played.length) return `<h3>${esc(title)}</h3><p class="hint">아직 입력된 경기 결과가 없습니다. 결과가 게시되면 상위 3명이 표시됩니다.</p>`;
    const top = list.slice(0, 3); const medal = ['🥇', '🥈', '🥉'];
    return `<h3>${esc(title)} <span class="sub">(승률 → 경기당 평균 득실 → 승수)</span></h3>
      <ol class="podium">${top.map((r, i) => `<li class="p${i + 1}"><span class="medal">${medal[i]}</span><span class="pname">${esc(nameOf(r.id))}</span><span class="pstat">${r.w}승 ${r.l}패${r.d ? ` ${r.d}무` : ''} · 승률 ${pct(r)} · 평균 득실 ${avgStr(r)}</span></li>`).join('')}</ol>
      <p class="hint">경기 수·승패 상세는 관리자에게 문의하세요.</p>`;
  }
  function renderStandings() {
    const view = $('#standings-view'); const sch = state.schedule;
    if (sch && isRot() && viewOnly) { view.innerHTML = podiumHtml(rotationStandings(), '개인 순위'); return; }
    if (sch && isRot()) {
      const list = rotationStandings(); const games = {}; sch.matches.forEach((m) => [...sideIds(m, 'a'), ...sideIds(m, 'b')].forEach((id) => (games[id] = (games[id] || 0) + 1)));
      view.innerHTML = '<div class="table-wrap">' + `<h3>개인 순위 <span class="sub">(승률 → 경기당 평균 득실 → 승수 → 득게임)</span></h3><table class="stand"><thead><tr><th class="num">순위</th><th>선수</th><th class="num">경기</th><th class="num">승</th><th class="num">패</th><th class="num">무</th><th class="num">승률</th><th class="num">평균 득실</th><th class="num">득게임</th><th class="num">실게임</th></tr></thead><tbody>
        ${list.map((r, i) => `<tr class="${i === 0 && r.p ? 'rank1' : ''}"><td class="num">${i + 1}</td><td>${unitHtml(r.id)}</td><td class="num">${r.p}<span class="sub">/${games[r.id] || 0}</span></td><td class="num">${r.w}</td><td class="num">${r.l}</td><td class="num">${r.d}</td><td class="num"><b>${pct(r)}</b></td><td class="num">${avgStr(r)}</td><td class="num">${r.gf}</td><td class="num">${r.ga}</td></tr>`).join('')}</tbody></table>` + '</div>';
      return;
    }
    if (!sch || state.settings.format === 'ko') { view.innerHTML = sch ? '<p class="hint">토너먼트 방식은 순위표가 없습니다.</p>' : '<p class="hint">일정표를 먼저 생성하세요.</p>'; return; }
    const team = false;
    const indiv = state.settings.mode === 'team' ? (() => {
      const rows = {}; state.players.forEach((p) => { rows[p.id] = { id: p.id, p: 0, w: 0, l: 0, d: 0, gf: 0, ga: 0 }; });
      const teamOf = {}; state.units.forEach((u) => u.playerIds.forEach((id) => (teamOf[id] = unitName(u))));
      for (const m of sch.matches) { if (!m.aPlayers) continue; const o = matchOutcome(m); if (!o.filled) continue;
        m.aPlayers.filter((id) => rows[id]).forEach((id) => { const r = rows[id]; r.p++; r.gf += o.ag; r.ga += o.bg; if (o.winner === 'a') r.w++; else if (o.winner === 'b') r.l++; else r.d++; });
        m.bPlayers.filter((id) => rows[id]).forEach((id) => { const r = rows[id]; r.p++; r.gf += o.bg; r.ga += o.ag; if (o.winner === 'b') r.w++; else if (o.winner === 'a') r.l++; else r.d++; }); }
      const games = {}; sch.matches.forEach((m) => [...(m.aPlayers || []), ...(m.bPlayers || [])].forEach((id) => (games[id] = (games[id] || 0) + 1)));
      const list = Object.values(rows).filter((r) => games[r.id]).sort(fairCmp);
      if (viewOnly) return podiumHtml(list, '개인 기록 상위 3명', (id) => pname(id));
      return `<h3>개인 기록 <span class="sub">(승률 → 경기당 평균 득실 → 승수)</span></h3><table class="stand"><thead><tr><th class="num">순위</th><th>선수</th><th>팀</th><th class="num">경기</th><th class="num">승</th><th class="num">패</th><th class="num">승률</th><th class="num">평균 득실</th></tr></thead><tbody>
        ${list.map((r, i) => `<tr><td class="num">${i + 1}</td><td>${esc(pname(r.id))}</td><td class="sub">${esc(teamOf[r.id] || '')}</td><td class="num">${r.p}<span class="sub">/${games[r.id]}</span></td><td class="num">${r.w}</td><td class="num">${r.l}</td><td class="num"><b>${pct(r)}</b></td><td class="num">${avgStr(r)}</td></tr>`).join('')}</tbody></table>`;
    })() : '';
    view.innerHTML = '<div class="table-wrap">' + sch.groups.map((g, gi) => {
      const st = groupStandings(gi);
      return `<h3>${sch.groups.length > 1 ? GROUP_NAMES[gi] + '조' : state.settings.mode === 'team' ? '팀 순위 <span class="sub">(복식 승수 → 득실차)</span>' : '풀리그'} ${st.complete ? '<span class="tag">완료</span>' : ''}</h3>
      <table class="stand"><thead><tr><th class="num">순위</th><th>${esc(unitLabel())}</th><th class="num">경기</th><th class="num">승</th><th class="num">패</th>
      ${team ? '<th class="num">세부승</th><th class="num">세부패</th>' : ''}<th class="num">득게임</th><th class="num">실게임</th><th class="num">득실차</th></tr></thead><tbody>
      ${st.list.map((r, i) => `<tr class="${sch.qualifiers && i < sch.advance ? 'rank1' : ''}"><td class="num">${i + 1}</td><td>${unitHtml(r.id)}</td>
        <td class="num">${r.p}</td><td class="num">${r.w}</td><td class="num">${r.l}</td>${team ? `<td class="num">${r.sw}</td><td class="num">${r.sl}</td>` : ''}
        <td class="num">${r.gf}</td><td class="num">${r.ga}</td><td class="num">${r.gf - r.ga}</td></tr>`).join('')}
      </tbody></table>`;
    }).join('') + indiv + '</div>' + (sch.qualifiers ? `<p class="hint">각 조 상위 ${sch.advance}${unitKind() === 'single' ? '명' : '개'}가 본선에 진출합니다. 조 경기가 모두 끝나면 본선 대진이 자동으로 채워집니다.</p>` : '');
  }
  function renderBracket() {
    const view = $('#bracket-view'); const sch = state.schedule;
    const kos = sch?.matches.filter((m) => m.phase === 'ko') || [];
    $('#bracket-title').style.display = kos.length ? '' : 'none';
    if (!kos.length) { view.innerHTML = ''; return; }
    const rounds = {}; kos.filter((m) => !m.third).forEach((m) => (rounds[m.koRound] ??= []).push(m));
    const third = kos.find((m) => m.third);
    const nm = (id, lbl) => unitById(id) ? esc(unitName(unitById(id))) : `<span class="tbd">${esc(lbl || '미정')}</span>`;
    const card = (m) => {
      const o = matchOutcome(m); const r = getResult(m.id);
      const sc = (side) => m.bye ? '' : r.map((s) => s[side] === '' ? '-' : esc(s[side])).join(' ');
      return `<div class="match"><div class="lbl">${esc(koLabel(m))}${m.bye ? ' · 부전승' : m.slot != null ? ` · ${slotTime(m.slot)} ${m.court}코트` : ''}</div>
        <div class="${o.winner === 'a' ? 'w' : ''}"><span>${nm(m.aId, m.aLabel)}</span><span>${sc('a')}</span></div>
        <div class="${o.winner === 'b' ? 'w' : ''}"><span>${m.bye ? '<span class="tbd">부전승</span>' : nm(m.bId, m.bLabel)}</span><span>${sc('b')}</span></div></div>`;
    };
    const keys = Object.keys(rounds).map(Number).sort((a, b) => a - b);
    let html = '<div class="bracket">' + keys.map((r) => `<div class="round"><h4>${esc(roundName(rounds[r][0].koSize))}</h4>${rounds[r].map(card).join('')}</div>`).join('');
    const champ = matchOutcome(rounds[keys[keys.length - 1]][0]).winnerId;
    html += `<div class="round"><h4>우승</h4><div class="match"><div class="${champ ? 'w' : ''}"><span>${champ ? '🏆 ' + nm(champ) : '<span class="tbd">미정</span>'}</span></div></div>
      ${third ? `<h4>3·4위전</h4>${card(third)}` : ''}</div></div>`;
    view.innerHTML = html;
  }

  // ================= 상단 액션 =================
  $('#btn-share').addEventListener('click', makeShareLink);
  $('#btn-export').addEventListener('click', () => {
    if (!assertTypesOk()) return;
    const out = { ...state, settings: pubSettings(state.settings), editMode: false, meFilter: undefined, savedAt: undefined, basePublishedAt: undefined, ghTokenEnc: undefined, publishedAt: new Date().toISOString() };
    state.publishedAt = out.publishedAt; save(); // 이 파일을 게시하면 작업본과 같은 게시본으로 인식
    const blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = 'tournament.json'; a.click();
    toast('tournament.json 저장됨 · 저장소 data/ 에 넣고 push 하면 게시됩니다 (보통은 🚀 게시하기로 충분)', 6000);
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $('#btn-import').addEventListener('click', () => $('#file-import').click());
  $('#file-import').addEventListener('change', async (e) => {
    const f = e.target.files[0]; if (!f) return;
    try {
      const data = JSON.parse(await f.text());
      if (!data.settings || !Array.isArray(data.players)) throw new Error('형식이 올바르지 않습니다.');
      state = normalize(data); await decryptAll(); commit();
    } catch (err) { alert('가져오기 실패: ' + err.message); }
    e.target.value = '';
  });
  $('#btn-print').addEventListener('click', () => window.print());
  // ---- 이미지 저장 (모바일: 인쇄 대신) ----
  /** 외부 스크립트를 눌렀을 때만 불러온다. 같은 태그가 이미 있으면: 로드가 끝났으면(또는 ready() 가 참이면) 바로, 아직 로딩 중이면 그 load/error 를 기다린다. 실패한 태그는 지워서 다음 시도에 다시 받게 한다 */
  function loadScript(src, ready) { return new Promise((res, rej) => { const fail = () => rej(new Error('스크립트 로드 실패')); const ex = document.querySelector(`script[src="${src}"]`); if (ex) { if (ex.dataset.loaded === '1' || (ready && ready())) return res(); ex.addEventListener('load', () => res(), { once: true }); ex.addEventListener('error', fail, { once: true }); return; } const sc = document.createElement('script'); sc.src = src; sc.onload = () => { sc.dataset.loaded = '1'; res(); }; sc.onerror = () => { sc.remove(); fail(); }; document.head.appendChild(sc); }); }
  let lastImageBlob = null;
  async function saveImage() {
    const btn = $('#btn-image'); const label = btn.innerHTML; btn.disabled = true; btn.textContent = '만드는 중…'; let capCourts = false;
    try {
      await loadScript('https://cdnjs.cloudflare.com/ajax/libs/html2canvas/1.4.1/html2canvas.min.js', () => typeof window.html2canvas === 'function');
      const tabEl = $('.tab.active') || $('main');
      const isCourts = tabEl.id === 'tab-courts' && !!$('#ct-view .ct-table'); // 코트 예약 탭: 월 전체 현황표만 담는다 (날짜별 보기·버튼·설정 제외)
      if (isCourts) { capCourts = true; ctSetCapture(true); } // 수정 중 초안·'+' 자리표시·'내 예약만' 흐림 없이 저장된 현황만 그린다 (끝나면 되돌림)
      const target = isCourts ? $('#ct-view') : tabEl;
      const name = isCourts ? '테니스윗 · ' + ($('#tab-courts .ct-head h3')?.textContent.trim() || '코트 예약 현황') : (state.settings.name || '테니스윗') + ' · ' + ($('.tabs button.active')?.textContent.trim() || '');
      // 캡처용 헤더를 임시로 붙임
      const head = document.createElement('div'); head.className = 'capture-head'; head.style.cssText = 'display:flex;align-items:center;gap:10px;padding:10px 14px;font-weight:800;font-size:18px;color:#07452a;';
      const logo = new Image(36, 36); logo.src = 'assets/logo-mark.webp'; logo.alt = ''; logo.style.cssText = 'width:36px;height:36px;border-radius:50%;flex:none;';
      const txt = document.createElement('span'); txt.textContent = name + (!isCourts && state.publishedAt ? `  (${new Date(state.publishedAt).toLocaleString('ko-KR')} 게시)` : '');
      head.append(logo, txt); target.prepend(head); document.body.classList.add('capturing');
      const legend = isCourts ? $('#tab-courts .ct-legend')?.cloneNode(true) : null; if (legend) { legend.classList.add('capture-legend'); legend.querySelector('.warn')?.remove(); head.after(legend); } // 코트 색 범례·수정 시각을 표 위에
      await Promise.race([logo.decode().catch(() => {}), new Promise((r) => setTimeout(r, 1500))]); // 로고가 그려진 뒤 캡처 (숨은 탭에서는 decode 가 늦을 수 있어 1.5초 상한)
      const canvas = await window.html2canvas(target, { scale: Math.min(2, window.devicePixelRatio || 1) * 1.5, backgroundColor: '#ffffff', useCORS: true, logging: false, windowWidth: Math.max(isCourts ? 1200 : 720, target.scrollWidth) }); // 코트 표는 넓은 화면 배치(요일 가로)로 그린다
      document.body.classList.remove('capturing'); head.remove(); legend?.remove();
      const blob = await new Promise((r) => canvas.toBlob(r, 'image/png')); lastImageBlob = blob;
      const url = URL.createObjectURL(blob);
      const fileBase = (isCourts ? `테니스윗_코트예약_${C.month}` : (state.settings.name || 'tennisweet')).replace(/\s+/g, '_');
      const file = new File([blob], fileBase + '.png', { type: 'image/png' });
      const canShare = !!(navigator.canShare && navigator.canShare({ files: [file] }));
      const img = $('#image-out'); img.src = url; $('#image-download').href = url; $('#image-download').download = fileBase + '.png';
      $('#image-share').hidden = !canShare; $('#image-modal').hidden = false;
      if (canShare) { $('#image-share').onclick = async () => { try { await navigator.share({ files: [file], title: name }); } catch {} }; }
    } catch (e) { alert('이미지를 만들지 못했습니다: ' + e.message); document.body.classList.remove('capturing'); $('.capture-head')?.remove(); $('.capture-legend')?.remove(); }
    finally { if (capCourts) ctSetCapture(false); btn.disabled = false; btn.innerHTML = label; }
  }
  $('#btn-image')?.addEventListener('click', saveImage);
  $('#image-close')?.addEventListener('click', () => { $('#image-modal').hidden = true; });
  $('#image-modal')?.addEventListener('click', (e) => { if (e.target.id === 'image-modal') $('#image-modal').hidden = true; });
  $('#btn-reset').addEventListener('click', () => {
    if (!confirm('모든 설정·참가자·결과를 지웁니다. 계속할까요? (먼저 내보내기를 권장)')) return;
    state = emptyState(); save(); forgetToken(); render(); showTab('players');
  });

  // ================= 게시본 (저장소 data/tournament.json) =================
  const EDITOR_FLAG = 'tennisweet.editor';
  async function loadPublished() {
    if (WK_MOCK) { const m = wkMock.get('data/tournament.json'); if (m) return m; } // 로컬: 모의 게시본이 있으면 그것을
    try { const res = await fetch('data/tournament.json?_=' + Date.now(), { cache: 'no-store' }); if (!res.ok) return null; return await res.json(); } catch { return null; } // CDN 캐시 우회
  }
  function toast(msg, ms = 3500) { const t = $('#toast'); if (!t) return; t.textContent = msg; t.hidden = false; clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), ms); }

  // ================= 게시하기 (GitHub Contents API 로 data/tournament.json 커밋) =================
  const GH = { owner: 'koozinsong', repo: 'tennisweet', path: 'data/tournament.json', branches: ['main', 'gh-pages'] }; // main = 원본, gh-pages = 서빙 중인 사본(즉시 반영용)
  const TOKEN_KEY = 'tennisweet.ghtokenEnc';
  async function loadToken() { const enc = localStorage.getItem(TOKEN_KEY); if (!enc || !adminKey) return null; try { return await decStr(enc); } catch { return null; } }
  async function saveToken(tok) { localStorage.setItem(TOKEN_KEY, await encStr(tok.trim())); }
  function forgetToken() { localStorage.removeItem(TOKEN_KEY); }
  /** 게시본에 암호화되어 실린 토큰(ghTokenEnc)을 이 기기에 가져옴 — 관리자 비밀번호만 있으면 다른 기기에서도 바로 게시 가능 */
  async function syncTokenFromPublished(pub) {
    if (!adminKey || !pub?.ghTokenEnc || localStorage.getItem(TOKEN_KEY)) return false;
    try { const tok = await decStr(pub.ghTokenEnc); if (/^(github_pat_|ghp_)/.test(tok)) { await saveToken(tok); return true; } } catch {}
    return false;
  }
  function askToken(err) {
    return new Promise((resolve) => {
      const modal = $('#token-modal'), form = $('#token-form'), inp = $('#token-input'), errEl = $('#token-err');
      const opener = document.activeElement;
      errEl.textContent = err || ''; inp.value = ''; modal.hidden = false; inp.focus();
      const onKey = (e) => { if (e.key === 'Escape') done(null); };
      document.addEventListener('keydown', onKey);
      const done = (v) => { modal.hidden = true; form.onsubmit = null; $('#token-cancel').onclick = null; $('#token-forget').onclick = null; document.removeEventListener('keydown', onKey); opener?.focus?.(); resolve(v); };
      form.onsubmit = (e) => { e.preventDefault(); const v = inp.value.trim(); if (!/^(github_pat_|ghp_)/.test(v)) { errEl.textContent = '토큰 형식이 아닙니다 (github_pat_… 또는 ghp_…).'; return; } done(v); };
      $('#token-cancel').onclick = () => done(null);
      $('#token-forget').onclick = () => { forgetToken(); errEl.textContent = '저장된 토큰을 삭제했습니다.'; };
    });
  }
  const ghHeaders = (tok) => ({ Authorization: 'Bearer ' + tok, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' });
  const b64utf8 = (str) => b64(new TextEncoder().encode(str));
  /** 한 브랜치에 파일 커밋 (있으면 sha 포함 갱신, 없으면 생성). 409/422 충돌 시 sha 재조회 후 1회 재시도 */
  /** opts.base = 이 작업본이 기준으로 삼은 게시본의 publishedAt. 원본의 publishedAt 이 그보다 새로우면(다른 기기 게시) CONFLICT — opts.overwrite 면 무시 */
  async function ghPutFile(tok, branch, content, message, opts = {}) {
    const url = `https://api.github.com/repos/${GH.owner}/${GH.repo}/contents/${opts.path || GH.path}`;
    const utf8 = (b64s) => new TextDecoder().decode(unb64(b64s.replace(/\n/g, '')));
    for (let attempt = 0; attempt < 2; attempt++) {
      const cur = await fetch(`${url}?ref=${branch}&_=${Date.now()}`, { headers: ghHeaders(tok), cache: 'no-store' });
      if (cur.status === 401) throw Object.assign(new Error('AUTH'), { status: 401 });
      if (cur.status === 403) { const b = await cur.json().catch(() => ({})); if (/rate limit|abuse|secondary/i.test(b.message || '')) throw new Error(`GitHub 요청 제한 (잠시 후 다시 시도): ${b.message}`); throw Object.assign(new Error('AUTH'), { status: 403 }); }
      if (cur.status !== 200 && cur.status !== 404) throw new Error(`${branch} 조회 실패 (${cur.status})`);
      const curBody = cur.status === 200 ? await cur.json() : null; const sha = curBody?.sha;
      if (opts.expectSha !== undefined && (sha || null) !== (opts.expectSha || null)) throw Object.assign(new Error('STALE'), { sha: sha || null }); // 읽었을 때와 파일이 달라짐 → 호출자가 다시 읽어 적용
      if (opts.base !== undefined && !opts.overwrite && curBody?.content) { // 충돌 검사 (원본 기준)
        let remotePub = null; try { remotePub = JSON.parse(utf8(curBody.content)).publishedAt || null; } catch {}
        if (remotePub && remotePub !== opts.base && (!opts.base || Date.parse(remotePub) > Date.parse(opts.base))) throw Object.assign(new Error('CONFLICT'), { remote: remotePub });
      }
      const res = await fetch(url, { method: 'PUT', headers: { ...ghHeaders(tok), 'Content-Type': 'application/json' }, body: JSON.stringify({ message, content: b64utf8(content), branch, ...(sha ? { sha } : {}) }) });
      if (res.ok) return await res.json();
      const body = await res.json().catch(() => ({}));
      if (res.status === 401) throw Object.assign(new Error('AUTH'), { status: 401 });
      if (res.status === 403 && !/rate limit|abuse|secondary|protected|ruleset/i.test(body.message || '')) throw Object.assign(new Error('AUTH'), { status: 403 }); // 권한 문제만 토큰 문제로
      if (res.status === 404) throw Object.assign(new Error('NOPERM'), { status: 404 }); // 읽기는 되는데 쓰기 404 = 토큰에 이 저장소 쓰기 권한 없음
      if ((res.status === 409 || res.status === 422) && attempt === 0) continue; // 동시 변경 → 재시도
      throw new Error(`${branch} 커밋 실패 (${res.status}) ${body.message || ''}`);
    }
  }
  let publishing = false;
  const bannerAdmin = (extra) => { const el = $('#view-banner-text'); if (el) el.textContent = `✏️ 관리자 모드 (v ${String(window.TENNISWEET_VERSION || '').slice(0, 7)}) · ${extra}`; };
  /** 게시본·공유 링크·내보내기 파일에 싣는 설정: 사람 이름이 들어가는 특별 규칙(혼복 필수 대진·같은 조 금지)은 뺀다 — 게시 파일은 주소만 알면 누구나 열 수 있다. 이 기기의 작업본에는 그대로 남는다 */
  function pubSettings(s) { return { ...s, mustFace: '', avoidPairs: '' }; }
  async function publish(retry = 0, overwrite = false) {
    if (publishing) return; publishing = true; // 중복 클릭 즉시 차단
    const btn = $('#btn-publish'); const label = btn.innerHTML; btn.disabled = true; btn.textContent = '게시 중…';
    let again = false;
    try {
      if (!assertTypesOk()) return;
      if (!state.schedule && !confirm('아직 일정표가 없습니다. 선수·설정만 게시할까요?')) return;
      if (WK_MOCK) { // 로컬 테스트: GitHub 대신 브라우저 모의 저장소에 게시 → 같은 브라우저의 방문자 화면(localhost)에 반영
        const publishedAt = new Date().toISOString(); const out = { ...state, settings: pubSettings(state.settings), editMode: false, meFilter: undefined, savedAt: undefined, basePublishedAt: undefined, publishedAt };
        wkMock.set('data/tournament.json', JSON.parse(JSON.stringify(out))); state.publishedAt = publishedAt; state.basePublishedAt = publishedAt; save();
        toast('로컬 모의 게시 완료 · 이 브라우저의 방문자 화면(localhost:8090)에 반영됩니다. 실제 저장소에는 올라가지 않습니다', 6000); bannerAdmin(`로컬 모의 게시 ${new Date(publishedAt).toLocaleTimeString('ko-KR')} (GitHub 미반영)`); return;
      }
      let tok = await loadToken();
      if (!tok) { tok = await askToken(); if (!tok) { toast('게시를 취소했습니다 (토큰 없음)'); return; } await saveToken(tok); }
      const publishedAt = new Date().toISOString();
      const out = { ...state, settings: pubSettings(state.settings), editMode: false, meFilter: undefined, savedAt: undefined, basePublishedAt: undefined, publishedAt, ghTokenEnc: await encStr(tok) }; // 토큰은 관리자 키로 암호화해 동봉 (다른 기기는 비밀번호만으로 게시 가능)
      const content = JSON.stringify(out, null, 2) + '\n';
      const msg = `게시: ${state.settings.name || '대회'} · ${new Date(publishedAt).toLocaleString('ko-KR')}`;
      const results = []; let mainOk = false;
      for (const br of GH.branches) {
        try { await ghPutFile(tok, br, content, msg, br === 'main' ? { base: state.basePublishedAt || null, overwrite } : {}); results.push(`${br} ✓`); if (br === 'main') mainOk = true; }
        catch (e) {
          if (br === 'main') throw e; // 원본 실패 = 게시 실패
          results.push(`${br} ✗ ${e.message === 'AUTH' || e.message === 'NOPERM' ? '권한 없음' : e.message}`); // 서빙 사본 실패는 Actions 배포(1~2분)로 대체됨
        }
      }
      if (mainOk) { state.publishedAt = publishedAt; state.basePublishedAt = publishedAt; save(); } // 작업본 = 게시본 (새 게시본 확인창 방지)
      toast(`게시 완료 · ${results.join(' · ')}`, 5000);
      bannerAdmin(`방금 게시함 ${new Date(publishedAt).toLocaleTimeString('ko-KR')} · 방문자 화면은 1분 안에 자동 갱신`);
    } catch (e) {
      if (e.message === 'CONFLICT') { // 원본(main)에 내 기준보다 새로운 게시본이 있음 = 다른 기기에서 게시함
        const when = e.remote ? new Date(e.remote).toLocaleString('ko-KR') : '알 수 없음';
        if (confirm(`저장소에 더 새로운 게시본(${when})이 있습니다. 다른 기기에서 게시한 내용을 지금 작업본으로 덮어쓸까요?\n(취소 후 '게시본 불러오기'로 최신을 받아 다시 편집할 수 있습니다)`)) { again = true; overwrite = true; } else toast('게시를 취소했습니다');
      } else if (e.message === 'AUTH' || e.message === 'NOPERM') {
        forgetToken();
        const t2 = await askToken(e.message === 'AUTH' ? '토큰이 거부되었습니다 (만료·오타). 새 토큰을 넣어 주세요.' : '이 토큰으로는 저장소에 쓸 수 없습니다 (Repository access 에 koozinsong/tennisweet, Contents: Read and write 필요). 새 토큰을 넣어 주세요.');
        if (t2 && retry < 2) { await saveToken(t2); again = true; } else toast('게시를 취소했습니다');
      } else alert('게시 실패: ' + e.message + '\n(내보내기 → data/tournament.json 교체 → push 로도 게시할 수 있습니다)');
    } finally { publishing = false; btn.disabled = false; btn.innerHTML = label; }
    if (again) return publish(retry + 1, overwrite);
  }
  $('#btn-publish').addEventListener('contextmenu', (e) => { e.preventDefault(); if (confirm('저장된 GitHub 토큰을 삭제할까요? 다음 게시 때 다시 묻습니다.')) { forgetToken(); toast('토큰을 삭제했습니다'); } }); // 우클릭/길게 누르기 = 토큰 삭제
  $('#btn-publish').addEventListener('click', () => publish());
  // 자동 게시: 스코어 입력 후 3초 지나면 게시 (기기별 설정, localStorage)
  const AUTOPUB_KEY = 'tennisweet.autopub';
  const autoPubOn = () => localStorage.getItem(AUTOPUB_KEY) === '1';
  let autoPubTimer = null;
  function scheduleAutoPublish() { if (!autoPubOn() || viewOnly) return; clearTimeout(autoPubTimer); autoPubTimer = setTimeout(() => { if (!publishing) publish(); }, 3000); }
  $('#chk-autopub')?.addEventListener('change', (e) => { localStorage.setItem(AUTOPUB_KEY, e.target.checked ? '1' : '0'); toast(e.target.checked ? '자동 게시 켜짐 · 스코어 입력 3초 뒤 게시됩니다' : '자동 게시 꺼짐'); });
  const ID_RE = /^[A-Za-z0-9_:.-]{1,40}$/;
  /** 외부에서 온 데이터(공유 링크·가져오기·게시본)의 id 검증: 화면 속성에 들어가므로 형식이 다르면 거부 */
  function assertIds(data) {
    const bad = (v) => v != null && !(typeof v === 'string' && ID_RE.test(v));
    for (const p of data.players || []) { if (bad(p.id)) throw new Error('선수 id 형식 오류'); if (p.pref != null && !['', 'p', 's', 'e'].includes(p.pref)) p.pref = ''; }
    for (const u of data.units || []) { if (bad(u.id)) throw new Error('팀 id 형식 오류'); for (const x of u.playerIds || []) if (bad(x)) throw new Error('팀원 id 형식 오류'); }
    for (const m of data.schedule?.matches || []) {
      for (const v of [m.id, m.aId, m.bId, m.aManual, m.bManual, ...(m.aIds || []), ...(m.bIds || []), ...(m.aPlayers || []), ...(m.bPlayers || [])]) if (bad(v)) throw new Error('경기 id 형식 오류');
      for (const src of [m.aFrom, m.bFrom]) if (src && bad(src.id)) throw new Error('경기 참조 id 형식 오류');
    }
    for (const k of Object.keys(data.results || {})) if (bad(k)) throw new Error('결과 id 형식 오류');
    // 화면에 그대로 들어가는 숫자 필드·스코어는 형식을 강제 (문자열 주입 차단)
    const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Math.max(0, Math.floor(Number(v))) : d);
    for (const m of data.schedule?.matches || []) { for (const k of ['slot', 'court', 'round', 'group', 'koRound', 'koSize', 'koIndex']) if (m[k] != null) m[k] = num(m[k]); if (m.phase != null && !/^[a-z]{1,10}$/.test(String(m.phase))) m.phase = 'extra'; }
    for (const arr of Object.values(data.results || {})) if (Array.isArray(arr)) for (const r of arr) { for (const k of ['a', 'b']) r[k] = /^\d{1,3}$/.test(String(r?.[k] ?? '')) ? String(r[k]) : ''; }
    { const v = data.settings?.venue; const LIM = { name: 60, time: 40, addr: 120, phone: 30, menu: 60, note: 200 }; const out = {}; for (const k of Object.keys(LIM)) out[k] = typeof v?.[k] === 'string' ? v[k].trim().slice(0, LIM[k]) : ''; if (data.settings) data.settings.venue = out; }
    if (data.schedule) { if (data.schedule.notes != null) { data.schedule.notes = Array.isArray(data.schedule.notes) ? data.schedule.notes.filter((x) => typeof x === 'string').map((x) => x.slice(0, 200)).slice(0, 10) : undefined; if (!data.schedule.notes?.length) delete data.schedule.notes; } data.schedule.extraSlots = num(data.schedule.extraSlots); data.schedule.advance = num(data.schedule.advance); if (data.schedule.seed != null) data.schedule.seed = num(data.schedule.seed); }
    return data;
  }
  const normalize = (data) => ({ ...emptyState(), ...assertIds(data), settings: { ...DEFAULT_SETTINGS, ...(data.settings || {}) }, editMode: false });
  /** 게시본을 작업본으로 삼을 때: 기준 버전(basePublishedAt)을 그 게시본의 publishedAt 으로 */
  const fromPublished = (pub) => { const st = normalize(pub); st.basePublishedAt = pub.publishedAt || null; return st; };
  function enterViewOnly(text) {
    viewOnly = true; document.body.classList.add('view-only');
    try { $('#form-settings').inert = true; } catch {}
    const el = $('#view-banner'); if (el) el.hidden = !text; $('#view-banner-text').textContent = text || ''; // 글이 없으면 띠를 숨긴다 (게시본 보기는 띠 없음 — 사용자 요청 10/15)
  }
  function adminLogin() { location.href = 'admin.html?t=' + Date.now(); } // 관리자 페이지로 이동 (캐시된 옛 페이지 방지)
  $('#btn-editor').addEventListener('click', adminLogin);
  $('#btn-leave-editor').addEventListener('click', () => { sessionStorage.removeItem(PW_KEY); location.href = './'; }); // 토큰은 암호화된 채 브라우저에 남김 (초기화·게시 버튼 우클릭으로 삭제)
  $('#btn-load-published').addEventListener('click', async () => {
    const pub = await loadPublished(); if (!pub) { alert('게시본(data/tournament.json)을 찾을 수 없습니다.'); return; }
    if (!confirm('게시본을 불러와 현재 작업본을 덮어씁니다. 계속할까요?')) return;
    state = fromPublished(pub); await decryptAll(); await syncTokenFromPublished(pub); commit();
  });

  // ================= ⑦ 정기 모임 (주간 모임: 관리자가 날짜 생성 → 멤버가 참석 체크 → 누구나 대진 생성 → 완료 체크) =================
  // 데이터는 별도 저장소(tennisweet-data)의 정적 파일. 읽기 = GitHub Pages, 멤버 쓰기 = Apps Script 프록시(토큰은 프록시에만), 관리자 쓰기(날짜 생성) = 관리자 토큰
  const DATA_BASE = 'https://koozinsong.github.io/tennisweet-data/';
  const GH_DATA = { repo: 'tennisweet-data', branch: 'main' };
  const IS_LOCAL = /^(localhost|127\.0\.0\.1)$/.test(location.hostname);
  const WK_MOCK = IS_LOCAL && !/[?&]store=live/.test(location.search); // 로컬 개발: 브라우저 저장소로 흉내 (운영 데이터를 건드리지 않음)
  const PROXY_RE = /^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec$/;
  const TIME_RE = /^\d{2}:\d{2}$/, SESSION_RE = /^\d{4}-\d{2}-\d{2}(?:[a-z]|t[2-9])?$/, MID_RE = /^s\d{1,2}c\d{1,2}$/;
  const fnv1a = (str) => { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; };
  const guestId = (name) => 'g:' + fnv1a(String(name).normalize('NFC').replace(/\s+/g, '')).toString(36); // 같은 이름 게스트는 다음 주에도 같은 id (이력이 이어짐)
  /** 세션 문서에 작업 1건 적용 — 프록시(tools/gas-proxy/Code.gs)의 applyWeeklyOp 와 같은 로직. 둘을 함께 고칠 것 */
  const WK_SCORE_MAX = 6; // 점수(게임 수) 상한 — Code.gs SCORE_MAX 와 동일
  /** 코트 번호 목록 정리: 문자열 배열(각 8자 이내, 최대 8개), 전부 비었으면 null — Code.gs cleanCourtNames 와 동일 */
  const wkCleanCourtNames = (v) => { if (!Array.isArray(v)) return null; const out = v.slice(0, 8).map((x) => String(x ?? '').trim().slice(0, 8)); while (out.length && !out[out.length - 1]) out.pop(); return out.length ? out : null; };
  /** 시간대별 코트 번호 정리: { '19': ['5'], '20': ['5','7','9'] } (키 = 시(0~23), 값 = wkCleanCourtNames), 전부 비었으면 null — Code.gs cleanCourtNamesByHour 와 동일 */
  const wkCleanCourtNamesByHour = (v) => { if (!v || typeof v !== 'object' || Array.isArray(v)) return null; const out = {}; for (const h of Object.keys(v).slice(0, 24)) { if (!/^\d{1,2}$/.test(h) || +h > 23) continue; const names = wkCleanCourtNames(v[h]); if (names) out[String(+h)] = names; } return Object.keys(out).length ? out : null; };
  const WK_COURT_BLOCK = 2; // 코트 예약 단위(시간): 18~20, 20~22 …
  /** 모임 시간의 시각들을 코트 예약 구간(짝수 시 기준 2시간)으로 묶는다. cntAt 을 주면 코트 수가 다른 시각은 따로 나눈다 → [{ key, b:구간 시작, from, to, hours }] */
  function wkCourtBlocks(st, cntAt) { const out = []; for (const h of wkHours(st)) { const b = h - (h % WK_COURT_BLOCK); const last = out[out.length - 1]; if (last && last.b === b && (!cntAt || cntAt(h) === cntAt(last.hours[0]))) last.hours.push(h); else out.push({ b, hours: [h] }); } return out.map((x) => ({ ...x, key: String(cntAt ? x.hours[0] : x.b), from: x.hours[0], to: x.hours[x.hours.length - 1] + 1 })); } // key: 생성 폼은 구간 시작(시작 시각을 바꿔도 입력값 유지), 나뉜 경우는 첫 시각
  const wkParseCourtList = (v) => wkCleanCourtNames(String(v || '').split(/[,，·/\s]+/).map((x) => x.trim()).filter(Boolean)) || [];
  /** 코트 번호 입력값 → op 값: 공통 입력(all)이 있으면 배열, 시간대별 입력이면 전부 같을 때 배열·다르면 { 시: [번호] }, 다 비었으면 null */
  function wkCourtNamesFromForm(hours, getHour, all) { if (all != null) { const a = wkParseCourtList(all); return a.length ? a : null; } const by = {}; for (const h of hours) { const v = getHour(h); if (v == null) continue; const a = wkParseCourtList(v); if (a.length) by[String(h)] = a; } const keys = Object.keys(by); if (!keys.length) return null; const asked = hours.filter((h) => getHour(h) != null); const same = keys.length === asked.length && keys.every((k) => by[k].join('|') === by[keys[0]].join('|')); return same ? by[keys[0]] : by; }
  /** 화면용 코트 라벨: 그 시간대(slot)의 courtNamesByHour → 공통 courtNames → 번호 순 */
  const wkCourtLabel = (s, court, slot) => { let nm = ''; if (slot != null && s?.courtNamesByHour && s.startTime) nm = s.courtNamesByHour[String(Math.floor(slotStartMin(s, slot) / 60))]?.[court - 1] || ''; return nm || s?.courtNames?.[court - 1] || String(court); };
  function applyWeeklyOp(doc, op) {
    const okId = (v) => typeof v === 'string' && ID_RE.test(v);
    if (op.op === 'set' && op.path === 'courtNames') { // 실제 코트 번호 (누구나): 배열 = 모든 시간대 공통, { '19': […], '20': […] } = 시간대별, null = 지움
      const v = op.value; doc.settings = doc.settings || {};
      if (v == null) { delete doc.settings.courtNames; delete doc.settings.courtNamesByHour; }
      else if (Array.isArray(v)) { const names = wkCleanCourtNames(v); if (names) doc.settings.courtNames = names; else delete doc.settings.courtNames; delete doc.settings.courtNamesByHour; }
      else if (typeof v === 'object') { const by = wkCleanCourtNamesByHour(v); if (by) doc.settings.courtNamesByHour = by; else delete doc.settings.courtNamesByHour; delete doc.settings.courtNames; }
      else return { code: 'INVALID' };
    } else if (op.op === 'set') {
      const m = /^(attendance|done|results)\.([A-Za-z0-9_:.-]{1,40})$/.exec(String(op.path || '')); if (!m) return { code: 'INVALID' };
      const coll = m[1], key = m[2]; doc[coll] = doc[coll] || {};
      if (op.value == null) delete doc[coll][key];
      else if (coll === 'attendance') {
        const v = op.value; if (!v || typeof v.n !== 'string' || !v.n.trim() || !['M', 'F'].includes(v.g) || !TIME_RE.test(v.from) || !TIME_RE.test(v.until) || v.from >= v.until) return { code: 'INVALID' };
        if (!doc.attendance[key] && Object.keys(doc.attendance).length >= 80) return { code: 'FULL' }; // 파일 무한 팽창 방지
        doc.attendance[key] = { n: v.n.trim().slice(0, 20), g: v.g, from: v.from, until: v.until, ...(v.guest ? { guest: true } : {}), ...(v.y ? { y: true } : {}), ...(Number.isFinite(v.lv) && v.lv >= 1 && v.lv <= 7 && Math.round(v.lv * 2) === v.lv * 2 ? { lv: v.lv } : {}) }; // y = 양보 (경기 수를 1 적게), lv = 게스트 NTRP (1~7, 0.5 단위)
      } else if (coll === 'done') { if (op.value !== true || !doc.schedule || !(doc.schedule.matches || []).some((x) => x.id === key)) return { code: 'INVALID' }; doc.done[key] = true; }
      else { const v = op.value; if (!v || !Number.isInteger(v.a) || !Number.isInteger(v.b) || v.a < 0 || v.a > WK_SCORE_MAX || v.b < 0 || v.b > WK_SCORE_MAX || !doc.schedule || !(doc.schedule.matches || []).some((x) => x.id === key)) return { code: 'INVALID' }; doc.results[key] = { a: v.a, b: v.b }; doc.done = doc.done || {}; doc.done[key] = true; } // 점수(게임 수 0~6)를 넣으면 완료로도 표시
    } else if (op.op === 'generate') {
      if ((op.base | 0) !== (doc.rev | 0)) return { code: 'STALE' };
      const v = op.value;
      if (v == null) { doc.schedule = null; doc.done = {}; doc.results = {}; }
      else {
        if (!v || !Array.isArray(v.matches) || v.matches.length > 64) return { code: 'INVALID' };
        for (const x of v.matches) if (!x || !MID_RE.test(String(x.id)) || !Number.isInteger(x.slot) || !Number.isInteger(x.court) || ![x.aIds, x.bIds].every((a) => Array.isArray(a) && a.length === 2 && a.every(okId))) return { code: 'INVALID' };
        doc.schedule = { seed: v.seed | 0, gen: v.gen | 0, fromSlot: v.fromSlot | 0, inputHash: String(v.inputHash || '').slice(0, 16), at: String(v.at || '').slice(0, 30), by: String(v.by || '').slice(0, 20), matches: v.matches.map((x) => ({ id: x.id, slot: x.slot, court: x.court, aIds: x.aIds, bIds: x.bIds })) };
        const fs = v.fromSlot | 0; const keep = new Set(fs > 0 ? v.matches.filter((x) => (x.slot | 0) < fs).map((x) => x.id) : []); // 전체 재편성(다시 섞기)은 완료 표시를 모두 비우고, 남은 시간대만 다시 짠 경우는 그대로 둔 시간대의 완료만 남긴다 (경기 id 가 s{slot}c{court} 로 재사용되므로)
        doc.done = doc.done || {}; for (const k of Object.keys(doc.done)) if (!keep.has(k)) delete doc.done[k];
        doc.results = doc.results || {}; for (const k of Object.keys(doc.results)) if (!keep.has(k)) delete doc.results[k]; // 점수도 같은 규칙
      }
    } else if (op.op === 'edit') { // 조 조정: 지정한 경기(최대 4개)의 양쪽 조를 통째로 교체. 같은 시간대 중복 출전 금지, 완료 표시는 그대로
      if ((op.base | 0) !== (doc.rev | 0)) return { code: 'STALE' };
      const ms = doc.schedule && Array.isArray(doc.schedule.matches) ? doc.schedule.matches : null; if (!ms) return { code: 'INVALID' };
      const list = Array.isArray(op.value) ? op.value : [op.value]; if (!list.length || list.length > 4) return { code: 'INVALID' };
      if (op.prev != null) { // 조 조정은 '내가 본 팀'이 그대로일 때만 적용 (base 는 폴링·앞 응답으로 이미 최신일 수 있어 그것만으로는 타인의 변경을 못 잡는다)
        if (typeof op.prev !== 'object' || Array.isArray(op.prev)) return { code: 'INVALID' };
        for (const e of list) { const pv = e && op.prev[e.id]; const m = e && ms.find((x) => x.id === e.id); if (!m || !Array.isArray(pv) || pv.length !== 2 || !pv.every((a) => Array.isArray(a) && a.length === 2 && a.every(okId))) return { code: 'INVALID' }; if (m.aIds.join() !== pv[0].join() || m.bIds.join() !== pv[1].join()) return { code: 'STALE' }; }
      }
      const next = ms.map((m) => ({ id: m.id, slot: m.slot, court: m.court, aIds: m.aIds.slice(), bIds: m.bIds.slice() }));
      for (const e of list) { const m = e && next.find((x) => x.id === e.id); if (!m || ![e.aIds, e.bIds].every((a) => Array.isArray(a) && a.length === 2 && a.every(okId))) return { code: 'INVALID' }; if (new Set([...e.aIds, ...e.bIds]).size !== 4) return { code: 'INVALID' }; m.aIds = [e.aIds[0], e.aIds[1]]; m.bIds = [e.bIds[0], e.bIds[1]]; }
      for (const e of list) { const m = next.find((x) => x.id === e.id); const seen = new Set(); for (const x of next) { if (x.slot !== m.slot) continue; for (const id of [...x.aIds, ...x.bIds]) { if (seen.has(id)) return { code: 'INVALID' }; seen.add(id); } } }
      const late = TOUR_ID_RE.test(String(doc.id || '')) && Date.parse(String(doc.date) + 'T00:00:00+09:00') + 86400000 <= Date.now(); if (op.keep && !late) return { code: 'STALE' }; /* '점수 유지'(keep)로 보낸 조 최종 수정은 받는 쪽도 대회 날이 지났다고 볼 때만 적용한다 (기기 시계가 앞서 있어도 점수를 지우지 않게) */ doc.schedule.matches = next; doc.results = doc.results || {}; if (!late) for (const e of list) delete doc.results[e.id]; // 조가 바뀐 경기의 점수는 지운다 (완료 표시는 그대로). 대회 날이 지난 뒤의 조 최종 수정은 점수도 그대로 둔다 (실제로 뛴 조로 바로잡는 것)
    } else if (op.op === 'tour-set') { // 대회 정보 수정 (대진표 비밀번호): 이름·방식·팀 수·팀 이름·회식·팀 구성·시간·코트. 시간·코트·방식·팀 수가 바뀌면 대진·완료·점수를 비운다 (팀 구성·이름·회식만 바꾸면 그대로)
      if (!TOUR_ID_RE.test(String(doc.id || '')) || !doc.tour || typeof doc.tour !== 'object') return { code: 'INVALID' };
      if ((op.base | 0) !== (doc.rev | 0)) return { code: 'STALE' };
      const v = op.value; if (!v || typeof v !== 'object' || Array.isArray(v)) return { code: 'INVALID' };
      const cur = doc.tour; const has = (k) => Object.prototype.hasOwnProperty.call(v, k); const pick = (k) => (has(k) ? v[k] : cur[k]);
      const sameShape = pick('mode') === cur.mode && (cur.mode === 'rotation' || pick('teamCount') === cur.teamCount); // 방식·팀 수가 그대로면 팀 구성을 유지 (개인전은 팀 수를 보지 않는다)
      const meta = tourMeta({ name: pick('name'), mode: pick('mode'), teamCount: pick('teamCount'), teamNames: pick('teamNames'), venue: pick('venue'), teams: has('teams') ? v.teams : sameShape ? cur.teams : null }); if (!meta) return { code: 'INVALID' };
      let st = doc.settings || {}; if (has('settings')) { st = tourSettings(v.settings); if (!st) return { code: 'INVALID' }; }
      const shape = (s) => [s.startTime, s.endTime, s.matchMinutes, s.courts, JSON.stringify(s.courtsByHour || null)].join('|');
      const reset = !sameShape || shape(st) !== shape(doc.settings || {});
      doc.tour = meta; doc.settings = st; if (reset) { doc.schedule = null; doc.done = {}; doc.results = {}; }
    } else if (op.op === 'tour-archive') { // 결과 보관 (대진표 비밀번호): true = 대회를 닫아 점수·참가·대진을 더 고칠 수 없게, false = 보관 취소. 둘 다 대회 후 7일 안 (closed 규칙)
      if (!TOUR_ID_RE.test(String(doc.id || '')) || !doc.tour || typeof doc.tour !== 'object' || typeof op.value !== 'boolean' || doc.deleted) return { code: 'INVALID' }; // 목록에서 뺀 대회(deleted)는 보관·취소 불가
      if ((op.base | 0) !== (doc.rev | 0)) return { code: 'STALE' };
      if (op.value && !(doc.schedule && Array.isArray(doc.schedule.matches) && doc.schedule.matches.length)) return { code: 'INVALID' }; // 대진이 있어야 보관
      doc.status = op.value ? 'closed' : 'open'; if (op.value) doc.archivedAt = new Date().toISOString(); else delete doc.archivedAt;
    } else return { code: 'INVALID' };
    doc.rev = (doc.rev | 0) + 1; doc.updatedAt = new Date().toISOString();
    return { ok: true };
  }
  // ---- 대회: 정기 모임과 같은 세션 파일에 대회 정보(doc.tour)를 더한 것. 아래 함수들은 Code.gs 의 같은 이름 함수와 본문이 같다. 한쪽을 고치면 다른 쪽도 같이 고칠 것 ----
  const TOUR_ID_RE = /^\d{4}-\d{2}-\d{2}t[2-9]?$/; // 대회 id = 날짜 + 't' (같은 날 정기 모임 파일과 겹치지 않게), 같은 날 둘째 대회부터 t2 … t9
  const TOUR_PER_DAY = 9; // 같은 날짜에 만들 수 있는 대회 수
  /** 그 날짜에 쓸 수 있는 대회 id (첫 대회 = 날짜 + 't', 둘째부터 t2 … t9) */
  function tourIdsOf(date) { const ids = [date + 't']; for (let i = 2; i <= TOUR_PER_DAY; i++) ids.push(date + 't' + i); return ids; }
  /** 같은 날 대회를 가르는 이름 비교용 (앞뒤·연속 공백, 대소문자, 한글 풀어쓰기(NFD) 차이는 무시) */
  function tourNameKey(name) { return String(name == null ? '' : name).normalize('NFC').trim().replace(/\s+/g, ' ').toLowerCase(); }
  /** 같은 날짜의 자리들에서 새 대회(name)가 갈 곳을 정한다. slots = [{ id, listed(목록에 있음), doc(그 자리의 파일 | null) }] — <날짜>t, t2 … 순서.
   *  반환 { same: 같은 이름의 대회가 있는 자리 | null, free: 새 대회를 만들 자리 id | '', repair: [살아 있는데 목록에서만 빠진 대회 문서] }.
   *  같은 이름이 어느 자리에든 있으면 그 대회가 먼저(EXISTS — 두 번 누르기·다시 보내기가 대회를 둘 만들지 않게)이고, 없으면 free 에 만든다.
   *  free = 한 번도 쓰지 않은 자리(파일 없음)가 먼저, 아홉 자리를 다 쓴 뒤에만 목록에서 뺀(deleted)·대회가 아닌 파일의 자리 — 뺀 대회의 파일·옛 링크가 새 대회로 바뀌는 일을 되도록 미룬다 */
  function tourPickSlot(slots, name) {
    const key = tourNameKey(name); let same = null, fresh = '', reuse = ''; const repair = [];
    for (const s of slots) {
      const d = s.doc; const live = !!(d && d.tour && !d.deleted);
      if (live || (d && s.listed)) { if (!same && tourNameKey(d.tour ? d.tour.name : '') === key) same = s; if (live && !s.listed) repair.push(d); }
      else if (d) { if (!reuse) reuse = s.id; } else if (!fresh) fresh = s.id;
    }
    return { same: same, free: fresh || reuse, repair: repair };
  }
  /** 참가자 가져오기: 같은 날 다른 대회의 참석(src)을 새 대회로 옮긴다 — 형식이 맞는 것만, 80명까지. 참석 시간은 새 대회의 시작~종료(st) 안으로 맞추고, 겹치는 시간이 없는 사람은 뺀다 */
  function tourCopyAttendance(src, st) {
    const out = {}; if (!src || typeof src !== 'object' || Array.isArray(src) || !st) return out; let n = 0;
    for (const id of Object.keys(src)) {
      if (n >= 80) break; const v = src[id];
      if (!ID_RE.test(id) || !v || typeof v !== 'object' || typeof v.n !== 'string' || !v.n.trim() || (v.g !== 'M' && v.g !== 'F') || typeof v.from !== 'string' || typeof v.until !== 'string' || !TIME_RE.test(v.from) || !TIME_RE.test(v.until)) continue;
      const from = v.from < st.startTime ? st.startTime : v.from, until = v.until > st.endTime ? st.endTime : v.until; if (!(from < until)) continue;
      const e = { n: v.n.trim().slice(0, 20), g: v.g, from: from, until: until }; if (v.guest) e.guest = true; if (v.y) e.y = true; if (Number.isFinite(v.lv) && v.lv >= 1 && v.lv <= 7 && Math.round(v.lv * 2) === v.lv * 2) e.lv = v.lv;
      out[id] = e; n++;
    }
    return out;
  }
  const TOUR_VENUE_LIM = { name: 60, time: 40, addr: 120, phone: 30, menu: 60, note: 200 }; // 회식 장소 칸별 길이
  const tourNames = wkCleanCourtNames, tourNamesByHour = wkCleanCourtNamesByHour;
  /** 회식 장소 정리 */
  function tourVenue(v) { const o = {}; for (const k of Object.keys(TOUR_VENUE_LIM)) o[k] = v && typeof v[k] === 'string' ? v[k].trim().slice(0, TOUR_VENUE_LIM[k]) : ''; return o; }
  /** 대회 시간·코트 설정 정리 { startTime, endTime, matchMinutes 10~180, breakMinutes 0, courts 1~8, minWomenDoubles(여복 경기 수) 0~20, courtsByHour?, courtNames? | courtNamesByHour? } — 형식이 틀리면 null */
  function tourSettings(st) {
    if (!st || typeof st !== 'object' || Array.isArray(st)) return null;
    const mins = (t) => { const m = /^(\d{2}):(\d{2})$/.exec(String(t || '')); return m && +m[1] <= 23 && +m[2] <= 59 ? +m[1] * 60 + +m[2] : NaN; };
    if (!(mins(st.startTime) < mins(st.endTime))) return null;
    const okInt = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
    if (!okInt(st.matchMinutes, 10, 180) || !okInt(st.courts, 1, 8) || !okInt(st.minWomenDoubles, 0, 20)) return null;
    const out = { startTime: st.startTime, endTime: st.endTime, matchMinutes: st.matchMinutes, breakMinutes: 0, courts: st.courts, minWomenDoubles: st.minWomenDoubles };
    if (st.courtsByHour != null) {
      if (typeof st.courtsByHour !== 'object' || Array.isArray(st.courtsByHour)) return null;
      const cb = {}; for (const h of Object.keys(st.courtsByHour).slice(0, 24)) { const v = st.courtsByHour[h]; if (!/^\d{1,2}$/.test(h) || +h > 23 || !okInt(v, 0, 8)) return null; cb[String(+h)] = v; }
      if (Object.keys(cb).length) out.courtsByHour = cb;
    }
    const slots = Math.floor((mins(st.endTime) - mins(st.startTime)) / st.matchMinutes); const most = Math.max(st.courts, ...Object.values(out.courtsByHour || {})); if (slots * most > 64) return null; // 대진은 64경기까지 저장된다 (시간대 수 × 가장 많은 코트 수)
    const cn = tourNames(st.courtNames), cnh = cn ? null : tourNamesByHour(st.courtNamesByHour); if (cn) out.courtNames = cn; else if (cnh) out.courtNamesByHour = cnh;
    return out;
  }
  /** 대회 정보 정리 { name 1~40자, mode 'rotation'(개인전)|'team'(팀전), teamCount 2~4, teamNames, venue, teams: null | [[참가자 id…] × teamCount] (한 사람은 한 팀에만) } — 틀리면 null */
  function tourMeta(t) {
    if (!t || typeof t !== 'object') return null;
    const name = typeof t.name === 'string' ? t.name.trim().slice(0, 40) : ''; if (!name) return null;
    const mode = t.mode === 'team' ? 'team' : t.mode === 'rotation' ? 'rotation' : ''; if (!mode) return null;
    const n = t.teamCount == null ? 2 : t.teamCount; if (!Number.isInteger(n) || n < 2 || n > 4) return null;
    const teamNames = []; for (let i = 0; i < n; i++) { const x = Array.isArray(t.teamNames) && typeof t.teamNames[i] === 'string' ? t.teamNames[i].trim().slice(0, 12) : ''; teamNames.push(x || (i + 1) + '팀'); }
    let teams = null;
    if (t.teams != null) {
      if (!Array.isArray(t.teams) || t.teams.length !== n) return null; const seen = {}; teams = [];
      for (const list of t.teams) { if (!Array.isArray(list) || list.length > 40) return null; const ids = []; for (const id of list) { if (typeof id !== 'string' || !ID_RE.test(id) || seen[id]) return null; seen[id] = 1; ids.push(id); } teams.push(ids); }
    }
    return { name: name, mode: mode, teamCount: n, teamNames: teamNames, venue: tourVenue(t.venue), teams: teams };
  }
  /** 새 대회 문서. prevRev = 같은 파일이 있었으면 그 rev (멤버 화면의 rev 가 뒤로 가지 않게 이어 간다) */
  function tourNewDoc(id, date, meta, st, prevRev, now) { return { v: 1, id: id, date: date, status: 'open', rev: (prevRev | 0) + 1, tour: meta, settings: st, attendance: {}, schedule: null, done: {}, results: {}, createdAt: now }; }
  /** 대회 목록(index.json 의 tours) 항목 (archived = 결과 보관으로 닫힘) */
  function tourIndexEntry(doc) { const s = doc.settings || {}; return { id: doc.id, date: doc.date, name: doc.tour.name, mode: doc.tour.mode, teamCount: doc.tour.teamCount, startTime: s.startTime, endTime: s.endTime, courts: s.courts | 0, archived: doc.status === 'closed' }; }
  /** 대회 목록 갱신: entry 를 넣거나 바꾸고(removeId 면 그 항목을 뺀다) 다른 칸(sessions·past·levels·proxy)은 그대로 둔다. onlyListed 면 이미 목록에 있는 항목만 바꾼다(수정·보관이 목록에서 뺀 대회를 되살리지 않게). 바뀐 게 없으면 null */
  function tourIndexPut(idx, entry, removeId, now, onlyListed) {
    const cur = idx && typeof idx === 'object' && !Array.isArray(idx) ? idx : { v: 1, sessions: [] };
    const list = (Array.isArray(cur.tours) ? cur.tours : []).filter((x) => x && typeof x === 'object' && TOUR_ID_RE.test(String(x.id || '')));
    const id = entry ? entry.id : removeId; const old = list.find((x) => x.id === id);
    if (entry ? (!old && onlyListed) || (!!old && JSON.stringify(old) === JSON.stringify(entry)) : !old) return null;
    const next = list.filter((x) => x.id !== id); if (entry) next.push(entry);
    next.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0)); // 날짜 최신순, 같은 날짜는 자리 순(t, t2, …)
    cur.v = cur.v || 1; cur.tours = next.slice(0, 120); cur.updatedAt = now; return cur;
  }
  // ---- /tour shared ----
  /** 외부에서 온 세션 문서 검증·정리 (화면 속성에 들어가므로 형식을 강제) */
  function assertWeekly(doc) {
    if (!doc || typeof doc !== 'object' || !SESSION_RE.test(String(doc.id || '')) || !/^\d{4}-\d{2}-\d{2}$/.test(String(doc.date || ''))) throw new Error('세션 형식 오류');
    const att = {}; for (const [k, v] of Object.entries(doc.attendance || {})) { if (!ID_RE.test(k) || !v || typeof v.n !== 'string' || !['M', 'F'].includes(v.g) || !TIME_RE.test(v.from || '') || !TIME_RE.test(v.until || '')) continue; att[k] = { n: v.n.slice(0, 20), g: v.g, from: v.from, until: v.until, ...(v.guest ? { guest: true } : {}), ...(v.y ? { y: true } : {}), ...(Number.isFinite(v.lv) && v.lv >= 1 && v.lv <= 7 && Math.round(v.lv * 2) === v.lv * 2 ? { lv: v.lv } : {}) }; }
    doc.attendance = att;
    if (doc.schedule && typeof doc.schedule === 'object') {
      const ms = (Array.isArray(doc.schedule.matches) ? doc.schedule.matches : []).filter((m) => m && MID_RE.test(String(m.id)) && Number.isInteger(m.slot) && Number.isInteger(m.court) && [m.aIds, m.bIds].every((a) => Array.isArray(a) && a.length === 2 && a.every((x) => typeof x === 'string' && ID_RE.test(x)))).slice(0, 64).map((m) => ({ id: m.id, slot: m.slot, court: m.court, aIds: m.aIds, bIds: m.bIds }));
      doc.schedule = { seed: doc.schedule.seed | 0, gen: doc.schedule.gen | 0, fromSlot: doc.schedule.fromSlot | 0, inputHash: String(doc.schedule.inputHash || '').slice(0, 16), at: String(doc.schedule.at || '').slice(0, 30), by: String(doc.schedule.by || '').slice(0, 20), matches: ms };
    } else doc.schedule = null;
    const dn = {}; for (const k of Object.keys(doc.done || {})) if (MID_RE.test(k) && doc.done[k] === true) dn[k] = true; doc.done = dn;
    const rs = {}; for (const [k, v] of Object.entries(doc.results || {})) if (MID_RE.test(k) && v && Number.isInteger(v.a) && Number.isInteger(v.b) && v.a >= 0 && v.a <= WK_SCORE_MAX && v.b >= 0 && v.b <= WK_SCORE_MAX) rs[k] = { a: v.a, b: v.b }; doc.results = rs; // 경기 기록(점수): 정기 모임도 입력, 게임 수 0~6
    doc.rev = doc.rev | 0; doc.status = doc.status === 'closed' ? 'closed' : 'open';
    const st = { ...(doc.settings || {}) }; for (const k of ['courts', 'matchMinutes', 'breakMinutes', 'minWomenDoubles']) st[k] = Math.max(0, parseInt(st[k], 10) || 0); st.courts = Math.max(1, st.courts); st.matchMinutes = Math.max(5, st.matchMinutes || 30);
    if (!TIME_RE.test(st.startTime || '')) st.startTime = '18:00'; if (!TIME_RE.test(st.endTime || '')) st.endTime = '22:00';
    st.courtNames = wkCleanCourtNames(st.courtNames); if (!st.courtNames) delete st.courtNames; // 실제 코트 번호(예: 5·7코트) — 없으면 1, 2, …
    st.courtNamesByHour = wkCleanCourtNamesByHour(st.courtNamesByHour); if (!st.courtNamesByHour) delete st.courtNamesByHour; // 시간대마다 코트가 다를 때
    if (st.courtsByHour && typeof st.courtsByHour === 'object') { const cb = {}; for (const [h, v] of Object.entries(st.courtsByHour)) if (/^\d{1,2}$/.test(h) && Number.isInteger(v) && v >= 0 && v <= 8) cb[h] = v; st.courtsByHour = Object.keys(cb).length ? cb : undefined; } else delete st.courtsByHour;
    doc.settings = st;
    if (TOUR_ID_RE.test(doc.id)) { const t = doc.tour && typeof doc.tour === 'object' ? doc.tour : {}; doc.tour = tourMeta(t) || tourMeta({ ...t, teams: null }) || tourMeta({ name: '대회', mode: t.mode === 'team' ? 'team' : 'rotation', teamCount: t.teamCount, teamNames: t.teamNames, venue: t.venue }) || tourMeta({ name: '대회', mode: 'rotation' }); } else delete doc.tour; // 대회 정보 (형식이 틀린 칸은 버리고 기본값)
    if (doc.deleted === true && doc.tour) doc.status = 'closed'; else delete doc.deleted; // 목록에서 뺀 대회 (파일은 닫혀 남는다)
    return doc;
  }
  // ---- 저장소 접근: 로컬은 모의(localStorage), 운영은 Pages 정적 파일 + 프록시 ----
  const wkMock = {
    key: 'tennisweet.weekly.mock',
    all() { try { return JSON.parse(localStorage.getItem(this.key) || '{}'); } catch { return {}; } },
    get(path) { const v = this.all()[path]; return v ? JSON.parse(JSON.stringify(v)) : null; },
    set(path, v) { const a = this.all(); if (v == null) delete a[path]; else a[path] = v; localStorage.setItem(this.key, JSON.stringify(a)); },
  };
  // 저장 위치: 지금은 코드 저장소의 data/weekly/… (관리자 토큰으로 main·gh-pages 에 커밋). 프록시를 붙이면 별도 저장소(DATA_BASE)로 옮긴다
  const WK_PATH = (path) => 'data/' + path;
  const wkFresh = {}; // 관리자가 방금 쓴 파일: Pages 반영(약 30초~1분)까지는 읽기보다 이 값을 우선
  const newer = (a, b) => { if (!a) return false; if (!b) return true; if (a.rev != null || b.rev != null) return (a.rev | 0) > (b.rev | 0); return String(a.updatedAt || '') > String(b.updatedAt || ''); };
  async function dataRead(path) {
    if (WK_MOCK) return wkMock.get(path);
    let got = null; try { const r = await fetch(WK_PATH(path) + '?_=' + Date.now(), { cache: 'no-store' }); if (r.ok) got = await r.json(); } catch {}
    const f = wkFresh[path]; if (f && Date.now() - f.t < 5 * 60000 && newer(f.v, got)) return JSON.parse(JSON.stringify(f.v));
    return got;
  }
  /** 관리자 토큰으로 정기 모임 파일 갱신: mutate(json|null) → 새 json (null 이면 중단) */
  async function dataAdminUpdate(path, mutate, msg) {
    if (WK_MOCK) { const next = mutate(wkMock.get(path)); if (next == null) return false; wkMock.set(path, next); return true; }
    let written = null; const ok = await repoAdminUpdate(WK_PATH(path), (cur) => { const next = mutate(cur); if (next != null) written = next; return next; }, msg);
    if (ok && written) wkFresh[path] = { v: JSON.parse(JSON.stringify(written)), t: Date.now() };
    return ok;
  }
  const PROXY_VERSION_NEED = 10; // 이 앱이 기대하는 프록시 코드 버전 (Code.gs PROXY_VERSION): 2 = 비밀번호 검사 + 완료 표시 7일 유예, 3 = 경기 기록(results), 4 = 코트 번호(courtNames), 5 = 코트 예약(op courts → data/courts.json), 6 = 참석의 양보 표시(y), 7 = 게스트 NTRP(lv), 8 = 대회(tour-create·tour-set·tour-archive·tour-del, index.json 의 tours), 9 = 같은 날짜에 대회 여러 개(id <날짜>t, t2 … t9) + 참가자 가져오기(copyFrom), 10 = 대회 조 최종 수정(대회 후 7일까지 edit, 점수 유지) + 지난 대회도 목록에서 빼기(tour-del)
  const WK_PW_HASH = '121986baa49d856d62d3d3b3596650f8b7bad4d0c66f3cdece9adeaa0597985b'; // 대진표 비밀번호 검증값 = PBKDF2-SHA256(비밀번호, 'tennisweet-wk-verify', 120000회). 이 기기에서 비밀번호가 맞는지 확인하는 용도 (공개 값이라 서버 인증에는 쓰지 않는다 — 서버는 WK_KEY_STORE 의 열쇠를 확인). 비밀번호 평문은 코드 어디에도 없다
  const WK_AUTH_KEY = 'tennisweet.wk.auth'; // (옛 방식) 검증값 저장 자리 — 이제 쓰지 않고, 남아 있으면 지운다
  const WK_KEY_STORE = 'tennisweet.wk.key'; // 이 기기에서 비밀번호를 맞추면 저장하는 '열쇠' = PBKDF2-SHA256(비밀번호, 'tennisweet-wk-key', 120000회). 서버(Code.gs)는 SHA-256(열쇠)만 알고 있어, 공개된 코드만으로는 열쇠를 만들 수 없다
  async function wkDeriveHex(pw, salt) { const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']); const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: 120000, hash: 'SHA-256' }, base, 256); return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
  function wkAuthKey() { try { const v = localStorage.getItem(WK_KEY_STORE); return /^[0-9a-f]{64}$/.test(v || '') ? v : null; } catch { return null; } }
  function wkForgetKey() { try { localStorage.removeItem(WK_KEY_STORE); localStorage.removeItem(WK_AUTH_KEY); } catch {} }
  async function wkVerifierHex(pw) { const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']); const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode('tennisweet-wk-verify'), iterations: 120000, hash: 'SHA-256' }, base, 256); return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
  /** 대진 생성·다시 섞기·조 조정에 동봉할 검증값: 관리자는 항상, 멤버는 이 기기에서 비밀번호를 맞춘 적이 있을 때 */
  function wkAuthHash() { return adminKey || wkAuthKey() ? WK_PW_HASH : null; } // 이 기기가 비밀번호를 통과했는가 (관리자는 항상)
  /** 대진표 비밀번호 확인: 없으면 모달로 묻고, 맞으면 기기에 저장. 취소 = false */
  async function wkRequireAuth(what) { // what = 'courts' 면 코트 예약 수정용 안내 (비밀번호는 대진표와 같은 하나)
    if (adminKey || wkAuthKey()) return true;
    const modal = $('#wkpw-modal'), form = $('#wkpw-form'), inp = $('#wkpw-input'), errEl = $('#wkpw-err'); if (!modal) return false;
    { const tt = $('#wkpw-title'), hh = $('#wkpw-hint'); if (tt) tt.textContent = what === 'courts' ? '🎾 수정 비밀번호' : what === 'tour' ? '🏆 대회 비밀번호' : '🎾 대진표 비밀번호'; if (hh) hh.textContent = what === 'tour' ? '대회 만들기·수정·팀 나누기·대진 생성은 비밀번호가 필요합니다 — 대진표 비밀번호와 같습니다. 참가 신청과 점수 기록은 누구나 할 수 있고, 한 번 맞추면 이 기기에서는 다시 묻지 않습니다.' : what === 'courts' ? '코트 예약을 고치려면 비밀번호가 필요합니다 — 대진 생성·조 조정에 쓰는 비밀번호와 같습니다. 보기는 누구나 할 수 있고, 한 번 맞추면 이 기기에서는 다시 묻지 않습니다.' : '대진 생성·다시 섞기·조 조정은 비밀번호가 필요합니다 (코트 예약 수정도 같은 비밀번호). 참석 체크와 완료 표시는 누구나 할 수 있습니다. 한 번 맞추면 이 기기에서는 다시 묻지 않습니다.'; }
    return new Promise((resolve) => {
      const opener = document.activeElement; errEl.textContent = ''; inp.value = ''; modal.hidden = false; inp.focus();
      const onKey = (e) => { if (e.key === 'Escape') done(false); };
      document.addEventListener('keydown', onKey);
      const done = (v) => { modal.hidden = true; form.onsubmit = null; $('#wkpw-cancel').onclick = null; document.removeEventListener('keydown', onKey); opener?.focus?.(); resolve(v); };
      form.onsubmit = async (e) => { e.preventDefault(); const pw = inp.value; if (!pw) return; errEl.textContent = '확인 중…'; const h = await wkVerifierHex(pw); if (h !== WK_PW_HASH) { errEl.textContent = '비밀번호가 맞지 않습니다.'; inp.select(); return; } const key = await wkDeriveHex(pw, 'tennisweet-wk-key'); try { localStorage.setItem(WK_KEY_STORE, key); localStorage.removeItem(WK_AUTH_KEY); } catch {} done(true); };
      $('#wkpw-cancel').onclick = () => done(false);
    });
  }
  const wkCanWrite = () => WK_MOCK || !!adminKey || !!W.index?.proxy; // 저장 수단: 로컬 모의 / 관리자 토큰 / 프록시
  /** 대진표 비밀번호(열쇠)가 필요한 작업: 대진 생성·조 조정·대회 정보 수정·대회의 코트 번호 (Code.gs doPost 와 같은 기준) */
  const wkNeedsKey = (op) => op.op === 'generate' || op.op === 'edit' || op.op === 'tour-set' || op.op === 'tour-archive' || (op.op === 'set' && op.path === 'courtNames' && TOUR_ID_RE.test(String(op.session || '')));
  const WK_DONE_GRACE_DAYS = 7; // 완료 표시는 모임 후 7일까지 (기록이 그날 밤에 끝나지 않으므로)
  const wkDayStart = (doc) => (/^\d{4}-\d{2}-\d{2}$/.test(doc?.date || '') ? Date.parse(doc.date + 'T00:00:00+09:00') : NaN);
  const wkClosed = (doc) => doc?.status === 'closed' || (isFinite(wkDayStart(doc)) && wkDayStart(doc) + 86400000 <= Date.now());
  const wkDoneOpen = (doc) => doc?.status !== 'closed' && !(isFinite(wkDayStart(doc)) && wkDayStart(doc) + 86400000 * (1 + WK_DONE_GRACE_DAYS) <= Date.now()); // 완료 표시 가능 (Code.gs closed() 와 동일 규칙)
  const wkArchOpen = (doc) => !(isFinite(wkDayStart(doc)) && wkDayStart(doc) + 86400000 * (1 + WK_DONE_GRACE_DAYS) <= Date.now()); // 대회 결과 보관·보관 취소: 대회 후 7일까지 (닫힌 대회도 보관 취소는 가능)
  const wkFixOpen = (doc) => TOUR_ID_RE.test(String(doc?.id || '')) && !doc.deleted && wkClosed(doc) && wkDoneOpen(doc) && !!doc.schedule?.matches?.length; /* 대회 조 최종 수정: 대회 날이 지난 뒤 ~ 결과 보관 전(대회 후 7일까지). 점수·완료 표시는 그대로 (Code.gs closed() 와 동일 규칙) */
  const wkEditOpen = (doc) => !wkClosed(doc) || wkFixOpen(doc); /* 조 조정 가능 */
  const wkOpAllowed = (doc, op) => (op?.op === 'tour-archive' ? wkArchOpen(doc) : op?.op === 'edit' ? wkEditOpen(doc) : op?.op === 'set' && /^(done|results)\./.test(String(op.path || '')) ? wkDoneOpen(doc) : !wkClosed(doc)); // 완료 표시·점수는 7일 유예 // 모임 다음날 0시(KST)부터 읽기 전용
  /** 멤버 쓰기: 프록시에 작업 1건 전송 (로컬은 모의 저장소에 직접 적용) */
  async function proxySend(op) {
    if (WK_MOCK) {
      const path = `weekly/sessions/${op.session}.json`; const doc = wkMock.get(path);
      if (!doc) return { ok: false, code: 'NOSESSION' }; if (!wkOpAllowed(doc, op)) return { ok: false, code: 'CLOSED', rev: doc.rev, doc };
      if (wkNeedsKey(op) && !(adminKey || op.key)) return { ok: false, code: 'AUTH', rev: doc.rev, doc }; // 프록시와 같은 검사 (열쇠가 있어야 함)
      const r = applyWeeklyOp(doc, op); if (!r.ok) return { ok: false, code: r.code, rev: doc.rev, doc };
      wkMock.set(path, doc); await new Promise((res) => setTimeout(res, 200));
      if ((op.op === 'tour-set' || op.op === 'tour-archive') && doc.tour) { const nx = tourIndexPut(wkMock.get('weekly/index.json'), tourIndexEntry(doc), null, new Date().toISOString(), true); if (nx) wkMock.set('weekly/index.json', nx); return { ok: true, rev: doc.rev, doc, index: nx || wkMock.get('weekly/index.json') }; } // 프록시와 같게 대회 목록도 맞춘다
      return { ok: true, rev: doc.rev, doc };
    }
    const url = W.index?.proxy;
    if (url) { // 프록시가 있으면 관리자도 프록시로 (프록시 캐시가 최신을 유지하도록). 프록시 장애 시 관리자는 자기 토큰으로
      try { const r = await fetch(url, { method: 'POST', body: JSON.stringify(op), redirect: 'follow' }); const j = await r.json(); const oldProxy = j?.code === 'CLOSED' && j.doc && wkOpAllowed(j.doc, op); if (!(adminKey && (['NETWORK', 'GITHUB', 'BUSY', 'AUTH', 'INVALID'].includes(j?.code) || oldProxy))) { if (oldProxy) j.detail = 'OLD_PROXY'; return j; } } // Content-Type 미지정(text/plain) → preflight 없음. 옛 프록시가 완료 표시 유예를 모르면(CLOSED) 관리자는 직접 저장
      catch (e) { if (!adminKey) return { ok: false, code: 'NETWORK', detail: e.message }; }
    }
    if (adminKey) return adminApplyOp(op); // 관리자: 자기 토큰으로 직접 저장
    return { ok: false, code: 'NOPROXY' };
  }
  /** 관리자가 세션 파일을 직접 만들거나 지운 뒤 프록시 캐시를 맞춘다 */
  async function wkProxyRefresh(id) { const url = !WK_MOCK && W.index?.proxy; if (!url) return; try { await fetch(url, { method: 'POST', body: JSON.stringify({ v: 1, club: 'tennisweet', session: id, op: 'refresh' }), redirect: 'follow' }); } catch {} }
  /** 관리자 토큰으로 세션 파일에 작업 적용 (프록시와 같은 규칙: 마감 검사 → applyWeeklyOp → 커밋, 동시 변경은 다시 읽어 재시도) */
  async function adminApplyOp(op) {
    let fail = null, result = null;
    const ok = await repoAdminUpdate(WK_PATH(`weekly/sessions/${op.session}.json`), (cur) => {
      if (!cur) { fail = { ok: false, code: 'NOSESSION' }; return null; }
      let doc; try { doc = assertWeekly(cur); } catch { fail = { ok: false, code: 'INVALID' }; return null; }
      if (!wkOpAllowed(doc, op)) { fail = { ok: false, code: 'CLOSED', rev: doc.rev, doc }; return null; }
      const r = applyWeeklyOp(doc, op); if (!r.ok) { fail = { ok: false, code: r.code, rev: doc.rev, doc }; return null; }
      result = doc; return doc;
    }, wkCommitMsg(op), { quiet: true });
    if (fail) return fail; if (!ok || !result) return { ok: false, code: 'GITHUB' };
    wkFresh[`weekly/sessions/${op.session}.json`] = { v: JSON.parse(JSON.stringify(result)), t: Date.now() };
    await wkProxyRefresh(op.session); // 프록시 캐시(6시간)에 관리자 저장분을 반영 (멤버 화면이 묵지 않도록)
    let index = null; if ((op.op === 'tour-set' || op.op === 'tour-archive') && result.tour) { const now = new Date().toISOString(); await dataAdminUpdate('weekly/index.json', (cur) => { const nx = tourIndexPut(cur, tourIndexEntry(result), null, now, true); if (nx) index = nx; return nx; }, `대회 ${op.session} 목록 갱신`); } // 이름·방식·시간·코트가 바뀌었으면 목록도 (Code.gs 와 같게)
    return index ? { ok: true, rev: result.rev, doc: result, index } : { ok: true, rev: result.rev, doc: result };
  }
  const wkCommitMsg = (op) => { const who = op.by ? ` by ${String(op.by).slice(0, 20)}` : ''; const pre = `${TOUR_ID_RE.test(String(op.session)) ? '대회' : '정기 모임'} ${op.session}`; if (op.op === 'tour-set') return `${pre} 대회 정보 ${Object.keys(op.value || {}).join(',')}${who}`; if (op.op === 'tour-archive') return `${pre} 결과 보관${op.value ? '' : ' 취소'}${who}`; if (op.op === 'edit') return `${pre} 조 조정 ${(Array.isArray(op.value) ? op.value : [op.value]).map((e) => e && e.id).join(',')}${who}`; return op.op === 'set' ? `${pre} ${op.path}${op.value == null ? ' 삭제' : ''}${who}` : `${pre} 대진 ${op.value ? '#' + (op.value.seed | 0) : '삭제'}${who}`; };
  // ---- 상태 ----
  const W = { index: null, indexErr: '', id: null, doc: null, docErr: '', me: localStorage.getItem('tennisweet.me') || '', edit: null, filter: null, adjust: null, pick: null, busy: false, pending: [], failed: [], srvRev: -1, lastMsg: '', cache: {}, typesOpen: null, typesMem: {}, kind: 'weekly', wid: null, teamEdit: false }; // kind: 지금 화면이 정기 모임('weekly')인지 대회('tour')인지 — 같은 화면(#wk-view)과 상태를 함께 쓴다. wid = 대회를 보는 동안 기억해 두는 정기 모임 id
  const wkUnsent = () => [...W.pending, ...W.failed].filter((op) => op.session === W.id); // 아직 서버가 확인하지 않은 이 모임의 변경 (순서대로)
  /** 서버 문서를 받아들이되, 아직 확인되지 않은 내 변경은 그 위에 다시 얹는다 (화면이 되돌아가지 않도록) */
  function wkAdopt(raw, rev) { let d; try { d = assertWeekly(raw); } catch { return false; } if (d.id !== W.id) return false; const r = rev != null ? rev | 0 : d.rev | 0; W.srvRev = W.doc ? Math.max(W.srvRev, r) : r; for (const op of wkUnsent()) { const c = JSON.parse(JSON.stringify(d)); const r = applyWeeklyOp(c, op.op === 'generate' || op.op === 'edit' || op.op === 'tour-set' || op.op === 'tour-archive' ? { ...op, base: c.rev } : op); if (r.ok) d = c; else if (op.op === 'edit') { W.failed = W.failed.filter((x) => x !== op); W.pending = W.pending.filter((x) => x !== op); } } W.doc = d; return true; } // 서버 문서와 어긋난 조 조정은 버린다 // 지금 보고 있는 모임의 문서만 채택 (다른 모임 응답·전환 경합 방지)
  const ymdOf = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const fmtDate = (ymd) => { const d = new Date(ymd + 'T00:00:00'); return isNaN(d) ? ymd : `${d.getMonth() + 1}/${d.getDate()}(${'일월화수목금토'[d.getDay()]})`; };
  const isToday = (ymd) => ymd === ymdOf();
  const hhmm = (min) => `${String(Math.floor(min / 60)).padStart(2, '0')}:${String(min % 60).padStart(2, '0')}`;
  const wkSessions = () => [...(W.index?.sessions || [])].sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0)); // 날짜순 (지난 모임 → 다가오는 모임)
  function wkDefaultId() { const today = ymdOf(); const list = wkSessions(); const up = list.filter((s) => s.date >= today); return up.length ? up[0].id : list[list.length - 1]?.id || null; } // 오늘 이후 중 가장 가까운 날, 없으면 가장 최근
  const wkSettings = (doc) => ({ ...DEFAULT_SETTINGS, ...(doc?.settings || {}), fmMenEqual: true, mustFace: '', sameNtrpGame: '', avoidPairs: '', date: doc?.date || '' });
  const wkShort = (t) => (String(t).endsWith(':00') ? String(t).slice(0, 2) : String(t)); // '20:00' → '20', '20:30' 은 그대로
  /** 참석 시각 후보: 도착 = 각 시간대 시작, 퇴장 = 각 시간대 끝 (경기 길이 단위 — 코트 가능 시간에 맞춤) */
  const wkArriveTimes = (s) => { const n = maxSlots(s); const out = []; if (isFinite(n)) for (let i = 0; i < n; i++) out.push(hhmm(slotStartMin(s, i))); return out.length ? out : [s.startTime]; };
  const wkLeaveTimes = (s) => { const n = maxSlots(s); const out = []; if (isFinite(n)) for (let i = 0; i < n; i++) out.push(hhmm(slotStartMin(s, i) + s.matchMinutes)); return out.length ? out : [s.endTime]; };
  function wkHours(s) { const a = Math.ceil(toMin(s.startTime) / 60), b = Math.floor(toMin(s.endTime) / 60); const out = []; for (let h = a; h < b; h++) out.push(h); return out; }
  /** 코트 수 표시: 시간대별로 다르면 "18~20시 2면 · 20~22시 3면" */
  function wkCourtsLabel(s) {
    const cb = s.courtsByHour; if (!cb || typeof cb !== 'object') return `코트 ${s.courts}면`;
    const hours = wkHours(s); const parts = []; let i = 0;
    while (i < hours.length) { const v = cb[String(hours[i])] ?? s.courts; let j = i; while (j + 1 < hours.length && (cb[String(hours[j + 1])] ?? s.courts) === v) j++; parts.push(`${hours[i]}~${hours[j] + 1}시 ${v}면`); i = j + 1; }
    return parts.length === 1 ? `코트 ${parts[0].replace(/^\S+ /, '')}` : '코트 ' + parts.join(' · ');
  }
  /** 게스트 구력 → 내부 NTRP (참석 데이터 lv 에 저장, 화면에는 구력만 보인다. 예전에 NTRP 로 넣은 값은 가장 가까운 구간으로 표시만 하고 값은 그대로 둔다) */
  const WK_CAREER = [['1~3년', 2.5], ['4~6년', 3], ['7~9년', 3.5], ['10년 이상', 4]];
  const wkCareerLv = (lv) => (lv <= 2.5 ? 2.5 : lv <= 3 ? 3 : lv <= 3.5 ? 3.5 : 4);
  const wkAttendees = (doc) => Object.entries(doc?.attendance || {}).map(([id, a]) => ({ id, name: a.n, gender: a.g, from: a.from, until: a.until, guest: !!a.guest, yield: !!a.y, lv: Number.isFinite(a.lv) ? a.lv : null, active: true })).sort((x, y) => (x.id < y.id ? -1 : 1));
  const wkName = (doc, id) => doc?.attendance?.[id]?.n || playerById(id)?.name || id;
  function wkStatus(msg, bad) { const el = $('#wk-status'); if (!el) return; el.textContent = msg || ''; el.classList.toggle('bad', !!bad); const rb = $('#wk-retry'); if (rb) rb.hidden = !W.failed.length; }
  function wkCoverMeta() { const wid = W.kind === 'tour' ? (W.wid && wkSessions().some((x) => x.id === W.wid) ? W.wid : wkDefaultId()) : W.id; const s = wkSessions().find((x) => x.id === wid); if (!s) return '예정된 모임 없음'; const doc = W.kind === 'weekly' && W.doc?.id === wid ? W.doc : null; const st = doc ? wkSettings(doc) : null; const n = doc ? Object.keys(doc.attendance).length : null; return `${fmtDate(s.date)}${st ? ` ${st.startTime.slice(0, 2)}~${st.endTime.slice(0, 2)}시` : ''}${n != null ? ` · 참석 ${n}명` : ''}${doc?.schedule ? ' · 대진 있음' : ''}`; }
  function wkUpdateCover() { const el = $('#cover-weekly'); if (el) el.textContent = wkCoverMeta(); }
  /** 목록 파일의 대회 항목 정리 (날짜 내림차순) */
  const wkCleanTours = (list) => (Array.isArray(list) ? list : []).filter((t) => t && TOUR_ID_RE.test(String(t.id || '')) && /^\d{4}-\d{2}-\d{2}$/.test(String(t.date || ''))).map((t) => ({ id: String(t.id), date: String(t.date), name: String(t.name || '대회').slice(0, 40), mode: t.mode === 'team' ? 'team' : 'rotation', teamCount: Math.min(4, Math.max(2, t.teamCount | 0)), startTime: TIME_RE.test(String(t.startTime || '')) ? t.startTime : '', endTime: TIME_RE.test(String(t.endTime || '')) ? t.endTime : '', courts: Math.max(0, t.courts | 0), archived: t.archived === true })).sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0)); // 같은 날짜는 id 순(t, t2, …)으로 고정
  /** 대회를 만들거나 고친 뒤: 서버가 돌려준 목록(없으면 문서로 만든 항목)을 화면에 바로 반영하고, Pages 반영(약 1분)까지는 읽기보다 이 목록을 우선 */
  function tourIndexLocal(index, doc) {
    if (index && typeof index === 'object' && !Array.isArray(index)) { if (!WK_MOCK) wkFresh['weekly/index.json'] = { v: JSON.parse(JSON.stringify(index)), t: Date.now() }; if (W.index) W.index.tours = wkCleanTours(index.tours); }
    else if (doc && W.index && doc.tour) { const list = (W.index.tours || []).filter((t) => t.id !== doc.id); list.push(...wkCleanTours([tourIndexEntry(doc)])); W.index.tours = wkCleanTours(list); }
  }
  // ---- 읽기 ----
  /** 목록 파일(weekly/index.json) → W.index (정기 모임 목록·지난 모임·레벨·저장 서버 주소·대회 목록) */
  function wkSetIndex(idx) {
    if (idx && typeof idx === 'object') {
      const lv = {}; if (idx.levels && typeof idx.levels === 'object') for (const [k, v] of Object.entries(idx.levels)) if (ID_RE.test(k) && Number.isFinite(Number(v))) lv[k] = Number(v);
      W.index = { v: 1, levels: lv, levelsAt: String(idx.levelsAt || '').slice(0, 30), proxy: PROXY_RE.test(String(idx.proxy || '')) ? String(idx.proxy) : '', past: (Array.isArray(idx.past) ? idx.past : []).filter((x) => SESSION_RE.test(String(x))), sessions: (Array.isArray(idx.sessions) ? idx.sessions : []).filter((s) => s && SESSION_RE.test(String(s.id || '')) && !TOUR_ID_RE.test(String(s.id)) && /^\d{4}-\d{2}-\d{2}$/.test(String(s.date || ''))).map((s) => ({ id: String(s.id), date: String(s.date), courts: s.courts | 0, matchMinutes: s.matchMinutes | 0, courtsLabel: String(s.courtsLabel || '').slice(0, 60) })), tours: wkCleanTours(idx.tours) }; W.indexErr = '';
    } else { W.index = { v: 1, proxy: '', sessions: [], tours: [] }; W.indexErr = WK_MOCK ? '' : (document.body.classList.contains('editor') ? '아직 모임 목록 파일이 없습니다. 위에서 첫 모임을 만들면 생깁니다 (데이터 저장소 tennisweet-data 와 GitHub Pages 가 준비되어 있어야 합니다 — README 참고).' : '아직 만들어진 정기 모임이 없습니다.'); }
  }
  async function weeklyRefresh() {
    wkSetIndex(await dataRead('weekly/index.json'));
    if (W.kind === 'weekly' && (!W.id || !wkSessions().some((s) => s.id === W.id))) { W.id = wkDefaultId(); W.doc = null; W.edit = null; W.filter = null; W.adjust = null; W.pick = null; W.srvRev = -1; } // 대회를 보는 중이면 그 대회를 그대로 둔다
    renderWeeklyView(); renderTournament(); updateCoverTour();
    if (W.id) await wkLoadDoc(W.id); else wkUpdateCover();
  }
  /** 세션 읽기: 프록시가 있으면 프록시 캐시(저장 직후 최신), 없거나 실패하면 Pages 정적 파일 */
  async function wkReadSession(id) {
    const url = !WK_MOCK && W.index?.proxy;
    if (url) { try { const r = await fetch(`${url}?session=${encodeURIComponent(id)}&_=${Date.now()}`, { redirect: 'follow' }); const j = await r.json(); if (j && j.ok && j.doc) return j.doc; if (j && j.code === 'NOSESSION') return null; } catch {} }
    return dataRead(`weekly/sessions/${id}.json`);
  }
  async function wkLoadDoc(id, { quiet = false } = {}) {
    const raw = await wkReadSession(id); if (W.id !== id) return;
    if (!raw) { if (!quiet) { W.doc = null; W.docErr = TOUR_ID_RE.test(id) ? '대회 파일을 아직 읽지 못했습니다 · 방금 만든 대회는 잠시 뒤 ↻ 새로고침' : '이 날짜의 파일을 찾지 못했습니다.'; renderWeeklyView(); } return; }
    let d; try { d = assertWeekly(raw); } catch { if (!quiet) { W.doc = null; W.docErr = '이 날짜의 파일 형식이 올바르지 않습니다.'; renderWeeklyView(); } return; }
    if (!W.doc || (d.rev | 0) > W.srvRev) { const had = !!W.doc; wkAdopt(d, d.rev); W.docErr = ''; renderWeeklyView(); wkUpdateCover(); if (quiet && had) toast(TOUR_ID_RE.test(id) ? '대회 내용이 갱신되었습니다' : '정기 모임 내용이 갱신되었습니다'); }
  }
  function wkSelect(id) { if (W.id === id) return; W.id = id || null; W.doc = null; W.docErr = ''; W.edit = null; W.filter = null; W.adjust = null; W.pick = null; W.score = null; W.cnEdit = false; W.cnByHour = false; W.teamEdit = false; W.srvRev = -1; renderWeeklyView(); if (id) wkLoadDoc(id); else wkUpdateCover(); }
  /** 정기 모임 화면(#wk-view)을 정기 모임 탭과 대회 탭 사이에서 옮겨 쓴다 (대회 = 같은 화면에 대회 정보를 더한 것). kind = 'weekly' | 'tour', id = 대회 id */
  function wkUse(kind, id) {
    const n = $('#wk-view'); const host = kind === 'tour' ? $('#tour-session-host') : $('#tab-weekly'); if (n && host && n.parentElement !== host) host.appendChild(n); // 정기 모임 탭에서는 원래 자리(마지막 자식)로
    if (kind === W.kind && (kind === 'weekly' || W.id === id)) return;
    if (W.kind === 'weekly') W.wid = W.id; // 정기 모임으로 돌아올 때 보던 날짜
    W.kind = kind; const next = kind === 'tour' ? id : W.wid && wkSessions().some((x) => x.id === W.wid) ? W.wid : wkDefaultId();
    W.id = '\u0000'; wkSelect(next); // 같은 id 라도 상태를 비우고 새로 읽는다
  }
  const wkViewActive = () => !!$('#wk-view')?.closest('.tab')?.classList.contains('active'); // 화면이 들어 있는 탭이 보이는가
  setInterval(() => { if (!document.hidden && wkViewActive() && W.id && !W.edit && !W.busy && !W.pending.length && !document.activeElement?.matches?.('[data-team-of]')) wkLoadDoc(W.id, { quiet: true }); }, 20000); // 탭이 보일 때만 20초마다 (전송 중·팀 칸을 고르는 중에는 건너뜀)
  document.addEventListener('visibilitychange', () => { if (!document.hidden && wkViewActive() && W.id && !W.edit) wkLoadDoc(W.id, { quiet: true }); });
  // ---- 쓰기 (낙관적 반영 → 순서대로 전송) ----
  let wkQueue = Promise.resolve();
  const editKey = (op) => (Array.isArray(op.value) ? op.value : [op.value]).map((e) => e && e.id).sort().join(',');
  const wkSameTarget = (nw, old) => old.session === nw.session && (nw.op === 'set' ? old.op === 'set' && old.path === nw.path : nw.op === 'edit' ? old.op === 'edit' && editKey(old) === editKey(nw) : nw.op === 'tour-set' ? old.op === 'tour-set' && Object.keys(old.value || {}).sort().join() === Object.keys(nw.value || {}).sort().join() : nw.op === 'tour-archive' ? old.op === 'tour-archive' : old.op === 'generate'); // 대회 정보는 같은 칸들을 고친 옛 변경만 대체 // 같은 대상(참석 한 사람·완료 한 경기·대진)의 옛 변경은 새 변경이 대체
  function wkSend(op) {
    const full = { v: 1, club: 'tennisweet', session: W.id, by: W.me || '', ...op };
    W.failed = W.failed.filter((x) => !wkSameTarget(full, x)); // 옛 실패분이 나중에 다시 얹히거나 재전송돼 최신 편집을 되돌리지 않도록
    W.pending.push(full); // 서버가 확인할 때까지 보관 (뒤 요청이 성공해도 앞 실패분이 사라지지 않도록)
    if (W.doc) { const d = JSON.parse(JSON.stringify(W.doc)); const r = applyWeeklyOp(d, full); if (r.ok) { W.doc = d; delete W.cache[d.id]; renderWeeklyView(); } }
    const p = wkQueue.then(() => wkSendNow(full)); wkQueue = p.catch(() => {}); return p;
  }
  async function wkSendNow(op) {
    W.busy = true; wkStatus('저장 중…');
    if ((op.op === 'generate' || op.op === 'edit' || op.op === 'tour-set' || op.op === 'tour-archive') && W.failed.some((x) => x !== op && x.session === op.session)) { W.busy = false; W.pending = W.pending.filter((x) => x !== op); W.failed.push(op); wkStatus(`저장하지 못한 변경 ${W.failed.length}건 · 다시 시도를 누르세요`, true); renderWeeklyView(); return false; } // 앞선 실패분이 있으면 순서를 지켜 함께 재시도
    if ((op.op === 'generate' || op.op === 'edit' || op.op === 'tour-set' || op.op === 'tour-archive') && op.session === W.id && W.srvRev >= 0) op.base = W.srvRev; // 앞선 변경이 실패해 큐에서 빠졌어도 서버 기준 rev 로 보낸다
    if (wkNeedsKey(op)) { op.auth = WK_PW_HASH; const k = wkAuthKey(); if (k) op.key = k; else delete op.key; } // key = 대진표 비밀번호에서 만든 열쇠 (서버 v5 가 해시로 확인). auth 는 옛 서버(v4 이하)용
    let res = await proxySend(op);
    for (let k = 0; k < 2 && res.code === 'STALE' && op.op === 'edit' && op.prev && res.doc; k++) { // 그사이 다른 변경(완료 표시 등)이 있어도 내가 고친 경기가 그대로면 최신 rev 로 다시 보낸다
      const cur = res.doc.schedule && res.doc.schedule.matches || []; const same = Object.entries(op.prev).every(([id, [a, b]]) => { const m = cur.find((x) => x.id === id); return m && m.aIds.join() === a.join() && m.bIds.join() === b.join() && (!op.seen || JSON.stringify([res.doc.results?.[id] || null, !!res.doc.done?.[id]]) === op.seen[id]); }); /* 점수를 남기는 조 최종 수정은 그 경기의 점수·완료도 내가 본 그대로일 때만 다시 보낸다 */
      if (!same) break; if (op.keep && (res.doc.rev | 0) === (op.base | 0)) { res = { ...res, detail: 'NOT_LATE' }; break; } /* rev·조·점수가 그대로인데 거절 = 서버는 아직 대회 날로 본다 (기기 시계가 앞섬) → 다시 보내지 않는다 */ op.base = res.doc.rev | 0; res = await proxySend(op);
    }
    W.busy = false;
    W.pending = W.pending.filter((x) => x !== op);
    const mine = op.session === W.id; // 다른 모임의 응답 문서는 화면에 채택하지 않는다
    if (res.ok) { if (op.op === 'generate' && op.value) wkTypesSave({ id: op.session, schedule: op.value }, null); /* 고르던 경기 종류는 이제 대진에 기록돼 있다 (거절되면 남겨 둔다) */ if ((op.op === 'tour-set' || op.op === 'tour-archive') && res.doc) tourIndexLocal(res.index, res.doc); if (res.doc && !WK_MOCK) wkFresh[`weekly/sessions/${op.session}.json`] = { v: JSON.parse(JSON.stringify(res.doc)), t: Date.now() }; /* Pages 반영 전에 다른 화면(기록·지난 대회 참고)이 옛 사본을 읽지 않게 */ delete W.cache[op.session]; if (res.doc && mine) wkAdopt(res.doc, res.rev); W.lastMsg = '저장됨 · ' + new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' }); renderWeeklyView(); wkUpdateCover(); return true; }
    if (res.detail === 'NOT_LATE') { W.adjust = false; W.pick = null; }
    if (res.code === 'AUTH') { wkForgetKey(); W.adjust = false; W.pick = null; W.teamEdit = false; } // 서버가 거부한 검증값은 버리고 다음에 다시 묻는다
    const tourOp = TOUR_ID_RE.test(String(op.session));
    const msg = { AUTH: '대진표 비밀번호가 맞지 않습니다 · 다시 입력하세요', EXISTS: '같은 날짜에 같은 이름의 대회가 있습니다 · 이름을 다르게 지어 주세요', STALE: res.detail === 'NOT_LATE' ? '저장 서버 기준으로는 아직 대회 날이 지나지 않았습니다 · 기기 시계를 확인하고 잠시 뒤 다시 해 주세요 (점수는 그대로입니다)' : '다른 분이 방금 바꿨습니다 · 최신 내용으로 갱신했습니다', CLOSED: res.detail === 'OLD_PROXY' ? (op.op === 'edit' ? '저장 서버가 옛 버전이라 지난 대회의 조 수정을 아직 못 받습니다 (관리자가 Apps Script 새 버전 배포 필요)' : '저장 서버가 옛 버전이라 지난 모임의 완료 표시를 아직 못 받습니다 (관리자가 Apps Script 새 버전 배포 필요)') : tourOp ? '지난 대회는 수정할 수 없습니다' : '지난 모임은 수정할 수 없습니다', NOSESSION: tourOp ? '대회 파일을 찾지 못했습니다' : '관리자가 아직 이 날짜를 만들지 않았습니다', INVALID: tourOp ? '저장할 수 없는 값입니다 (저장 서버가 옛 버전이면 대회를 아직 못 받습니다 — 관리자가 Apps Script 새 버전 배포)' : '저장할 수 없는 값입니다 (저장 서버가 옛 버전이면 조 조정을 아직 못 받습니다)', FULL: '참석 인원이 너무 많아 더 넣을 수 없습니다', BUSY: '지금 저장이 몰려 있습니다 · 잠시 후 다시 시도하세요', NOPROXY: '지금은 관리자만 저장할 수 있습니다', NETWORK: '연결에 실패했습니다 · 다시 시도하세요', GITHUB: '저장하지 못했습니다 · 잠시 후 다시 시도하세요' }[res.code] || ('저장 실패: ' + (res.code || '?'));
    const retryable = ['NETWORK', 'BUSY', 'GITHUB', 'NOPROXY'].includes(res.code);
    if (retryable && !W.pending.some((x) => wkSameTarget(x, op))) W.failed.push(op); // 재시도 대기 (같은 대상의 더 새로운 변경이 이미 큐에 있으면 옛 실패분은 버린다 — 새 변경이 그 내용을 포함)
    if (mine) { if (res.doc) wkAdopt(res.doc, res.rev); else if (!retryable) await wkLoadDoc(W.id, { quiet: true }); } // 거부된 변경은 서버 문서로 되돌린다 (현재 모임일 때만)
    const n = W.failed.length; wkStatus(n > 1 ? `${msg} (미저장 ${n}건)` : msg, true); toast(msg); renderWeeklyView(); return false;
  }
  // ---- 화면 ----
  /* ---- 정기 모임 날씨: 잠원 테니스 코트, 그 모임의 시간대 (표시 전용, 실패하면 줄만 숨김) ---- */
  const WX = { lat: 37.52, lon: 127.01, label: '잠원 테니스 코트', days: 8, ttl: 30 * 60e3, retry: 5 * 60e3 };
  const wxState = { hourly: null, at: 0, tried: 0, loading: false };
  function wxKind(code) { // WMO 날씨 코드 → 아이콘·이름 (모임이 저녁이라 맑음은 달)
    if (code === 0) return ['🌙', '맑음'];
    if (code === 1) return ['🌙', '대체로 맑음'];
    if (code === 2) return ['⛅', '구름 조금'];
    if (code === 3) return ['☁️', '흐림'];
    if (code === 45 || code === 48) return ['🌫️', '안개'];
    if (code >= 51 && code <= 57) return ['🌦️', '이슬비'];
    if ((code >= 61 && code <= 67) || (code >= 80 && code <= 82)) return ['🌧️', '비'];
    if ((code >= 71 && code <= 77) || code === 85 || code === 86) return ['❄️', '눈'];
    if (code >= 95) return ['⛈️', '뇌우'];
    return null;
  }
  /** 모임 시각 → 예보를 볼 시간 범위. 19:30 시작이면 19시, 21:30 종료면 22시까지 포함 */
  function wxRange(startTime, endTime) {
    const a = /^(\d{1,2}):(\d{2})$/.exec(startTime || ''), b = /^(\d{1,2}):(\d{2})$/.exec(endTime || ''); if (!a || !b) return null;
    const from = Math.floor((+a[1] * 60 + +a[2]) / 60), until = Math.ceil((+b[1] * 60 + +b[2]) / 60);
    return until > from ? { from, until } : null;
  }
  /** 그 날짜의 from~until 시 요약. 기온·체감은 until 시까지, 날씨·강수·바람은 경기 시간대(until 직전까지) */
  function wxSummary(hourly, date, from, until) {
    if (!hourly?.time) return null;
    const at = (h) => hourly.time.indexOf(`${date}T${String(h).padStart(2, '0')}:00`);
    const span = []; for (let h = from; h < until; h++) span.push(at(h));
    if (span.some((i) => i < 0)) return null;
    const ends = [...span, at(until)].filter((i) => i >= 0);
    const nums = (k, idx) => idx.map((i) => hourly[k]?.[i]).filter((v) => typeof v === 'number');
    const temp = nums('temperature_2m', ends), feel = nums('apparent_temperature', ends), rain = nums('precipitation_probability', span), wind = nums('wind_speed_10m', span), codes = nums('weather_code', span);
    if (!temp.length || !codes.length) return null;
    return { kind: wxKind(Math.max(...codes)), tMin: Math.round(Math.min(...temp)), tMax: Math.round(Math.max(...temp)), feel: feel.length ? Math.round(Math.min(...feel)) : null, rain: rain.length ? Math.max(...rain) : null, wind: wind.length ? Math.round(Math.max(...wind)) : null };
  }
  function wxHtml(date, startTime, endTime) {
    const r = wxRange(startTime, endTime); if (!r) return '';
    const w = wxSummary(wxState.hourly, date, r.from, r.until); if (!w || !w.kind) return '';
    const parts = [`${w.tMin === w.tMax ? w.tMin : `${w.tMin}~${w.tMax}`}℃`];
    if (w.feel !== null) parts.push(`체감 ${w.feel}℃`);
    if (w.rain !== null) parts.push(`비 ${w.rain}%`);
    if (w.wind !== null) parts.push(`바람 ${w.wind}m/s`);
    return `<span class="wx-main"><span class="wx-ic" aria-hidden="true">${w.kind[0]}</span><b>${esc(w.kind[1])}</b> ${esc(parts.join(' · '))}</span><span class="wx-src">${esc(startTime)}~${esc(endTime)} ${esc(WX.label)} 예보 · <a href="https://open-meteo.com/" target="_blank" rel="noopener">Open-Meteo</a></span>`;
  }
  function wxInRange(date) { // 오늘부터 예보를 믿을 수 있는 범위 안의 모임만
    const today = new Date(Date.now() + 9 * 36e5).toISOString().slice(0, 10);
    const last = new Date(Date.parse(today + 'T00:00:00Z') + (WX.days - 1) * 864e5).toISOString().slice(0, 10);
    return !!date && date >= today && date <= last;
  }
  async function wxLoad() {
    const now = Date.now();
    if (wxState.loading || (wxState.hourly && now - wxState.at < WX.ttl) || now - wxState.tried < WX.retry) return;
    wxState.loading = true; wxState.tried = now;
    try {
      const url = `https://api.open-meteo.com/v1/forecast?latitude=${WX.lat}&longitude=${WX.lon}&hourly=temperature_2m,apparent_temperature,precipitation_probability,weather_code,wind_speed_10m&wind_speed_unit=ms&timezone=Asia%2FSeoul&forecast_days=${WX.days}`;
      const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 8000);
      const r = await fetch(url, { signal: ctl.signal }); clearTimeout(timer);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const d = await r.json();
      if (!Array.isArray(d?.hourly?.time)) throw new Error('형식');
      wxState.hourly = d.hourly; wxState.at = Date.now();
    } catch { /* 날씨는 부가 정보: 조용히 숨기고 나중에 다시 시도 */ }
    wxState.loading = false;
    const el = $('#wk-weather'); if (el) el.innerHTML = wxInRange(el.dataset.date) ? wxHtml(el.dataset.date, el.dataset.start, el.dataset.end) : '';
  }
  function wxSlot(date, startTime, endTime) { // 모임 화면을 다시 그릴 때마다 저장된 값으로 채우고, 오래됐으면 새로 받는다
    if (!wxInRange(date) || !wxRange(startTime, endTime)) return '';
    wxLoad();
    return `<div class="wk-weather" id="wk-weather" data-date="${esc(date)}" data-start="${esc(startTime)}" data-end="${esc(endTime)}">${wxHtml(date, startTime, endTime)}</div>`;
  }

  // ---- 대회 화면: 정기 모임 화면(#wk-view)을 대회 탭으로 옮겨 쓰고, 그 위·아래에 대회 정보·팀 구성·순위·회식 장소를 더한다 ----
  /** 대회 제목 카드 (이름·방식·여복 경기 수 · 수정/삭제는 대진표 비밀번호) */
  function tourHeadHtml(doc, s) {
    const t = doc.tour; const past = wkClosed(doc); const canEdit = !past && wkCanWrite(); const archived = doc.status === 'closed' && !doc.deleted; const archOk = wkCanWrite() && wkArchOpen(doc) && !doc.deleted; const canArch = archOk && !archived && !!doc.schedule?.matches?.length;
    if (doc.deleted) return `<div class="tour-hero archived"><div class="tour-hero-top"><b class="tour-name">🏆 ${esc(t.name)}</b><span class="tag">목록에서 뺀 대회</span></div><div class="sub">이 대회는 목록에서 빠졌습니다 · 기록만 남아 있고 더 바꿀 수 없습니다</div></div>`;
    const btns = [canEdit ? '<button type="button" class="small" id="tour-edit"><svg class="ic"><use href="#i-edit"/></svg>대회 수정</button>' : '', canEdit ? '<button type="button" class="small" id="tour-dup" title="이 대회와 같은 날짜·시간·코트로 이름만 다른 대회를 하나 더 만듭니다 (참가자도 가져올 수 있습니다)">➕ 같은 날 하나 더</button>' : '', canArch ? '<button type="button" class="small primary" id="tour-arch-on" title="점수·참가·대진을 잠그고 지난 대회로 옮깁니다 (대진표 비밀번호)">📦 결과 보관</button>' : '', archived && archOk ? '<button type="button" class="small" id="tour-arch-off" title="대회 후 7일 안에는 다시 열 수 있습니다 (대진표 비밀번호)">보관 취소</button>' : '', wkCanWrite() ? '<button type="button" class="small danger-text" id="tour-del" title="대회 목록에서 뺍니다 — 지난 대회도 가능 (대진표 비밀번호)">대회 삭제</button>' : ''].filter(Boolean);
    return `<div class="tour-hero ${archived ? 'archived' : ''}"><div class="tour-hero-top"><b class="tour-name">🏆 ${esc(t.name)}</b><span class="tag type ${t.mode === 'team' ? 'mm' : 'fm'}">${t.mode === 'team' ? `팀전 ${t.teamCount}팀` : '개인전'}</span>${archived ? '<span class="tag arch">📦 결과 보관</span>' : past ? '<span class="tag">지난 대회</span>' : isToday(doc.date) ? '<span class="tag type fm">오늘</span>' : ''}</div>
      <div class="sub">${archived ? `결과를 보관했습니다${doc.archivedAt ? ` (${esc(new Date(doc.archivedAt).toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }))})` : ''} · 점수·참가·대진은 더 바뀌지 않습니다` : `${t.mode === 'team' ? '팀 대 팀 복식 (양쪽 같은 종류) · 팀 순위와 개인 기록' : '파트너를 바꿔 가며 복식 · 개인 순위'} · 여복 ${s.minWomenDoubles || 0}경기 · 잡복 없음 · 지난 대회와 같은 조는 되도록 피함`}</div>
      ${btns.length ? `<div class="row">${btns.join('')}</div>` : ''}</div>`;
  }
  /** 팀 구성 (팀전): 팀별 참가자, 팀 없는 참가자, [팀 나누기] [팀 조정] — 조정 중에는 사람마다 팀을 고르는 칸 */
  function tourTeamsHtml(doc, closed) {
    const t = doc.tour; const att = wkAttendees(doc); const P = {}; att.forEach((p) => (P[p.id] = p)); const teams = t.teams;
    const inTeam = new Set((teams || []).flat()); const loose = att.filter((p) => !inTeam.has(p.id)); const editing = !!W.teamEdit && !closed && wkCanWrite();
    const person = (id, ti) => { const p = P[id]; if (!p) return ''; const nm = `${p.guest ? '<span class="gmark">G</span>' : ''}<span class="${p.guest ? 'gname' : 'pname'} ${p.gender === 'F' ? 'f' : 'm'}">${esc(p.name)}</span><small>${esc(wkShort(p.from))}~${esc(wkShort(p.until))}</small>`;
      return editing ? `<label class="chip team-pick">${nm}<select data-team-of="${esc(id)}" aria-label="${esc(p.name)} 님의 팀">${Array.from({ length: t.teamCount }, (_, i) => `<option value="${i}" ${i === ti ? 'selected' : ''}>${esc(tourTeamName(t, i))}</option>`).join('')}<option value="-1" ${ti < 0 ? 'selected' : ''}>팀 없음</option></select></label>` : `<span class="chip">${nm}</span>`; };
    let html = `<div class="tour-teams"><h3>팀 구성 <span class="sub">${teams ? `${t.teamCount}팀` : '아직 나누지 않았습니다'}${teams && loose.length ? ` · 팀 없는 참가자 ${loose.length}명` : ''}</span></h3>`;
    if (teams) html += `<div class="team-cards">${teams.map((ids, i) => { const live = ids.filter((id) => P[id]); return `<div class="team-card tc${i}"><div class="team-card-head"><b>${esc(tourTeamName(t, i))}</b><span class="sub">${live.length}명 · 여 ${live.filter((id) => P[id].gender === 'F').length}</span></div><div class="chips">${live.map((id) => person(id, i)).join('') || '<span class="tbd">아직 없음</span>'}</div></div>`; }).join('')}</div>`;
    if (teams && loose.length) html += `<div class="chips team-loose"><span class="sub">팀 없음</span>${loose.map((p) => person(p.id, -1)).join('')}</div>`;
    if (!closed && wkCanWrite()) html += `<div class="row"><button type="button" class="small ${teams ? '' : 'primary'}" id="tour-teams-auto" ${att.length < 4 ? 'disabled' : ''}>${teams ? '팀 다시 나누기' : '팀 나누기'}</button>${teams ? `<button type="button" class="small ${editing ? 'on' : ''}" id="tour-teams-edit">${editing ? '팀 조정 완료' : '팀 조정'}</button>` : ''}<span class="hint">${editing ? '사람마다 팀을 고르면 바로 저장됩니다.' : '도착 시각·성별·실력이 고르게, 지난 대회에서 같은 팀·같은 조였던 사람은 되도록 다른 팀으로 나눕니다 (대진표 비밀번호). 대진을 만들 때 팀이 없는 참가자는 자동으로 들어갑니다.'}</span></div>`;
    return html + '</div>';
  }
  /** 대회 순위: 점수를 넣은 경기로 개인 승패(팀전은 팀 승패도). 개인은 승률 → 경기당 평균 득실 → 승수 → 득게임, 팀은 승수 → 득실 → 득게임. 개인 전체 표는 관리자에게만 (지금까지의 대회 순위 공개 방식과 같게) */
  function tourStandingsHtml(doc) {
    const t = doc.tour; const ms = doc.schedule?.matches || []; if (!ms.length) return '';
    const rows = {}, trows = {}; const row = (o, id) => (o[id] ??= { id, p: 0, w: 0, l: 0, d: 0, gf: 0, ga: 0 }); const put = (r, gf, ga) => { r.p++; r.gf += gf; r.ga += ga; if (gf > ga) r.w++; else if (ga > gf) r.l++; else r.d++; };
    const teamOf = {}; (t.teams || []).forEach((ids, i) => ids.forEach((id) => (teamOf[id] = i))); let scored = 0;
    for (const m of ms) {
      const rs = doc.results?.[m.id]; if (!rs) continue; scored++; const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2));
      A.forEach((id) => put(row(rows, id), rs.a, rs.b)); B.forEach((id) => put(row(rows, id), rs.b, rs.a));
      if (t.mode === 'team') { const ta = teamOf[A[0]], tb = teamOf[B[0]]; if (ta != null && tb != null && ta === teamOf[A[1]] && tb === teamOf[B[1]] && ta !== tb) { put(row(trows, ta), rs.a, rs.b); put(row(trows, tb), rs.b, rs.a); } }
    }
    let html = `<div class="tour-stand"><h3>순위 <span class="sub">점수를 넣은 경기 ${scored}/${ms.length}</span></h3>`;
    if (!scored) return html + '<p class="hint">경기 카드의 점수 버튼으로 게임 수를 넣으면 순위가 나옵니다.</p></div>';
    const medal = ['🥇', '🥈', '🥉'];
    if (t.mode === 'team') { const list = Object.values(trows).sort((x, y) => y.w - x.w || (y.gf - y.ga) - (x.gf - x.ga) || y.gf - x.gf); html += `<div class="table-wrap"><table class="stand tour-team-stand"><thead><tr><th>순위</th><th>팀</th><th class="num">경기</th><th class="num">승</th><th class="num">패</th><th class="num">무</th><th class="num">득실</th></tr></thead><tbody>${list.map((r, i) => `<tr class="${i === 0 ? 'rank1' : ''}"><td>${medal[i] || i + 1}</td><td><b>${esc(tourTeamName(t, r.id))}</b></td><td class="num">${r.p}</td><td class="num"><b>${r.w}</b></td><td class="num">${r.l}</td><td class="num">${r.d || '-'}</td><td class="num">${r.gf - r.ga >= 0 ? '+' : ''}${r.gf - r.ga}</td></tr>`).join('')}</tbody></table></div>`; }
    const ind = Object.values(rows).sort(fairCmp); const tn = (id) => (t.mode === 'team' && teamOf[id] != null ? ` <span class="sub">${esc(tourTeamName(t, teamOf[id]))}</span>` : '');
    html += `<h4>${t.mode === 'team' ? '개인 기록 상위 3' : '개인 순위 상위 3'} <span class="sub">(승률 → 경기당 평균 득실 → 승수)</span></h4><ol class="podium">${ind.slice(0, 3).map((r, i) => `<li class="p${i + 1}"><span class="medal">${medal[i]}</span><span class="pname">${esc(wkName(doc, r.id))}${tn(r.id)}</span><span class="pstat">${r.w}승 ${r.l}패${r.d ? ` ${r.d}무` : ''} · 승률 ${pct(r)} · 평균 득실 ${avgStr(r)}</span></li>`).join('')}</ol>`;
    if (document.body.classList.contains('editor')) html += `<details class="tour-full"><summary>개인 전체 순위 (관리자)</summary><div class="table-wrap"><table class="stand"><thead><tr><th>순위</th><th>이름</th><th class="num">경기</th><th class="num">승</th><th class="num">패</th><th class="num">무</th><th class="num">승률</th><th class="num">평균 득실</th><th class="num">득</th><th class="num">실</th></tr></thead><tbody>${ind.map((r, i) => `<tr class="${i === 0 ? 'rank1' : ''}"><td>${i + 1}</td><td>${esc(wkName(doc, r.id))}${tn(r.id)}</td><td class="num">${r.p}</td><td class="num">${r.w}</td><td class="num">${r.l}</td><td class="num">${r.d || '-'}</td><td class="num">${pct(r)}</td><td class="num">${avgStr(r)}</td><td class="num">${r.gf}</td><td class="num">${r.ga}</td></tr>`).join('')}</tbody></table></div></details>`;
    return html + '</div>';
  }
  /** 경기 결과: 점수를 넣은 경기를 시간순으로 (이긴 쪽 강조). 팀전은 맨 위에 팀별 이긴 경기 수 */
  function tourResultsHtml(doc, s) {
    const t = doc.tour; const ms = (doc.schedule?.matches || []).filter((m) => doc.results?.[m.id]).sort((a, b) => a.slot - b.slot || a.court - b.court); if (!ms.length) return '';
    const teamOf = {}; (t.teams || []).forEach((ids, i) => ids.forEach((id) => (teamOf[id] = i))); const side = (ids) => { const i = teamOf[ids[0].slice(2)]; return t.mode === 'team' && i != null && i === teamOf[ids[1].slice(2)] ? i : null; };
    const who = (ids) => ids.map((x) => { const a = doc.attendance[x.slice(2)]; return `<span class="${a?.guest ? 'gname' : 'pname'} ${a?.g === 'F' ? 'f' : 'm'}">${esc(wkName(doc, x.slice(2)))}</span>`; }).join(' · ');
    const g = (x) => (doc.attendance[x.slice(2)]?.g === 'F' ? 'F' : 'M'); const typeOf = (m) => { const a = m.aIds.map(g).sort().join(''), b = m.bIds.map(g).sort().join(''); return a === b ? TYPE_LABEL[a] : '잡복'; };
    let head = '';
    if (t.mode === 'team') { const wins = Array(t.teamCount).fill(0); let draws = 0; for (const m of ms) { const rs = doc.results[m.id]; const ta = side(m.aIds), tb = side(m.bIds); if (ta == null || tb == null || ta === tb) continue; if (rs.a > rs.b) wins[ta]++; else if (rs.b > rs.a) wins[tb]++; else draws++; }
      head = `<div class="tour-score">${wins.map((w, i) => `<span class="ts-team tc${i}"><span class="team-tag tc${i}">${esc(tourTeamName(t, i))}</span><b>${w}</b></span>`).join('<span class="ts-colon">:</span>')}${draws ? `<span class="sub">무 ${draws}</span>` : ''}<span class="sub">이긴 경기 수</span></div>`; }
    const rows = ms.map((m) => { const rs = doc.results[m.id]; const wa = rs.a > rs.b, wb = rs.b > rs.a; const ta = side(m.aIds), tb = side(m.bIds); const tg = (i) => (i == null ? '' : `<span class="team-tag tc${i}">${esc(tourTeamName(t, i))}</span> `);
      return `<div class="tour-result"><span class="tr-when">${hhmm(slotStartMin(s, m.slot))} · ${esc(wkCourtLabel(s, m.court, m.slot))}코트 · ${esc(typeOf(m))}</span><span class="tr-side a ${wa ? 'w' : ''}">${tg(ta)}${who(m.aIds)}</span><b class="tr-score"><span class="${wa ? 'w' : ''}">${rs.a}</span> : <span class="${wb ? 'w' : ''}">${rs.b}</span></b><span class="tr-side b ${wb ? 'w' : ''}">${tg(tb)}${who(m.bIds)}</span></div>`; }).join('');
    return `<div class="tour-results"><h3>경기 결과 <span class="sub">${ms.length}/${doc.schedule.matches.length}경기 · 이긴 쪽 굵게</span></h3>${head}<div class="tour-result-list">${rows}</div></div>`;
  }
  /** 회식 장소는 #tour-venue-host 에 (대회 화면을 다시 그릴 때마다 지도가 새로 뜨지 않게, 내용이 바뀔 때만) */
  function tourVenueSync(doc) { const h = $('#tour-venue-host'); if (!h) return; const html = doc && W.kind === 'tour' ? tourVenueHtml(doc) : ''; if (h.dataset.key !== html) { h.dataset.key = html; h.innerHTML = html; } }
  const tourVenueHtml = (doc) => { const v = doc.tour.venue || {}; return v.name || v.addr || v.note ? `<div class="tour-venue"><h3>회식 장소</h3>${venueCardHtml(v)}</div>` : ''; };
  /** 대회 화면 버튼: 대회 수정·삭제·팀 나누기·팀 조정. 처리하면 true */
  async function tourViewClick(t) {
    const doc = W.doc; if (!tourOf(doc)) return false;
    if (t.closest('#tour-edit')) { if (!wkClosed(doc) && wkCanWrite() && (await wkRequireAuth('tour'))) tourOpenForm('edit'); return true; }
    if (t.closest('#tour-dup')) { if (!wkClosed(doc) && wkCanWrite()) tourOpenForm('new', doc); return true; } // 같은 날 하나 더: 이 대회의 날짜·시간·코트·방식을 채운 새 대회 폼 (비밀번호는 만들 때 묻는다)
    if (t.closest('#tour-del')) { await tourDelete(doc); return true; }
    if (t.closest('#tour-arch-on') || t.closest('#tour-arch-off')) { const on = !!t.closest('#tour-arch-on'); if (!wkCanWrite() || !wkArchOpen(doc)) return true; if (W.failed.some((op) => op.session === doc.id)) { toast('저장하지 못한 변경이 있습니다 · 먼저 "다시 시도"로 보낸 뒤 보관하세요'); return true; }
      if (on) { const ms = doc.schedule?.matches || []; const left = ms.filter((m) => !doc.results?.[m.id]).length; if (!confirm(`'${doc.tour.name}' 결과를 보관할까요?\n보관하면 점수·참가·대진을 더 고칠 수 없고 지난 대회로 옮겨집니다${left ? `\n(점수가 없는 경기 ${left}개는 결과에서 빠집니다)` : ''}.\n대회 후 7일 안에는 비밀번호로 보관을 취소할 수 있습니다.`)) return true; }
      if (!(await wkRequireAuth('tour'))) return true; W.adjust = false; W.pick = null; W.score = null; W.teamEdit = false; W.edit = null; tourCloseForm();
      const ok = await wkSend({ op: 'tour-archive', base: doc.rev, value: on }); if (ok) { toast(on ? '결과를 보관했습니다 · 지난 대회 목록에서 볼 수 있습니다' : '보관을 취소했습니다 · 다시 고칠 수 있습니다', 5000); renderTournament(); updateCoverTour(); } return true; }
    if (t.closest('#tour-teams-edit')) { if (W.teamEdit) { W.teamEdit = false; renderWeeklyView(); return true; } if (wkClosed(doc) || !wkCanWrite() || !(await wkRequireAuth('tour'))) return true; W.teamEdit = true; renderWeeklyView(); return true; }
    if (t.closest('#tour-teams-auto')) { await tourTeamsAuto(); return true; }
    return false;
  }
  /** 팀 조정: 사람마다 고른 팀으로 옮긴다 (바로 저장). 처리하면 true */
  function tourViewChange(el) { const id = el?.dataset?.teamOf; if (id == null || !tourOf(W.doc)) return false; tourMovePerson(id, parseInt(el.value, 10)); return true; }
  async function tourMovePerson(id, ti) {
    const doc = W.doc; const t = tourOf(doc); if (!t || wkClosed(doc) || !wkCanWrite()) return;
    if (W.failed.some((op) => op.session === doc.id)) { toast('저장하지 못한 변경이 있습니다 · 먼저 "다시 시도"로 보낸 뒤 팀을 고치세요'); renderWeeklyView(); return; }
    const from = (t.teams || []).findIndex((ids) => ids.includes(id)); if (from === ti) return;
    if (from >= 0 && Object.keys(doc.results || {}).length) { toast('점수가 들어간 뒤에는 팀을 옮길 수 없습니다 (지난 경기의 팀 기록이 바뀝니다) · 팀이 없는 참가자만 넣을 수 있습니다', 5000); renderWeeklyView(); return; }
    const teams = Array.from({ length: t.teamCount }, (_, i) => (t.teams?.[i] || []).filter((x) => x !== id)); if (ti >= 0 && ti < t.teamCount) teams[ti].push(id);
    if (doc.schedule?.matches?.some((m) => [...m.aIds, ...m.bIds].includes('p:' + id)) && !confirm(`${wkName(doc, id)} 님은 이미 대진에 들어 있습니다.\n팀을 옮기면 지금 대진과 맞지 않게 되어 다시 섞어야 합니다. 옮길까요?`)) { renderWeeklyView(); return; }
    await wkSend({ op: 'tour-set', base: doc.rev, value: { teams } });
  }
  async function tourTeamsAuto() {
    const doc = W.doc; const t = tourOf(doc); if (!t || wkClosed(doc) || !wkCanWrite()) return;
    if (wkAttendees(doc).length < 4) { toast('참가자가 4명 이상이면 팀을 나눌 수 있습니다'); return; }
    if (W.failed.some((op) => op.session === doc.id)) { toast('저장하지 못한 변경이 있습니다 · 먼저 "다시 시도"로 보낸 뒤 팀을 나누세요'); return; }
    if (t.teams && Object.keys(doc.results || {}).length) { toast('점수가 들어간 뒤에는 팀을 다시 나눌 수 없습니다 (지난 경기의 팀 기록이 바뀝니다)', 5000); return; }
    if (!(await wkRequireAuth('tour'))) return;
    if (t.teams && !confirm(`팀을 처음부터 다시 나눌까요?${doc.schedule ? '\n이미 만든 대진은 남아 있지만 새 팀과 맞지 않으니 다시 섞어야 합니다.' : ''}`)) return;
    wkStatus('팀을 나누는 중…'); const ht = await Promise.race([tourHistory(doc), new Promise((r) => setTimeout(() => r(null), 6000))]);
    if (W.doc?.id !== doc.id) return; const teams = tourBuildTeams(W.doc, ht, null); W.teamEdit = false;
    const ok = await wkSend({ op: 'tour-set', base: W.doc.rev, value: { teams } });
    if (ok) toast(ht?.n ? `팀을 나눴습니다 · 지난 대회 ${ht.n}회에서 같은 팀·같은 조였던 사람은 되도록 갈랐습니다` : ht ? '팀을 나눴습니다 (참고할 지난 대회 없음)' : '팀을 나눴습니다 · 지난 대회 기록은 읽지 못했습니다', 5000);
  }
  function renderWeeklyView() {
    const box = $('#wk-view'); if (!box) return;
    const editor = document.body.classList.contains('editor'); const list = wkSessions(); const doc = W.doc;
    const ls = $('#wk-levels-status'); if (ls) { const n = Object.keys(W.index?.levels || {}).length; ls.textContent = !W.index ? '' : n ? `${n}명 반영${W.index.levelsAt ? ' · ' + new Date(W.index.levelsAt).toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : ''}` : '아직 반영 안 됨 — 대진에 NTRP 가 고려되지 않습니다'; }
    const pi = $('#wk-form-proxy [name=proxy]'); if (pi && !pi.value && W.index?.proxy && document.activeElement !== pi) pi.value = W.index.proxy; // 현재 주소를 미리 채움 (빈 칸으로 저장돼 주소가 지워지는 사고 방지)
    const al = $('#wk-admin-list'); if (al) { al.innerHTML = list.length ? `<div class="wk-admin-rows">${list.map((s) => `<div class="wk-admin-row"><b>${esc(fmtDate(s.date))}</b><span class="sub">${esc(s.date)} · ${esc(s.courtsLabel || `코트 ${s.courts}면`)} · ${s.matchMinutes}분${W.id === s.id && W.doc ? ` · 참석 ${Object.keys(W.doc.attendance).length}명${W.doc.schedule ? ' · 대진 있음' : ''}` : ''}</span><button class="small wk-del" data-wk-del="${esc(s.id)}">🗑 삭제</button></div>`).join('')}</div>` : '<p class="hint">만든 모임이 없습니다.</p>'; const pi = $('#wk-form-proxy [name=proxy]'); if (pi && document.activeElement !== pi) pi.value = W.index?.proxy || ''; }
    const tourView = W.kind === 'tour'; // 대회 탭에서 보는 중: 날짜 칩 대신 대회 제목
    if (!W.index) { box.innerHTML = '<p class="hint">불러오는 중…</p>'; return; }
    if (!tourView && W.indexErr && !list.length) { box.innerHTML = `<p class="hint">${esc(W.indexErr)}</p>`; return; }
    if (!tourView && !list.length) { box.innerHTML = `<p class="hint">아직 만들어진 모임 날짜가 없습니다.${editor ? ' 위에서 날짜를 만드세요.' : ' 관리자가 날짜를 만들면 여기서 참석을 체크할 수 있습니다.'}</p>`; return; }
    let html = tourView ? '' : `<div class="chips wk-sessions">${list.slice(-10).map((s) => `<button class="chip ${s.id === W.id ? 'on' : ''}" data-wk-session="${esc(s.id)}">${esc(fmtDate(s.date))}</button>`).join('')}</div>`;
    if (!doc) { box.innerHTML = html + `<p class="hint">${esc(W.docErr || '불러오는 중…')}</p>`; return; }
    const s = wkSettings(doc); const closed = wkClosed(doc) || !wkCanWrite(); const att = wkAttendees(doc); const hours = wkHours(s); // 저장 수단이 없는 방문자는 보기 전용
    const tour = tourOf(doc); if (tour) html += tourHeadHtml(doc, s);
    const cnt = (h) => att.filter((p) => toMin(p.from) < (h + 1) * 60 && toMin(p.until) > h * 60).length; // 그 시각대에 한 경기라도 뛸 수 있는 사람 (20:30 도착도 20시에 포함)
    const hoursAll = wkHours(s); const perHour = !!(s.courtsByHour || s.courtNamesByHour); const hasCn = !!(s.courtNames?.length || s.courtNamesByHour); const cntAt = (h) => (s.courtsByHour && Number.isInteger(s.courtsByHour[String(h)]) ? s.courtsByHour[String(h)] : s.courts);
    const namesAt = (h) => Array.from({ length: cntAt(h) }, (_, i) => s.courtNamesByHour?.[String(h)]?.[i] || s.courtNames?.[i] || String(i + 1)); // 그 시각의 코트 라벨 (없으면 1, 2, …)
    let cnText = ''; if (hasCn) { if (!perHour) cnText = `코트 번호 ${namesAt(hoursAll[0] ?? 0).join('·')}`; else { const parts = []; let i = 0; while (i < hoursAll.length) { const lab = namesAt(hoursAll[i]).join('·'); let j = i; while (j + 1 < hoursAll.length && namesAt(hoursAll[j + 1]).join('·') === lab) j++; if (lab) parts.push(`${hoursAll[i]}~${hoursAll[j] + 1}시 ${lab}`); i = j + 1; } cnText = `코트 번호 ${parts.join(' · ')}`; } }
    html += `<div class="wk-head"><span class="wk-date">${esc(fmtDate(doc.date))}</span><span class="sub">${esc(s.startTime)}~${esc(s.endTime)} · ${esc(wkCourtsLabel(s))} · ${s.matchMinutes}분 경기${cnText ? ' · ' + esc(cnText) : ''}</span>${closed ? '' : `<button type="button" class="small wk-cn-btn ${W.cnEdit ? 'on' : ''}" id="wk-cn-edit" title="실제 코트 번호 입력">${hasCn ? '코트 번호 ✎' : '코트 번호 입력'}</button>`}${tour ? '' : closed ? '<span class="tag">지난 모임</span>' : isToday(doc.date) ? '<span class="tag type fm">오늘</span>' : ''}</div>`;
    html += wxSlot(doc.date, s.startTime, s.endTime);
    if (!closed && W.cnEdit) { const cur = (h) => Array.from({ length: cntAt(h) }, (_, i) => s.courtNamesByHour?.[String(h)]?.[i] || s.courtNames?.[i] || '').join(', ').replace(/(, )+$/, '');
      html += `<form class="row wk-cn-form" id="wk-cn-form"><span class="sub">배정받은 실제 코트 번호를 쉼표로 (대진표의 1·2·… 코트 순서대로, 예: 5, 7). ${perHour ? '시간대마다 코트가 다르면 줄마다 따로 적으세요.' : '시간대마다 다르면 [시간대별로]를 누르세요.'}</span>${perHour || W.cnByHour ? wkCourtBlocks(s, (h) => cntAt(h) + '|' + cur(h)).filter((b) => cntAt(b.from) > 0).map((b) => `<label class="inline">${b.from}~${b.to}시 <small>(${cntAt(b.from)}면)</small> <input name="cnh_${b.key}" maxlength="80" value="${esc(cur(b.from))}" placeholder="${Array.from({ length: cntAt(b.from) }, (_, i) => i + 1).join(', ')}" style="width:${Math.max(84, cntAt(b.from) * 44)}px"></label>`).join('') : `<label class="inline">코트 <input name="cn_all" maxlength="80" value="${esc((s.courtNames || []).join(', '))}" placeholder="${Array.from({ length: s.courts }, (_, i) => i + 1).join(', ')}" style="width:${Math.max(96, s.courts * 44)}px"></label><button type="button" class="small" id="wk-cn-byhour">시간대별로</button>`}<button type="submit" class="small primary">저장</button><button type="button" class="small" id="wk-cn-cancel">취소</button></form>`; }
    const members = [...state.players].sort((a, b) => a.name.localeCompare(b.name, 'ko'));
    const chip = (id, name, a, guest) => `<button class="chip wk-chip ${a ? 'on ' + (a.g === 'F' ? 'f' : 'm') : ''} ${guest ? 'guest' : ''} ${W.edit?.id === id ? 'sel' : ''} ${W.me === id ? 'me' : ''}" data-wk-chip="${esc(id)}" ${closed ? 'disabled' : ''}>${guest ? '<span class="gmark">G</span>' : ''}${a?.y ? '<span class="ymark">양보</span>' : ''}${esc(name)}${a ? `<small>${esc(wkShort(a.from))}~${esc(wkShort(a.until))}</small>` : ''}</button>`;
    const guests = att.filter((p) => p.guest);
    html += `<h3>${tour ? '참가' : '참석'} ${att.length}명 <span class="sub">(남 ${att.filter((p) => p.gender !== 'F').length} · 여 ${att.filter((p) => p.gender === 'F').length})${att.length ? ' · ' + hours.map((h) => `${h}시 ${cnt(h)}`).join(' · ') : ''}</span></h3>
      <p class="hint">${tour ? (wkClosed(doc) ? '지난 대회의 참가 기록입니다.' : closed ? '참가 신청은 관리자에게 알려 주세요.' : '이름을 누르고 도착·퇴장 시각을 고르면 참가 신청이 저장됩니다 (누구나). 클럽 명단에 없는 분은 [+ 게스트]로 추가하세요.') : wkClosed(doc) ? '지난 모임의 참석 기록입니다.' : closed ? '참석·대진은 관리자가 입력합니다. 참석 여부는 관리자에게 알려 주세요.' : '이름을 누르고 도착·퇴장 시각을 고르면 참석이 저장됩니다. 클럽 명단에 없는 분은 [+ 게스트]로 추가하세요.'}</p>
      <div class="chips wk-chips">${members.map((p) => chip(p.id, p.name, doc.attendance[p.id], false)).join('')}${guests.map((p) => chip(p.id, p.name, doc.attendance[p.id], true)).join('')}${closed ? '' : `<button class="chip wk-chip add ${W.edit?.guest && !W.edit.id ? 'sel' : ''}" id="wk-guest-add">+ 게스트</button>`}</div>`;
    if (W.edit && !closed) html += wkPanelHtml(s);
    if (tour?.mode === 'team') html += tourTeamsHtml(doc, closed);
    html += `<div class="wk-status-row"><span id="wk-status" class="sub"></span><button id="wk-retry" class="small" hidden>다시 시도</button></div>`;
    html += wkScheduleHtml(doc, s, closed);
    if (tour) html += tourResultsHtml(doc, s) + tourStandingsHtml(doc);
    box.innerHTML = html; tourVenueSync(tour ? doc : null); // 지도(iframe)는 바뀔 때만 다시 그린다
    wkStatus(W.busy ? '저장 중…' : W.failed.length ? `저장하지 못한 변경 ${W.failed.length}건 · 다시 시도를 누르세요` : W.lastMsg || '', !!W.failed.length);
    const ni = $('#wk-guest-name'); if (ni && W.edit?.guest && !W.edit.id && !W.edit.name) ni.focus();
  }
  function wkPanelHtml(s) {
    const e = W.edit;
    const hb = (kind, list) => list.map((t) => `<button class="hbtn ${t.endsWith(':00') ? '' : 'half'} ${e[kind] === t ? 'sel' : ''}" data-wk-hour="${t}" data-wk-kind="${kind}">${wkShort(t)}</button>`).join('');
    const isNew = e.guest && !e.id;
    return `<div class="wk-panel">
      <div class="wk-panel-head">${e.guest ? `<input id="wk-guest-name" placeholder="게스트 이름" maxlength="20" autocomplete="off" value="${esc(e.name || '')}" title="${isNew ? '' : '이름을 고치면 이 게스트의 참석·대진은 그대로 두고 이름만 바뀝니다'}"><span class="wk-gender"><button class="hbtn ${e.gender === 'M' ? 'sel' : ''}" data-wk-gender="M">남</button><button class="hbtn ${e.gender === 'F' ? 'sel' : ''}" data-wk-gender="F">여</button></span>` : `<b>${esc(e.name)}</b>`}${e.attending ? '<span class="tag">참석 중</span>' : ''}</div>
      <div class="wk-hours"><span class="lbl">도착</span>${hb('from', wkArriveTimes(s))}</div>
      <div class="wk-hours"><span class="lbl">퇴장</span>${hb('until', wkLeaveTimes(s))}</div>
      ${e.guest ? `<div class="wk-hours wk-lv"><span class="lbl">구력</span><button class="hbtn career ${e.lv == null ? 'sel' : ''}" data-wk-lv="" type="button">모름</button>${WK_CAREER.map(([label, v]) => `<button class="hbtn career ${e.lv != null && wkCareerLv(e.lv) === v ? 'sel' : ''}" data-wk-lv="${v}" type="button">${label}</button>`).join('')}<span class="sub">대진을 고르게 짜는 데만 쓰고 화면에는 표시하지 않습니다</span></div>` : ''}
      ${e.guest ? '' : `<div class="wk-hours"><span class="lbl">양보</span><button class="hbtn ${e.yield ? 'sel' : ''}" id="wk-yield" type="button">${e.yield ? '양보함 — 경기 수를 1 적게' : '양보 안 함'}</button><span class="sub">양보하면 기대 경기 수가 1 줄어 자리가 모자랄 때 먼저 빠지고, 다시 섞어도 유지됩니다</span></div>`}
      <div class="row"><button id="wk-save" class="primary">${esc(wkShort(e.from))}~${esc(wkShort(e.until))}시 참석${e.attending ? '으로 변경' : ''}</button>${e.attending ? `<button id="wk-absent" class="danger-text">${e.guest ? '게스트 삭제' : '불참'}</button>` : ''}<button id="wk-close">닫기</button></div>
    </div>`;
  }
  function wkOpen(id) {
    const doc = W.doc; if (!doc) return; const s = wkSettings(doc); const a = doc.attendance[id]; const p = playerById(id); if (!a && !p) return;
    W.edit = { id, guest: a ? !!a.guest : false, name: a?.n || p?.name || '', gender: a?.g || (p?.gender === 'F' ? 'F' : 'M'), from: a?.from || s.startTime, until: a?.until || s.endTime, attending: !!a, yield: !!a?.y, lv: Number.isFinite(a?.lv) ? a.lv : null };
    renderWeeklyView(); $('.wk-panel')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
  async function wkSaveEdit() {
    const e = W.edit; if (!e) return; let id = e.id; const name = (e.name || '').trim();
    if (e.guest) {
      if (!name) { toast('게스트 이름을 입력하세요'); $('#wk-guest-name')?.focus(); return; }
      if (!['M', 'F'].includes(e.gender)) { toast('게스트의 남/여를 골라 주세요'); return; }
      if (state.players.some((p) => p.name === name)) { toast(`${name} 님은 클럽 명단에 있습니다 · 명단에서 이름을 눌러 주세요`); return; }
      const dup = Object.entries(W.doc?.attendance || {}).find(([k, a]) => k !== id && a.guest && a.n === name); if (dup) { toast(`같은 이름의 게스트(${name})가 이미 있습니다`); return; } // 기존 게스트 이름 고치기: id 는 그대로 두고 이름만 바꾼다 (대진의 참조가 끊기지 않음)
      if (!id) { id = guestId(name); if (W.doc?.attendance?.[id] && W.doc.attendance[id].n !== name) id = guestId(name + '#' + Date.now().toString(36)); } /* 이름을 고친 게스트가 그 id 를 쓰고 있으면 새 id */
    }
    if (toMin(e.from) >= toMin(e.until)) { toast('퇴장 시각이 도착보다 뒤여야 합니다'); return; }
    W.edit = null;
    const ok = await wkSend({ op: 'set', path: 'attendance.' + id, value: { n: name, g: e.gender === 'F' ? 'F' : 'M', from: e.from, until: e.until, ...(e.guest ? { guest: true } : {}), ...(e.yield && !e.guest ? { y: true } : {}), ...(e.guest && Number.isFinite(e.lv) ? { lv: e.lv } : {}) } });
    if (ok && e.yield && !e.guest && W.doc?.attendance?.[id] && !W.doc.attendance[id].y) toast('⚠ 양보 표시가 저장되지 않았습니다 — 저장 서버(Code.gs)가 옛 버전입니다. Apps Script 를 새 버전으로 배포해 주세요'); /* 옛 프록시는 모르는 필드를 버린다 */
    if (ok && e.guest && Number.isFinite(e.lv) && W.doc?.attendance?.[id] && !Number.isFinite(W.doc.attendance[id].lv)) toast('⚠ 게스트 구력이 저장되지 않았습니다 — 저장 서버(Code.gs)가 옛 버전(v7 미만)입니다. Apps Script 를 새 버전으로 배포해 주세요');
    if (ok && !e.guest && !W.me) { W.me = id; localStorage.setItem('tennisweet.me', id); renderWeeklyView(); }
  }
  $('#wk-view')?.addEventListener('click', async (e) => {
    const t = e.target;
    const ses = t.closest('[data-wk-session]'); if (ses) { wkSelect(ses.dataset.wkSession); return; }
    if (t.closest('#wk-cn-edit')) { if (!W.cnEdit && tourOf(W.doc) && !(await wkRequireAuth('tour'))) return; W.cnEdit = !W.cnEdit; renderWeeklyView(); if (W.cnEdit) $('#wk-cn-form input')?.focus(); return; } // 대회의 코트 번호는 대진표 비밀번호
    if (t.closest('#wk-cn-cancel')) { W.cnEdit = false; W.cnByHour = false; renderWeeklyView(); return; }
    if (t.closest('#wk-cn-byhour')) { W.cnByHour = true; renderWeeklyView(); return; }
    const chip = t.closest('[data-wk-chip]'); if (chip && !chip.disabled) { wkOpen(chip.dataset.wkChip); return; }
    if (t.closest('#wk-guest-add')) { const s = wkSettings(W.doc); W.edit = { id: null, guest: true, name: '', gender: '', from: s.startTime, until: s.endTime, attending: false }; renderWeeklyView(); return; }
    const hb = t.closest('[data-wk-hour]'); if (hb && W.edit) { const k = hb.dataset.wkKind, v = hb.dataset.wkHour; W.edit[k] = v; const st = wkSettings(W.doc); const step = (st.matchMinutes || 30) + (st.breakMinutes || 0); if (k === 'from' && W.edit.until <= v) W.edit.until = hhmm(toMin(v) + step); if (k === 'until' && W.edit.from >= v) W.edit.from = hhmm(toMin(v) - step); renderWeeklyView(); return; }
    const gb = t.closest('[data-wk-gender]'); if (gb && W.edit) { W.edit.gender = gb.dataset.wkGender; renderWeeklyView(); return; }
    if (t.closest('#wk-yield') && W.edit) { W.edit.yield = !W.edit.yield; renderWeeklyView(); return; }
    const lb = t.closest('[data-wk-lv]'); if (lb && W.edit) { const v = parseFloat(lb.dataset.wkLv); if (Number.isFinite(v) && W.edit.lv != null && wkCareerLv(W.edit.lv) === v) return; /* 이미 선택된 구간: 옛 NTRP 값(예: 4.5)을 표시만 묶어 둔 것이라 다시 눌러도 바꾸지 않는다 */ W.edit.lv = Number.isFinite(v) ? v : null; renderWeeklyView(); return; }
    if (t.closest('#wk-close')) { W.edit = null; renderWeeklyView(); return; }
    if (t.closest('#wk-save')) { await wkSaveEdit(); return; }
    if (t.closest('#wk-absent') && W.edit) { const { id, name, guest } = W.edit; W.edit = null; if (confirm(guest ? `게스트 ${name} 님을 이 모임에서 삭제할까요?` : `${name} 님을 불참으로 바꿀까요?`)) await wkSend({ op: 'set', path: 'attendance.' + id, value: null }); else renderWeeklyView(); return; }
    if (t.closest('#wk-retry') && W.failed.length) { const ops = W.failed; W.failed = []; W.pending.push(...ops); for (const op of ops) wkQueue = wkQueue.then(() => wkSendNow(op)).catch(() => {}); return; } // 실패분을 순서대로 다시 전송
    if (await tourViewClick(t)) return; // 대회 화면의 팀 구성·수정·삭제
    await wkScheduleClick(t);
  });
  $('#wk-admin-list')?.addEventListener('click', async (e) => { const del = e.target.closest('[data-wk-del]'); if (del) await wkDeleteSession(del.dataset.wkDel); });
  $('#wk-view')?.addEventListener('input', (e) => { if (e.target.id === 'wk-guest-name' && W.edit) W.edit.name = e.target.value; });
  $('#wk-view')?.addEventListener('change', (e) => { if (tourViewChange(e.target)) return; if (e.target.id === 'wk-me') { W.me = e.target.value || ''; if (W.me) localStorage.setItem('tennisweet.me', W.me); else localStorage.removeItem('tennisweet.me'); renderWeeklyView(); } });
  $('#wk-view')?.addEventListener('submit', async (e) => { const f = e.target; if (f.id !== 'wk-cn-form') return; e.preventDefault(); if (!W.doc || wkClosed(W.doc) || !wkCanWrite()) return; if (TOUR_ID_RE.test(W.doc.id) && !(await wkRequireAuth('tour'))) return; /* 대회의 코트 번호는 비밀번호 */ const fd = new FormData(f); const keyOf = {}; f.querySelectorAll('input[name^="cnh_"]').forEach((i) => { const k = +i.name.slice(4); keyOf[k] = i.name; }); const starts = Object.keys(keyOf).map(Number).sort((a, b) => a - b); const inputOf = (h) => { let pick = null; for (const k of starts) if (k <= h) pick = k; return pick == null ? null : keyOf[pick]; }; // 그 시각이 속한 구간의 입력칸 (구간 시작이 h 이하인 것 중 마지막)
    const value = wkCourtNamesFromForm(wkHours(wkSettings(W.doc)), (h) => { const n = inputOf(h); return n ? fd.get(n) : null; }, fd.get('cn_all')); W.cnEdit = false; W.cnByHour = false; await wkSend({ op: 'set', path: 'courtNames', value }); }); // 코트 번호 저장 (누구나): 공통이면 배열, 시간대별이면 { 시: [번호] }
  $('#wk-view')?.addEventListener('keydown', (e) => { if (e.target.id === 'wk-guest-name' && e.key === 'Enter') { e.preventDefault(); $('#wk-save')?.click(); } if (e.key === 'Enter' && e.target.closest?.('.wk-score-ed')) { e.preventDefault(); e.target.closest('.wk-score-ed').querySelector('[data-wk-score-save]')?.click(); } });
  // ---- 대진 생성: 기존 개인전 생성기를 참석자·세션 설정으로 잠시 바꿔 호출 (NTRP = 레벨로 균형만, 특별 규칙·개인 선호 없음). 이력·고정 경기는 GEN_HOOK 으로 주입 ----
  function wkFromSlot(doc, s) { if (!isToday(doc.date)) return 0; const now = new Date(); const cur = now.getHours() * 60 + now.getMinutes(); const n = maxSlots(s); for (let i = 0; i < n; i++) if (slotStartMin(s, i) > cur) return i; return n; } // 아직 시작하지 않은 첫 시간대
  const wkInputHash = (doc) => fnv1a(wkAttendees(doc).map((p) => `${p.id}:${p.from}-${p.until}${p.yield ? 'y' : ''}${p.lv != null ? 'L' + p.lv : ''}`).join(',') + (doc.tour?.mode === 'team' ? `|T${doc.tour.teamCount}:${(doc.tour.teams || []).map((t) => t.join('.')).join('/')}` : '')).toString(36); // 팀전 대회는 팀 구성이 바뀌어도 '다시 짜기' 대상
  const WK_TYPES = [['FF', '여복', 'f'], ['MM', '남복', 'm'], ['FM', '혼복', 'x'], ['MIX', '잡복', 'j']]; // 생성할 때 고르는 경기 종류 (기본 전부)
  const WK_TYPES_KEY = 'tennisweet.wk.types';
  /** 대진을 만들 때 뺀 종류: 저장 서버(Code.gs)가 모르는 칸을 버리므로 inputHash 뒤에 '~글자들'로 붙여 함께 저장한다. 뺀 종류가 없으면 아무것도 붙지 않는다. 반환 { FF, MM, FM, MIX } (참이면 허용), 전부 허용이면 null */
  function wkSchTypes(sch) { const t = String(sch?.inputHash || '').split('~')[1]; if (!t) return null; const o = {}; for (const [c, , k] of WK_TYPES) o[c] = t.includes(k); return WK_TYPES.some(([c]) => o[c]) && !WK_TYPES.every(([c]) => o[c]) ? o : null; }
  const wkSchHash = (sch) => String(sch?.inputHash || '').split('~')[0]; // 참석 변경 비교용 (종류 표시를 뗀 값)
  function wkTypesLocal(id) { if (id in W.typesMem) return W.typesMem[id]; try { const v = JSON.parse(localStorage.getItem(WK_TYPES_KEY) || '{}')?.[id]; if (Array.isArray(v) && v.length && v.every((c) => WK_TYPES.some(([k]) => k === c))) return v; } catch {} return null; }
  /** 다음 생성에 쓸 경기 종류: 이 기기에서 고르는 중인 값이 있으면 그것, 없으면 지금 대진이 쓴 값. 반환은 wkSchTypes 와 같다 */
  function wkTypesOf(doc) { const v = wkTypesLocal(doc.id); if (!v) return wkSchTypes(doc.schedule); if (WK_TYPES.every(([c]) => v.includes(c))) return null; const o = {}; for (const [c] of WK_TYPES) o[c] = v.includes(c); return o; }
  /** 고르는 중인 값 저장 (지금 대진과 같아지면 지운다). next = null 이면 지운다. 저장소를 못 쓰는 기기에서도 페이지가 열려 있는 동안은 동작한다 */
  function wkTypesSave(doc, next) { const id = doc.id; const sch = wkSchTypes(doc.schedule); const same = !next || WK_TYPES.every(([c]) => next.includes(c) === (!sch || !!sch[c])); if (same) delete W.typesMem[id]; else W.typesMem[id] = next; let all = {}; try { const p = JSON.parse(localStorage.getItem(WK_TYPES_KEY) || '{}'); if (p && typeof p === 'object' && !Array.isArray(p)) all = p; } catch {} if (same) delete all[id]; else all[id] = next; for (const k of Object.keys(all).sort().slice(0, -8)) delete all[k]; try { localStorage.setItem(WK_TYPES_KEY, JSON.stringify(all)); } catch {} }
  function wkTypesHtml(doc) { const ty = wkTypesOf(doc); const off = WK_TYPES.filter(([c]) => ty && !ty[c]).map(([, l]) => l); return `<div class="row wk-types" role="group" aria-label="만들 경기 종류"><span class="sub">경기 종류</span>${WK_TYPES.map(([c, l]) => `<button type="button" class="chip ${!ty || ty[c] ? 'on' : ''}" aria-pressed="${!ty || ty[c] ? 'true' : 'false'}" data-wk-type="${c}">${l}</button>`).join('')}${off.length ? `<span class="hint">${off.join('·')} 없이 만듭니다${(doc.schedule?.matches || []).some((m) => { const f = (x) => doc.attendance[x.slice(2)]?.g === 'F'; const wa = m.aIds.filter(f).length, wb = m.bIds.filter(f).length; return !ty[wa + wb === 4 ? 'FF' : wa + wb === 0 ? 'MM' : wa === 1 && wb === 1 ? 'FM' : 'MIX']; }) ? ' · 지금 대진에는 아직 들어 있어 다시 섞어야 빠집니다' : ''}</span>` : ''}</div>`; }
  function generateWeeklySchedule(doc, hist, fromSlot, gen, types, extra) { // types: 뺀 종류가 있을 때 { FF, MM, FM, MIX } (참이면 허용), 전부 허용이면 null. extra.ffMax = 여복 경기 수 상한 (대회)
    const ps = wkAttendees(doc); const s = wkSettings(doc); const ty = types && WK_TYPES.some(([c]) => !types[c]) ? types : null;
    const fixed = fromSlot > 0 ? (doc.schedule?.matches || []).filter((m) => m.slot < fromSlot) : [];
    const inputHash = wkInputHash(doc); const seed = fnv1a(`${doc.id}|${inputHash}|${gen}|${fromSlot}${ty ? '|' + WK_TYPES.filter(([c]) => ty[c]).map(([c]) => c).join('') : ''}`) % 1000000; // 같은 참석 상태·같은 경기 종류면 어느 기기에서 눌러도 같은 판
    const saved = { players: state.players, settings: state.settings, nt: new Map(ntrp) };
    state.players = ps; state.settings = s; ntrp.clear();
    ps.forEach((p) => ntrp.set(p.id, String(wkLevelOf(p)))); // 레벨(관리자가 갱신: NTRP, 여성 −0.5)로 균형. 게스트·미입력은 3.5 로 간주
    { const menLv = ps.filter((p) => p.gender !== 'F').map((p) => wkLevelOf(p)); s.sameNtrpGame = menLv.length >= 4 && (!ty || ty.MM) ? String(Math.max(...menLv)) : ''; if (ty && !ty.FF) s.minWomenDoubles = 0; } // 상위 남복 1경기: 참석 남자 최고 레벨 4명 (모자라면 다음 등급 포함 상위 4명) — 대회의 '동일 NTRP 남복' 장치 재사용
    GEN_HOOK = { fromSlot, fixed, hist: hist || null, mixOk: true, types: ty, ffMax: extra && Number.isInteger(extra.ffMax) ? extra.ffMax : null, oppW: (extra && extra.oppW) || 0, partW: (extra && extra.partW) || 0, prevP: extra && Array.isArray(extra.prev) && extra.prevW ? new Set(extra.prev.flatMap((m) => [m.aIds, m.bIds]).filter((S) => S.length === 2).map(([x, y]) => { const a = x.slice(2), b = y.slice(2); return a < b ? a + '|' + b : b + '|' + a; })) : null, prevW: (extra && extra.prevW) || 0, prevM: extra && Array.isArray(extra.prev) && extra.prevMW ? new Set(extra.prev.filter((m) => m.aIds.length === 2 && m.bIds.length === 2).map((m) => { const k = (S) => { const a = S[0].slice(2), b = S[1].slice(2); return a < b ? a + '|' + b : b + '|' + a; }; const ka = k(m.aIds), kb = k(m.bIds); return m.slot + ':' + (ka < kb ? ka + '/' + kb : kb + '/' + ka); })) : null, prevMW: (extra && extra.prevMW) || 0, noise: extra && extra.noiseW ? { w: extra.noiseW, mw: extra.matchNoiseW || 0, seed, map: {} } : null, ffLoose: TOUR_ID_RE.test(String(doc.id || '')), fmMenW: (extra && extra.fmMenW) || 0, adj: wkAdjSet(ps, TOUR_ID_RE.test(String(doc.id || '')) ? 'tour' : 'weekly'), adjP: WK_ADJ.P, adjO: WK_ADJ.O };
    try {
      const sch = generateRotation(s, seed);
      const matches = sch.matches.map((m) => ({ id: `s${m.slot}c${m.court}`, slot: m.slot, court: m.court, aIds: m.aIds, bIds: m.bIds })).sort((a, b) => a.slot - b.slot || a.court - b.court);
      if (ty && !matches.some((m) => m.slot >= fromSlot)) throw new Error('고른 경기 종류로 만들 수 있는 경기가 없습니다. 종류를 더 고르거나 참석 구성을 확인해 주세요.'); // '남은 시간대 다시 짜기'도 기존 대진을 지우지 않는다
      return { seed, gen, fromSlot, inputHash: ty ? `${inputHash}~${WK_TYPES.filter(([c]) => ty[c]).map(([, , k]) => k).join('')}` : inputHash, at: new Date().toISOString(), by: W.me || '', matches };
    } finally { GEN_HOOK = null; state.players = saved.players; state.settings = saved.settings; ntrp.clear(); saved.nt.forEach((v, k) => ntrp.set(k, v)); }
  }
  // ---- 대회 대진: 개인전 = 정기 모임 생성기(잡복 없이, 여복 경기 수 지정), 팀전 = 팀전 생성기(팀 대 팀, 양쪽 같은 종류라 잡복이 없다). 지난 대회의 같은 조·같은 팀은 되도록 다시 묶지 않는다 ----
  // 편성 보정: keys 에 해당하는 참석자 쌍은 같은 코트(같은 조·상대)에 되도록 배정하지 않는다. on = 전체 켜기/끄기, weekly·tour = 정기 모임·대회별 적용 (끄면 보정 없이 전과 글자 단위로 같은 판). keys = fnv1a('wk-adj|' + 작은 id + '|' + 큰 id)
  // P·O = 같은 조·상대일 때 코트 비용과 판 점수에 더하는 값 — 빈 코트(5e4)·경기 수 공정(3e4)보다는 아래, 실력 균형·다양성 항목보다는 위. 팀전은 teamP·teamO 로 짝·상대를 고르되 경기 수 공정이 나빠지는 판은 고르지 않는다. 화면에는 표시하지 않는다
  const WK_ADJ = { on: true, weekly: true, tour: true, keys: new Set([1203994986, 2337758973]), P: 2e4, O: 8000, teamP: 3000, teamO: 1500 };
  /** 참석자(ps) 가운데 편성 보정에 해당하는 쌍의 열쇠('a|b', id 순) 집합. kind = 'weekly' | 'tour'. 꺼져 있거나 해당하는 쌍이 없으면 null */
  const wkAdjSet = (ps, kind) => { if (!WK_ADJ.on || !WK_ADJ[kind]) return null; const S = new Set(); for (let i = 0; i < ps.length; i++) for (let j = i + 1; j < ps.length; j++) { const a = ps[i].id, b = ps[j].id, k = a < b ? a + '|' + b : b + '|' + a; if (WK_ADJ.keys.has(fnv1a('wk-adj|' + k))) S.add(k); } return S.size ? S : null; };
  const TOUR_TYPES = { FF: true, MM: true, FM: true, MIX: false }; // 대회는 잡복 없이
  const TOUR_DIV = { oppW: 1500, partW: 3000, teamOppGen: 150, teamPartGen: 500, teamOpp: 600, teamPart: 3000, prevW: 400, noiseW: 1000, prevTeamMatch: 250, prevMW: 300, matchNoiseW: 300, teamGenNoise: 40, fmMenW: 1500 }; // 대회는 최대한 다양한 상대와 (사용자 요청 11/16): 개인전 oppW·partW = 같은 상대(여자끼리 제외)·같은 짝을 다시 만날 때 판 점수·코트 비용에 더하는 값 — 팀 합 1.0 이상(3300)보다는 아래, 혼복 1.0 이상(900)보다는 위. 실제 명단 4개 실험: 남자 등 상대 반복 평균 4.4 → 1.7, 짝 반복 0, 1.5 이상 차이 0. 팀전은 생성기(후보 절반)·판 점수 무게. 다시 섞기(11/16): 씨드만 바꾸면 같은 최적판으로 모여 같은 판이 다시 나왔다(8번 중 4번 동일) → prevW = 지금 판과 같은 짝 1개당 가산, noiseW = 짝마다 씨드에서 정해지는 0~noiseW 가산(pairNoise). 11/26 명단 6연속 다시 섞기: 동일한 판 0, 직전과 같은 경기 4.2 → 1.7/12, 같은 짝 15.8 → 11/24 (실력 균형 규칙 때문에 아무 제약 없는 무작위도 9쯤), 품질은 상대 반복 2.5 → 2.8·팀 합 1.0+ 0.5 → 0.7·1.5+ 0. '좋은 판 중 무작위'·'최근 2~3판 기억'은 효과가 없어 넣지 않았다. 검토 반영(11/16): prevMW = 지금 판과 같은 시간대·같은 경기 1개당 가산, matchNoiseW = 경기마다 씨드별 0~matchNoiseW 가산 — 5~6명처럼 짝 구성이 사실상 정해지는 명단에서 같은 판이 다시 나오던 것(5명 12연속 중 3번 → 0번). teamGenNoise = 팀전 다시 섞기에서 추가 후보 40개를 만들 때 짝마다 주는 씨드별 0~teamGenNoise 가산 — 좋은 판이 몇 개뿐인 명단에서 같은 판이 번갈아 나오던 것(11/26 명단 2팀 13판 중 서로 다른 판 4 → 9, 품질 그대로; 고르는 단계 가산점은 효과가 없었다)
  const tourOf = (doc) => (doc && TOUR_ID_RE.test(String(doc.id || '')) && doc.tour ? doc.tour : null);
  const tourTeamName = (tour, i) => tour?.teamNames?.[i] || `${i + 1}팀`;
  const TOUR_HIST_MAX = 6; // 참고하는 지난 대회 수 (가장 최근 1, 그 전 0.5, 0.25 …)
  const tourPlayed = (d) => Object.keys(d.results || {}).length > 0 || Object.keys(d.done || {}).length > 0 || d.status === 'closed'; // 점수·완료 표시가 있거나 결과를 보관한 대회 = 실제로 치른 대회
  /** 같은 날짜에 만든 대회가 여럿이면(이름을 달리해 만들어 둔 대진들) 실제로 치른 것만 남긴다. 그런 것이 없으면 대진이 있는 첫 대회 하나만 — 쓰지 않은 대진까지 지난 대진으로 세지 않게. docs = 세션·보관 문서 배열 (대회가 아닌 문서와 못 읽은 null 은 그대로 둔다) */
  function tourPlayedOnly(docs) {
    docs = docs.filter((d) => !d || !d.deleted); /* 목록에서 뺀 대회는 세지 않는다 (목록이 낡은 기기에서도) */
    const groups = {}; for (const d of docs) if (d && TOUR_ID_RE.test(String(d.id || ''))) (groups[d.date] ??= []).push(d);
    const drop = new Set();
    for (const g of Object.values(groups)) { if (g.length < 2) continue; const withSch = g.filter((d) => d.schedule?.matches?.length).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)); const pl = withSch.filter(tourPlayed); const keep = new Set((pl.length ? pl : withSch.slice(0, 1)).map((d) => d.id)); for (const d of g) if (!keep.has(d.id)) drop.add(d.id); }
    return drop.size ? docs.filter((d) => !d || !drop.has(d.id)) : docs;
  }
  /** 같은 날짜에 이름을 달리해 만든 다른 대회들의 대진 { n: 대진이 있는 대회 수, failed: 읽지 못한 대회 수, matches: 그 경기들을 이어 붙인 것 }. 대진 생성·다시 섞기가 그 판들과 다른 판을 내도록 '지금 판'처럼 피한다 — 참가자가 같아도 대회마다 다른 대진이 나오게 (씨드만 다르면 같은 최적판으로 모인다). 읽지 못한 대회는 건너뛴다 */
  async function tourSiblingMatches(doc) {
    const sibs = (W.index?.tours || []).filter((t) => t.date === doc.date && t.id !== doc.id); if (!sibs.length) return { n: 0, failed: 0, matches: [] };
    let failed = 0;
    const docs = await Promise.all(sibs.map(async (t) => {
      const q = [...W.pending, ...W.failed].filter((op) => op.session === t.id && op.op === 'generate').pop(); if (q) return { schedule: q.value && Array.isArray(q.value.matches) ? { matches: q.value.matches } : null }; // 이 기기에서 방금 만든(아직 저장 중인) 대진이 서버 사본보다 새롭다
      try { const d = await Promise.race([wkReadSession(t.id), new Promise((r) => setTimeout(() => r(null), 4000))]); if (!d) { failed++; return null; } return assertWeekly(d); } catch { failed++; return null; } }));
    const have = docs.filter((d) => d && !d.deleted && d.schedule?.matches?.length);
    return { n: have.length, failed, matches: have.flatMap((d) => d.schedule.matches) };
  }
  /** 지난 대회들(만든 대회 + 옛 보관본)에서 사람 쌍별 같은 조(partner)·상대(opp)·같은 팀(mate) 무게. 날짜가 이 대회보다 앞선 것만, 파일 하나를 못 읽어도 나머지로 */
  async function tourHistory(doc) {
    const H = { partner: {}, opp: {}, mate: {}, n: 0, failed: 0 }; const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const add = (o, k, v) => (o[k] = (o[k] || 0) + v);
    let events = T.index?.events; if (!events) { try { const raw = await archRead('archive/index.json'); events = Array.isArray(raw?.events) ? raw.events : []; } catch { events = []; } }
    const list = [...(W.index?.tours || []).filter((t) => t.id !== doc.id && t.date < doc.date).map((t) => ({ ses: true, id: t.id, date: t.date })), ...events.filter((e) => e && ARCH_RE.test(String(e.id || '')) && /^\d{4}-\d{2}-\d{2}$/.test(String(e.date || '')) && e.date < doc.date).map((e) => ({ ses: false, id: e.id, date: e.date }))].sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).filter((x, i, arr) => new Set(arr.slice(0, i + 1).map((y) => y.date)).size <= TOUR_HIST_MAX); // 최근 6개 날짜까지 (같은 날짜에 이름을 달리해 만든 대회가 여럿일 수 있어 날짜 수로 자른다 — 그 날짜의 대회는 모두 읽어야 '치른 대회'를 가릴 수 있다)
    const docs0 = await Promise.all(list.map(async (x) => { const late = new Promise((r) => setTimeout(() => r(null), 5000)); try { if (x.ses) { if (W.id === x.id && W.doc) return W.doc; if (W.cache[x.id]) return W.cache[x.id]; let d = await Promise.race([dataRead(`weekly/sessions/${x.id}.json`), late]); if (d) { d = assertWeekly(d); W.cache[x.id] = d; } return d; } const d = await Promise.race([archRead(`archive/${x.id}.json`), late]); return d ? assertArchive(d) : null; } catch { return null; } }));
    const docs = tourPlayedOnly(docs0); // 같은 날짜에 여럿이면 실제로 치른 대회만
    let rank = 0;
    for (const d of docs) {
      if (rank >= TOUR_HIST_MAX) break; if (!d) { H.failed++; continue; } if (!d.schedule?.matches?.length) continue; const w = Math.pow(0.5, rank++); H.n++;
      const units = {}; for (const u of d.units || []) units[u.id] = u;
      for (const m of d.schedule.matches) { const A = recSide(m, 'a', units), B = recSide(m, 'b', units); for (const S of [A, B]) if (S.length === 2) add(H.partner, key(S[0], S[1]), w); for (const x of A) for (const y of B) add(H.opp, key(x, y), w); }
      const teams = d.tour ? (d.tour.mode === 'team' ? d.tour.teams : null) : d.settings?.mode === 'team' ? (d.units || []).map((u) => u.playerIds) : null; // 팀전이었으면 같은 팀
      for (const t of teams || []) for (let i = 0; i < t.length; i++) for (let j = i + 1; j < t.length; j++) add(H.mate, key(t[i], t[j]), w);
    }
    return H;
  }
  /** 개인전 대회의 이력 = 지난 대회 (hw 는 정기 모임 이력 — 대회에서는 null 로 부른다, 11/16 사용자 결정). 지난 대회에서 같은 조였던 쌍은 '가장 최근 조합'과 같은 무게로 피하고(실력 균형보다 먼저, 그 전 대회는 절반), 상대는 가볍게 */
  function tourMergeHist(hw, ht) {
    const H = hw ? { ...hw, partner: { ...hw.partner }, opp: { ...hw.opp }, recentP: { ...(hw.recentP || {}) }, recentO: { ...(hw.recentO || {}) }, fmWomen: { ...(hw.fmWomen || {}) } } : { partner: {}, opp: {}, fmWomen: {}, recentP: {}, recentO: {}, sessions: 0, failed: 0 };
    if (!ht) return H;
    for (const [k, v] of Object.entries(ht.partner)) { H.partner[k] = (H.partner[k] || 0) + v; H.recentP[k] = Math.max(H.recentP[k] || 0, Math.min(1, v)); }
    for (const [k, v] of Object.entries(ht.opp)) H.opp[k] = (H.opp[k] || 0) + v * 0.5;
    H.sessions = (H.sessions || 0) + ht.n; H.failed = (H.failed || 0) + ht.failed; H.tours = ht.n; return H;
  }
  /** 팀 나누기 (팀전 대회). keep 이 있으면 그 팀은 그대로 두고 팀이 없는 참가자만 넣는다(빠진 사람은 뺀다). 없으면 기존 팀전 배정(도착 구간·실력·성별 균형)을 여러 번 만들어
   *  같은 도착 시각끼리 맞바꾸며 팀별 여성 수 차이(가장 무겁게: 팀 대 팀은 양쪽 같은 종류라 여성 수가 다르면 경기가 비거나 몰린다) · '지난 대회에서 같은 팀(1)·같은 조(0.5)였던 쌍' · 팀 실력 합 차이를 줄인 것을 고른다 */
  function tourBuildTeams(doc, ht, keep) {
    const n = doc.tour.teamCount; const att = wkAttendees(doc); const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a);
    const pw = (a, b) => (ht ? (ht.mate[key(a, b)] || 0) + 0.5 * (ht.partner[key(a, b)] || 0) : 0);
    const lv = {}, P = {}; for (const p of att) { lv[p.id] = wkLevelOf(p); P[p.id] = p; }
    const sumLv = (t) => t.reduce((a, id) => a + lv[id], 0); const avgAll = att.length ? att.reduce((a, p) => a + lv[p.id], 0) / att.length : 0;
    if (keep) { // 이미 나눈 팀원은 그대로 둔다 (불참으로 바뀐 사람도 — 지난 경기의 팀 기록이 바뀌지 않게, 대진에서는 빠진다)
      const teams = Array.from({ length: n }, (_, i) => [...(keep[i] || [])]); const has = new Set(teams.flat()); const live = (t) => t.filter((id) => P[id]);
      for (const p of att.filter((q) => !has.has(q.id)).sort((a, b) => toMin(a.from) - toMin(b.from) || lv[b.id] - lv[a.id] || (a.id < b.id ? -1 : 1))) {
        let bt = 0, bc = Infinity; teams.forEach((t0, i) => { const t = live(t0); const c = t.length * 1e4 + t.filter((id) => P[id].gender === p.gender).length * 1e3 + t.reduce((a, id) => a + pw(p.id, id), 0) * 500 + sumLv(t) * 10; if (c < bc) { bc = c; bt = i; } }); teams[bt].push(p.id);
      }
      return teams;
    }
    const fShare = att.length ? att.filter((p) => p.gender === 'F').length / att.length : 0; const fOf = (t) => t.filter((id) => P[id].gender === 'F').length;
    const blocks = [...new Set(att.map((p) => p.from))]; const blkOff = (teams) => { let o = 0; for (const b of blocks) { const c = teams.map((t) => t.filter((id) => P[id].from === b).length); const avg = c.reduce((a, x) => a + x, 0) / n; for (const x of c) o += Math.max(0, Math.abs(x - avg) - 0.5); } return o; }; // 도착 시각별로 팀마다 고르게
    const cost = (teams) => { let rep = 0, bal = 0, fem = 0; for (const t of teams) { for (let i = 0; i < t.length; i++) for (let j = i + 1; j < t.length; j++) rep += pw(t[i], t[j]); bal += Math.abs(sumLv(t) - avgAll * t.length); fem += Math.max(0, Math.abs(fOf(t) - fShare * t.length) - 0.5); } return fem * 5000 + blkOff(teams) * 2000 + rep * 1000 + bal * 150; }; // 여성 수는 반올림 차이(0.5)까지 허용
    const saved = { players: state.players, settings: state.settings, units: state.units, nt: new Map(ntrp) }; const base = fnv1a(`${doc.id}|${wkInputHash(doc)}|teams`);
    let best = null, bestC = Infinity;
    try {
      state.players = att; state.settings = { ...state.settings, mode: 'team' }; ntrp.clear(); att.forEach((p) => ntrp.set(p.id, String(lv[p.id])));
      for (let k = 0; k < 24; k++) {
        seedRng((base + k * 7919) % 1000000); autoBuild(n); const teams = state.units.map((u) => [...u.playerIds]); while (teams.length < n) teams.push([]);
        for (let guard = 0; guard < att.length; guard++) { // 인원 맞추기: 기존 배정은 두 명씩 넣어 6·4 처럼 벌어질 수 있다 → 큰 팀에서 작은 팀으로 한 명씩 (비용이 가장 덜 오르는 사람)
          const sz = teams.map((t) => t.length); const big = sz.indexOf(Math.max(...sz)), small = sz.indexOf(Math.min(...sz)); if (sz[big] - sz[small] <= 1) break;
          let pick = -1, pc = Infinity; teams[big].forEach((id, i) => { teams[big].splice(i, 1); teams[small].push(id); const c = cost(teams); teams[small].pop(); teams[big].splice(i, 0, id); if (c < pc) { pc = c; pick = i; } }); teams[small].push(teams[big].splice(pick, 1)[0]);
        }
        for (let guard = 0; guard < 80; guard++) { // 맞바꾸기: 인원·도착 구간 구성은 그대로라 시간대별 인원에 영향이 없다 (바뀌는 몫만 계산)
          const S = teams.map(sumLv), F = teams.map(fOf); const off = (x, v) => Math.abs(v - avgAll * teams[x].length); const foff = (x, v) => Math.max(0, Math.abs(v - fShare * teams[x].length) - 0.5); let pick = null, gain = 1e-9;
          for (let x = 0; x < n; x++) for (let y = x + 1; y < n; y++) for (let i = 0; i < teams[x].length; i++) for (let j = 0; j < teams[y].length; j++) {
            const a = teams[x][i], b = teams[y][j]; if (P[a].from !== P[b].from) continue;
            let rep = 0; for (const u of teams[x]) if (u !== a) rep += pw(b, u) - pw(a, u); for (const v of teams[y]) if (v !== b) rep += pw(a, v) - pw(b, v);
            const d = lv[b] - lv[a]; const bal = off(x, S[x] + d) + off(y, S[y] - d) - off(x, S[x]) - off(y, S[y]);
            const df = (P[b].gender === 'F' ? 1 : 0) - (P[a].gender === 'F' ? 1 : 0); const fem = df ? foff(x, F[x] + df) + foff(y, F[y] - df) - foff(x, F[x]) - foff(y, F[y]) : 0;
            const delta = fem * 5000 + rep * 1000 + bal * 150; // 같은 도착 시각끼리라 도착 시각별 구성(blkOff)은 그대로
            if (-delta > gain) { gain = -delta; pick = [x, i, y, j]; }
          }
          if (!pick) break; const [x, i, y, j] = pick; [teams[x][i], teams[y][j]] = [teams[y][j], teams[x][i]];
        }
        const c0 = cost(teams);
        if (c0 < bestC - 1e-9) { bestC = c0; best = teams.map((t) => [...t]); }
      }
    } finally { state.players = saved.players; state.settings = saved.settings; state.units = saved.units; ntrp.clear(); saved.nt.forEach((v, k) => ntrp.set(k, v)); }
    return best || Array.from({ length: n }, () => []);
  }
  /** 팀전 판 점수 (작을수록 좋음): 경기 수(코트 채우기) → 같은 팀 안 경기 수 공정(머무는 시간대가 같은 사람끼리 2경기 이상 차이 금지) → 여복 경기 수 → 지난 대회 같은 조 → 이번 대회 안 같은 조·상대 반복 → 양 팀 실력 차 */
  function tourTeamScore(all, s, ps, teams, hp, lvOf, w = { opp: 40, part: 200 }) { // w: 같은 상대(여자끼리 제외)·같은 짝 반복 1회당 무게
    const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const g = {}, pc = {}, oc = {}; let ff = 0, bal = 0, past = 0; const isF = (id) => ps.find((p) => p.id === id)?.gender === 'F';
    for (const m of all) {
      for (const x of [...m.A, ...m.B]) g[x] = (g[x] || 0) + 1; for (const S of [m.A, m.B]) { const k = key(S[0], S[1]); pc[k] = (pc[k] || 0) + 1; past += hp[k] || 0; } for (const a of m.A) for (const b of m.B) oc[key(a, b)] = (oc[key(a, b)] || 0) + 1;
      if ([...m.A, ...m.B].every(isF)) ff++; const d = Math.abs(lvOf(m.A[0]) + lvOf(m.A[1]) - lvOf(m.B[0]) - lvOf(m.B[1])); bal += d >= 1.5 ? 2000 : d >= 1 ? 600 : d >= 0.5 ? 60 : 0;
    }
    const n = maxSlots(s); let gap = 0;
    for (const t of teams) { const byAv = {}; for (const id of t.playerIds) { const p = ps.find((q) => q.id === id); if (!p) continue; let av = 0; for (let i = 0; i < n; i++) if (playerAvailable(p, s, i)) av++; (byAv[av] ??= []).push(g[id] || 0); } for (const arr of Object.values(byAv)) gap += Math.max(0, Math.max(...arr) - Math.min(...arr) - 1); }
    let rep = 0; for (const v of Object.values(pc)) rep += Math.max(0, v - 1) * w.part; for (const [k, v] of Object.entries(oc)) { if (v < 2) continue; const [x, y] = k.split('|'); rep += (v - 1) * (isF(x) && isF(y) ? 40 : w.opp); } // 여자끼리 상대는 여성 수 때문에 겹칠 수밖에 없어 기본 무게
    return -all.length * 1e5 + gap * 2e4 + Math.abs(ff - (s.minWomenDoubles || 0)) * 5000 + past * 800 + rep + bal;
  }
  /** 팀전 대회 대진: 팀 대 팀(코트마다 각 팀 2명, 양쪽 같은 종류). 여러 번 짜서 판 점수가 가장 좋은 것 — 같은 참석·팀이면 어느 기기에서 눌러도 같은 판 */
  function generateTourTeamSchedule(doc, fromSlot, gen, ht, div = TOUR_DIV, prev = null) { // div: 상대·짝 다양성 무게 (실험용으로 바꿀 수 있게), prev = 다시 섞기 전 판 (그 판과 같은 경기가 많은 후보는 고를 때 감점)
    const tour = doc.tour; const ps = wkAttendees(doc); const s0 = wkSettings(doc); const s = { ...s0, maxWomenDoubles: s0.minWomenDoubles };
    const teamOf = {}; (tour.teams || []).forEach((t, i) => t.forEach((id) => (teamOf[id] = i)));
    const teams = (tour.teams || []).map((t, i) => ({ id: 'T' + i, name: tourTeamName(tour, i), playerIds: t.filter((id) => doc.attendance[id]) })).filter((t) => t.playerIds.length >= 2);
    if (teams.length < 2) throw new Error('참가자가 2명 이상인 팀이 둘 이상 있어야 합니다.');
    const hp = { ...(ht?.partner || {}) };
    const mKey = (A, B) => [[...A].sort().join('+'), [...B].sort().join('+')].sort().join('/'); const prevKeys = prev && fromSlot === 0 ? new Set(prev.map((m) => mKey(m.aIds.map((x) => x.slice(2)), m.bIds.map((x) => x.slice(2))))) : null; // 다시 섞기: 지금 판과 같은 경기(네 사람·편이 같은 경기)
    const old = fromSlot > 0 ? (doc.schedule?.matches || []).filter((m) => m.slot < fromSlot) : [];
    const fixed = old.map((m) => { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); return { slot: m.slot, court: m.court, aId: 'T' + teamOf[A[0]], bId: 'T' + teamOf[B[0]], aPlayers: A, bPlayers: B }; });
    const inputHash = wkInputHash(doc); const seed0 = fnv1a(`${doc.id}|${inputHash}|${gen}|${fromSlot}|team`) % 1000000;
    const saved = { players: state.players, settings: state.settings, nt: new Map(ntrp) }; let best = null, bestC = Infinity, err = null;
    const adjSet = wkAdjSet(ps, 'tour'); const pk = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const cands = []; // 편성 보정 (해당하는 쌍이 참가했을 때만): 보정 없이 만든 후보와 보정을 넣은 후보를 모아, 경기 수 공정이 나빠지지 않는 판 가운데서 고른다
    const gstat = (all, n) => { const g = {}; for (const m of all) for (const id of [...m.A, ...m.B]) g[id] = (g[id] || 0) + 1; let minG = Infinity, gap = 0; for (const t of teams) { const v = t.playerIds.map((id) => g[id] || 0); if (!v.length) continue; minG = Math.min(minG, ...v); gap = Math.max(gap, Math.max(...v) - Math.min(...v)); } return { n, minG, gap }; }; // 경기 수·참가자 최소 경기 수·팀 안 경기 수 차이
    try {
      state.players = ps; state.settings = s; ntrp.clear(); ps.forEach((p) => ntrp.set(p.id, String(wkLevelOf(p))));
      const K = prevKeys && div.teamGenNoise ? 80 : 40; // 다시 섞기: 기존 후보 40개는 그대로 두고, 짝마다 씨드에서 정해지는 가산점을 준 후보를 더 만든다 (좋은 판이 몇 개뿐인 명단에서 같은 판이 되돌아오지 않게)
      for (let pass = 0; pass < (adjSet ? 2 : 1); pass++) for (let k = 0; k < K; k++) { // pass 1 = 편성 보정을 넣어 만든 후보 (보정이 없으면 pass 0 만 — 전과 같은 판)
        const sd = (seed0 + k * 7919) % 1000000; const o = k % 2 ? { fromSlot, fixed, hist: hp, oppW: div.teamOppGen, partW: div.teamPartGen } : { fromSlot, fixed, hist: hp }; if (pass === 1) { o.adj = adjSet; o.adjP = WK_ADJ.teamP; o.adjO = WK_ADJ.teamO; } if (k >= 40) { const nm = {}; o.noise = (pk) => (nm[pk] ??= (fnv1a(sd + '|' + pk) % 1000) / 1000 * div.teamGenNoise); }
        let sch; try { sch = generateTeam(s, teams, sd, o); /* 후보의 절반은 기존 무게, 절반은 다양성 무게로 만들고, 고르는 점수는 다양성을 반영한다 (탐욕 생성이 무게에 따라 다른 길로 빠져 어느 한쪽이 나쁜 구성이 있다) */ } catch (e) { err = e; continue; }
        const all = [...fixed.map((m) => ({ A: m.aPlayers, B: m.bPlayers })), ...sch.matches.map((m) => ({ A: m.aPlayers, B: m.bPlayers }))];
        let c = tourTeamScore(all, s, ps, teams, hp, ntrpOf, { opp: div.teamOpp, part: div.teamPart }); if (prevKeys) c += div.prevTeamMatch * sch.matches.filter((m) => prevKeys.has(mKey(m.aPlayers, m.bPlayers))).length; /* 다시 섞기: 지금 판과 같은 경기가 많은 후보는 뒤로 (팀 안의 짝은 가짓수가 적어 짝에 벌점을 주면 대회 안 반복이 늘어난다 — 고르는 단계에서만) */ if (!adjSet) { if (c < bestC) { bestC = c; best = sch; } continue; }
        let hpN = 0, hoN = 0; for (const m of sch.matches) { for (const S of [m.aPlayers, m.bPlayers]) if (S.length === 2 && adjSet.has(pk(S[0], S[1]))) hpN++; for (const a of m.aPlayers) for (const b of m.bPlayers) if (adjSet.has(pk(a, b))) hoN++; }
        cands.push({ sch, c, pen: hpN * WK_ADJ.P + hoN * WK_ADJ.O, pass, st: gstat(all, sch.matches.length) });
      }
      if (adjSet && cands.length) { const base = cands.filter((x) => x.pass === 0).sort((a, b) => a.c - b.c)[0] || cands.slice().sort((a, b) => a.c - b.c)[0]; /* 보정이 없었다면 골랐을 판 */ const ok = cands.filter((x) => x.st.n >= base.st.n && x.st.minG >= base.st.minG && x.st.gap <= base.st.gap); best = ok.sort((a, b) => a.c + a.pen - (b.c + b.pen))[0].sch; } // 경기 수가 줄거나 누군가의 경기 수가 줄거나 팀 안 차이가 벌어지는 판은 고르지 않는다 (피할 수 없으면 양보)
    } finally { state.players = saved.players; state.settings = saved.settings; ntrp.clear(); saved.nt.forEach((v, k) => ntrp.set(k, v)); }
    if (!best) throw err || new Error('배정 가능한 경기가 없습니다.');
    const matches = [...old.map((m) => ({ id: m.id, slot: m.slot, court: m.court, aIds: m.aIds, bIds: m.bIds })), ...best.matches.map((m) => ({ id: `s${m.slot}c${m.court}`, slot: m.slot, court: m.court, aIds: m.aPlayers.map((x) => 'p:' + x), bIds: m.bPlayers.map((x) => 'p:' + x) }))].sort((a, b) => a.slot - b.slot || a.court - b.court);
    return { seed: seed0, gen, fromSlot, inputHash, at: new Date().toISOString(), by: W.me || '', matches };
  }
  /** 지난 모임 문서들 → 사람 쌍별 같은 팀·상대·혼복 여성 상대 횟수 (가장 최근 모임이 가장 무겁다: 모임 순서마다 절반). 완료 표시는 일부만 하는 경우가 많아 편성 전체를 센다. 게스트도 이름이 같으면 id 가 같아 그대로 이어진다. 여자끼리 상대는 여자 수가 적어 구조적으로 반복되므로 opp 에 넣지 않고 fmWomen 으로만 센다 (넣으면 혼복을 피해 잡복으로 흩어진다) */
  function wkHistoryFrom(docs, curDate) {
    const H = { partner: {}, opp: {}, fmWomen: {}, recentP: {}, recentO: {}, sessions: 0 }; const key = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const add = (o, k, v) => (o[k] = (o[k] || 0) + v); const cur = Date.parse(curDate);
    const past = docs.filter((d) => { if (!d?.schedule?.matches?.length) return false; const days = (cur - Date.parse(d.date)) / 86400000; return days > 0 && days <= WK_HIST_DAYS; }).sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0)); let rank = 0, wr = 0;
    for (const d of past) {
      const isT = TOUR_ID_RE.test(String(d.id || '')); const ms = d.schedule.matches; const rw = isT ? 0 : wr === 0 ? 1 : wr === 1 ? WK_RECENT_2ND : 0; if (!isT) wr++; /* '직전 두 모임'(최근 조합)은 정기 모임끼리만 센다 — 대회는 감쇠 무게로만 (대회의 짝은 tourMergeHist 가 따로 챙긴다) */ const w = Math.pow(WK_HIST_RATIO, rank++); H.sessions++; const mark = (o, k) => { if (rw > (o[k] || 0)) o[k] = rw; };
      for (const m of ms) { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); for (const T of [A, B]) if (T.length === 2) { add(H.partner, key(T[0], T[1]), w); mark(H.recentP, key(T[0], T[1])); } const g = (x) => d.attendance?.[x]?.g; for (const x of A) for (const y of B) if (!(g(x) === 'F' && g(y) === 'F')) { add(H.opp, key(x, y), w); mark(H.recentO, key(x, y)); } const wa = A.filter((x) => g(x) === 'F'), wb = B.filter((x) => g(x) === 'F'); if (wa.length === 1 && wb.length === 1) add(H.fmWomen, key(wa[0], wb[0]), w); }
    }
    return H;
  }
  /** 이번 모임 이전 모임들의 이력. 끝난 모임은 보통 목록(sessions)에서 빠지므로 index.past 까지 합쳐 찾는다. 목록에 있는 모임은 대진이 또 바뀔 수 있어 매번 새로 읽고, 목록에서 빠진 모임만 캐시를 쓴다. 파일 하나를 못 읽어도 나머지로 진행하고, 못 읽은 수를 failed 로 돌려준다 */
  async function wkHistory(curId) {
    const cur = wkSessions().find((x) => x.id === curId) || (W.index?.tours || []).find((x) => x.id === curId) || (W.doc?.id === curId ? { id: curId, date: W.doc.date } : null); if (!cur) return { partner: {}, opp: {}, fmWomen: {}, recentP: {}, recentO: {}, sessions: 0, failed: 0 };
    const listed = new Set([...wkSessions().map((x) => x.id), ...(W.index?.tours || []).map((x) => x.id)]); // 대회도 지난 대진에 넣는다
    const ids = [...new Set([...(W.index?.past || []), ...listed])].filter((id) => id !== curId && id.slice(0, 10) < cur.date && (Date.parse(cur.date) - Date.parse(id.slice(0, 10))) / 86400000 <= WK_HIST_DAYS).sort().slice(-WK_HIST_MAX); // 8주 안, 가까운 16회까지
    let failed = 0;
    const docs = await Promise.all(ids.map(async (id) => { if (W.id === id && W.doc) return W.doc; const cached = W.cache[id]; if (cached && !listed.has(id)) return cached;
      let d = await Promise.race([dataRead(`weekly/sessions/${id}.json`), new Promise((r) => setTimeout(() => r(null), 5000))]); if (d) { try { d = assertWeekly(d); } catch { d = null; } } if (!d) { if (cached) return cached; failed++; return null; } if (!listed.has(id)) W.cache[id] = d; return d; }));
    return { ...wkHistoryFrom(tourPlayedOnly(docs), cur.date), failed }; // 같은 날짜에 만들어 둔 대회가 여럿이면 실제로 치른 것만 지난 대진으로
  }
  async function wkGenerate(mode) {
    const doc = W.doc; if (!doc || wkClosed(doc) || !wkCanWrite()) return; const s = wkSettings(doc); const att = wkAttendees(doc); const tour = tourOf(doc); const team = tour?.mode === 'team';
    if (att.length < 4) { toast('4명 이상 참석해야 대진을 만들 수 있습니다'); return; }
    if (W.failed.some((op) => op.session === doc.id)) { toast('저장하지 못한 변경이 있습니다 · 먼저 "다시 시도"로 보낸 뒤 대진을 만드세요'); return; }
    if (!(await wkRequireAuth(tour ? 'tour' : undefined))) return; // 대진 생성·다시 섞기는 대진표 비밀번호
    const hasDone = Object.keys(doc.done).length > 0; let fromSlot = 0, gen = 1; const ty = tour ? TOUR_TYPES : wkTypesOf(doc); const offTypes = tour ? '' : WK_TYPES.filter(([c]) => ty && !ty[c]).map(([, l]) => l).join('·'); // 대회는 늘 잡복 없이
    if (mode === 'left') { fromSlot = wkFromSlot(doc, s); gen = doc.schedule?.gen || 1; if (fromSlot === 0 && hasDone && !confirm('아직 시작 전이라 전체를 다시 만듭니다. 완료 표시가 지워질 수 있습니다. 계속할까요?')) return; }
    else if (mode === 'reshuffle') { if (!confirm(`${hasDone ? '완료 표시된 경기가 있습니다. 전체를 새로 섞으면 완료 표시도 지워집니다. 계속할까요?' : '대진을 새로 섞을까요? 다른 분들 화면도 함께 바뀝니다.'}${offTypes ? `\n(${offTypes} 제외)` : ''}`)) return; gen = (doc.schedule?.gen || 0) + 1; }
    $$('#wk-gen, #wk-regen-left, #wk-reshuffle, #wk-adjust').forEach((b) => { b.disabled = true; }); wkStatus('대진 만드는 중…');
    const busy = $('#wk-busy'); const busyText = (t) => { const b = busy?.querySelector('b'); if (b) b.textContent = t; };
    if (busy) { busyText('지니가 대진을 짜는 중…'); busy.hidden = false; } // 생성 중 표시 (계산은 5~10초 동안 화면을 멈추므로, 표시가 먼저 그려진 뒤 시작한다)
    try {
      const late = () => new Promise((r) => setTimeout(() => r(null), 6000));
      const [hw, ht, sib] = await Promise.all([tour ? null : Promise.race([wkHistory(doc.id), late()]), tour ? Promise.race([tourHistory(doc), late()]) : null, tour && fromSlot === 0 ? Promise.race([tourSiblingMatches(doc), late()]) : null]); await Promise.race([new Promise((r) => requestAnimationFrame(() => setTimeout(r, 60))), new Promise((r) => setTimeout(r, 400))]); // 대회는 지난 대회 대진만 참고한다 (정기 모임 대진은 보지 않음 — 사용자 결정 11/16)
      const htG = ht ? { ...ht, partner: Object.fromEntries(Object.entries(ht.partner).filter(([k]) => { const [a, b] = k.split('|'); return !(doc.attendance?.[a]?.g === 'F' && doc.attendance?.[b]?.g === 'F'); })) } : ht; /* 여복(여성끼리의 짝)은 '지난 대회와 같은 조 피하기'를 적용하지 않는다 — 여성 수가 적어 지난 조를 피하면 남는 조합이 한두 개뿐이라 다시 섞어도 같은 판만 나온다 (11/29 사용자 결정). 팀 나누기(tourBuildTeams)는 그대로 ht */
      const hist = tour ? { ...tourMergeHist(null, htG), sessions: Math.max(1, ht?.n || 0) } : hw; let sch;
      const curMs = tour && mode === 'reshuffle' && fromSlot === 0 ? (doc.schedule?.matches || null) : null; const sibMs = sib && sib.n ? sib.matches : null; const prevMs = curMs || sibMs ? [...(curMs || []), ...(sibMs || [])] : null; // 대회 다시 섞기: 지금 판의 짝을 피해 눈에 띄게 다른 판이 나오게 (씨드만 바꾸면 같은 최적판으로 모인다). 같은 날짜에 이름을 달리해 만든 다른 대회들의 판(sibMs)도 같이 피한다 — 참가자가 같아도 첫 대진부터 서로 다른 판 // 대회는 지난 대회가 없어도 같은 무게 체계(이력 있음)로 짠다
      if (team) { // 팀전: 팀이 없거나 팀 밖의 참가자가 있으면 먼저 팀에 넣는다 (이미 나눈 팀은 그대로, 지난 대회 중복을 피해)
        for (let k = 0; k < 2; k++) { const d0 = W.doc; const t0 = tourOf(d0); const inTeam = new Set((t0?.teams || []).flat()); if (t0?.teams && wkAttendees(d0).every((p) => inTeam.has(p.id))) break;
          const teams = tourBuildTeams(d0, ht, t0?.teams); const ok = await wkSend({ op: 'tour-set', base: d0.rev, value: { teams } }); // 팀이 서버에 저장된 뒤에만 대진을 만든다 (그사이 다른 변경으로 거절되면 최신 문서로 한 번 더)
          if (!ok && k === 1) throw new Error('팀 구성을 저장하지 못했습니다. 잠시 후 다시 눌러 주세요.'); }
        if (!tourOf(W.doc)?.teams) throw new Error('팀 구성을 저장하지 못했습니다. 잠시 후 다시 눌러 주세요.');
        sch = generateTourTeamSchedule(W.doc, fromSlot, gen, htG, TOUR_DIV, prevMs);
      } else sch = generateWeeklySchedule(doc, hist, fromSlot, gen, ty, tour ? { ffMax: s.minWomenDoubles, oppW: TOUR_DIV.oppW, partW: TOUR_DIV.partW, prev: prevMs, prevW: TOUR_DIV.prevW, prevMW: TOUR_DIV.prevMW, noiseW: prevMs ? TOUR_DIV.noiseW : 0, matchNoiseW: prevMs ? TOUR_DIV.matchNoiseW : 0, fmMenW: TOUR_DIV.fmMenW } : null); // 개인전 대회: 여복 경기 수 = 입력값 (최소이자 상한), 같은 상대·짝 반복은 더 무겁게
      const drawSig = (ms) => ms.map((m) => m.slot + ':' + [[...m.aIds].sort().join('+'), [...m.bIds].sort().join('+')].sort().join('/')).sort().join(' '); const samePrev = !!curMs && curMs.length > 0 && drawSig(curMs) === drawSig(sch.matches); // 다시 섞기인데 시간대별 경기가 모두 같은 판 (4~5명처럼 가능한 판이 적은 명단)
      const sending = wkSend({ op: 'generate', base: W.doc.rev, value: sch }); // 새 대진은 이 시점에 화면에 그려진다 (낙관적 반영)
      const zeroT = team ? wkAttendees(W.doc).filter((p) => !sch.matches.some((m) => [...m.aIds, ...m.bIds].includes('p:' + p.id))).map((p) => p.name) : []; // 팀전: 같은 팀에 함께 뛸 사람이 없거나 종류가 안 맞아 빠진 사람
      if (busy) busy.hidden = true; // 표시는 계산 동안만: 저장은 상태 줄('저장 중…')이 알리고, 신호가 약해 저장이 늦어도 화면을 막지 않는다
      { const parts = []; let warn = false; // 생성 결과 안내: 뺀 종류 때문에 코트가 비거나 경기 수 차이가 나면 먼저 알린다
        if (offTypes || (tour && !team)) { let empty = 0; const n = maxSlots(s); for (let i = fromSlot; i < n; i++) empty += Math.max(0, Math.min(courtsAtSlot(s, i), Math.floor(att.filter((p) => playerAvailable(p, s, i)).length / 4)) - sch.matches.filter((m) => m.slot === i).length); const gap = wkRuleCheck(doc, s, sch.matches, ty).issues.some((x) => x.startsWith('경기 수 부족')); const zero = att.filter((p) => !sch.matches.some((m) => [...m.aIds, ...m.bIds].includes('p:' + p.id))).length; if (empty) { parts.push(`${tour ? '대회는 잡복 없이 짜므로' : offTypes + ' 없이 짜서'} 코트 ${empty}칸이 비었습니다`); warn = true; } else if (!tour) parts.push(`${offTypes} 없이 만들었습니다`); if (zero) { parts.push(`경기가 없는 사람이 ${zero}명입니다`); warn = true; } else if (gap) { parts.push('경기 수 차이가 나는 사람이 있습니다'); warn = true; } }
        if (zeroT.length) { parts.push(`경기가 없는 사람: ${zeroT.slice(0, 4).join(', ')}${zeroT.length > 4 ? ` 외 ${zeroT.length - 4}명` : ''} — 팀 조정으로 옮겨 다시 짜세요`); warn = true; }
        if (samePrev) { parts.push('이 참가 구성으로는 만들 수 있는 판이 적어 같은 판이 다시 나왔습니다'); warn = true; }
        if (sibMs) parts.push(`같은 날 다른 대회 ${sib.n}개의 대진과 다르게 짰습니다`);
        if (tour && fromSlot === 0 && (sib ? sib.failed : (W.index?.tours || []).some((t) => t.date === doc.date && t.id !== doc.id))) { parts.push(sib ? `같은 날 다른 대회 ${sib.failed}개의 대진은 읽지 못해 참고하지 못했습니다` : '같은 날 다른 대회의 대진을 읽지 못해 참고하지 못했습니다'); warn = true; }
        if (tour) { if (!ht || (!ht.n && ht.failed)) { parts.push(ht ? `지난 대회 ${ht.failed}회의 기록을 읽지 못했습니다` : '지난 대회 기록을 읽지 못했습니다'); warn = true; } else if (ht.n) parts.push(`지난 대회 ${ht.n}회의 짝${team ? '·팀' : ''} 구성은 되도록 피했습니다${ht.failed ? ` (${ht.failed}회는 읽지 못함)` : ''}`); }
        else if (!hist || hist.failed) { parts.push(hist && hist.sessions ? `지난 모임 ${hist.failed}회를 읽지 못해 ${hist.sessions}회만 참고했습니다` : '지난 대진을 읽지 못해 이번 모임 안에서만 섞었습니다'); warn = true; } else if (hist.sessions) parts.push(`지난 모임 ${hist.sessions}회의 대진을 참고했습니다`);
        if (parts.length) toast(parts.join(' · '), warn ? 6000 : 3500); }
      await sending;
    } catch (err) { if (busy) busy.hidden = true; await new Promise((r) => setTimeout(r, 30)); alert('대진을 만들지 못했습니다: ' + err.message); renderWeeklyView(); }
    finally { if (busy) busy.hidden = true; }
  }
  const wkSlotStatus = (t0, t1) => { const now = new Date(); const cur = now.getHours() * 60 + now.getMinutes(); return cur >= t0 && cur < t1 ? 'live' : cur >= t1 ? 'past' : ''; };
  function wkCardHtml(m, doc, done, closed, s) {
    const adj = (!closed || wkFixOpen(doc)) && wkCanWrite() && !!W.adjust; const pk = adj && W.pick && W.pick.mid === m.id ? W.pick : null; // 조정 모드(W.adjust, 비밀번호 확인 뒤 '조 조정' 버튼): 모든 카드의 이름이 버튼이 된다
    const nm = (x, side, idx) => { const a = doc.attendance[x.slice(2)]; const inner = `<span class="${a ? (a.guest ? 'gname ' : 'pname ') + (a.g === 'F' ? 'f' : 'm') : ''}">${esc(wkName(doc, x.slice(2)))}</span>`; return adj ? `<button type="button" class="nm-btn ${pk && pk.side === side && pk.idx === idx ? 'sel' : ''}" data-wk-pick="${esc(m.id)}|${side}|${idx}">${inner}</button>` : inner; }; const g = (x) => (doc.attendance[x.slice(2)]?.g === 'F' ? 'F' : 'M');
    const ta = [g(m.aIds[0]), g(m.aIds[1])].sort().join(''), tb = [g(m.bIds[0]), g(m.bIds[1])].sort().join('');
    const code = ta === tb ? ta.toLowerCase() : 'mix'; const label = ta === tb ? TYPE_LABEL[ta] : '잡복';
    const gone = [...m.aIds, ...m.bIds].some((x) => !doc.attendance[x.slice(2)]); // 불참으로 바뀐 사람이 포함된 경기
    let picker = '';
    if (pk && s) { // 후보: 이 시간대에 참석 중인 사람 (이 경기의 다른 3명 제외). 같은 시간대 다른 코트에 있으면 맞교환
      const cur = m[pk.side + 'Ids'][pk.idx]; const inSlot = {}; // 같은 시간대 다른 사람 전부: 코트에 있으면 맞교환(같은 코트 상대편 = 조 변경), 쉬고 있으면 교체. 같은 편 파트너는 제외
      for (const x of (doc.schedule?.matches || [])) if (x.slot === m.slot) for (const id of [...x.aIds, ...x.bIds]) if (id !== cur && !(x.id === m.id && m[pk.side + 'Ids'].includes(id))) inSlot[id] = x.court;
      const t0 = slotStartMin(s, m.slot), t1 = t0 + s.matchMinutes;
      const gc = {}; for (const x of (doc.schedule?.matches || [])) for (const id of [...x.aIds, ...x.bIds]) gc[id] = (gc[id] || 0) + 1; // 경기 수: 쉬는 사람은 적은 순으로 (교체하면 경기 수가 옮겨가므로)
      const k2 = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const pcS = {}, ocS = {}; for (const x of (doc.schedule?.matches || [])) { if (x.id === m.id) continue; /* 이 경기 자체는 빼고 센다 (여기 들어오면 +1) */ pcS[k2(...x.aIds)] = (pcS[k2(...x.aIds)] || 0) + 1; pcS[k2(...x.bIds)] = (pcS[k2(...x.bIds)] || 0) + 1; for (const a of x.aIds) for (const b of x.bIds) ocS[k2(a, b)] = (ocS[k2(a, b)] || 0) + 1; }
      const mate = m[pk.side + 'Ids'].find((id) => id !== cur), opps = m[pk.side === 'a' ? 'bIds' : 'aIds']; const metOf = (id) => { const tm = pcS[k2(id, mate)] || 0, op = opps.reduce((t, o) => t + (ocS[k2(id, o)] || 0), 0); const mx = Math.max(tm, ...opps.map((o) => ocS[k2(id, o)] || 0)); return { tm, op, warn: mx >= 2 }; }; // 이 코트에 들어오면 같은 팀 +1·상대 +1 이 되므로, 이미 2회면 3회가 된다 → 경고
      const tmOf = {}; if (doc.tour?.mode === 'team') (doc.tour.teams || []).forEach((ids, i) => ids.forEach((id) => (tmOf[id] = i))); const sameTeam = (id) => doc.tour?.mode !== 'team' || (tmOf[id] != null && tmOf[id] === tmOf[cur.slice(2)]); // 팀전: 같은 팀 사람끼리만
      const cands = wkAttendees(doc).filter((p) => 'p:' + p.id !== cur && !m[pk.side + 'Ids'].includes('p:' + p.id) && toMin(p.from) <= t0 && toMin(p.until) >= t1 && sameTeam(p.id)).map((p) => ({ id: 'p:' + p.id, a: doc.attendance[p.id], court: inSlot['p:' + p.id] || 0, g: gc['p:' + p.id] || 0 })).sort((x, y) => (x.court === m.court ? 0 : x.court ? 1 : 2) - (y.court === m.court ? 0 : y.court ? 1 : 2) || (x.court ? x.court - y.court : x.g - y.g) || (x.a.n < y.a.n ? -1 : 1));
      picker = `<div class="wk-picker"><div class="sub">${esc(wkName(doc, cur.slice(2)))} (${gc[cur] || 0}경기) ↔ 자리 바꿀 사람</div><div class="chips">${cands.map((c) => `<button type="button" class="chip ${c.a?.g === 'F' ? 'f' : 'm'} ${c.a?.guest ? 'guest' : ''}" data-wk-swap="${esc(c.id.slice(2))}">${c.a?.guest ? '<span class="gmark">G</span>' : ''}${esc(wkName(doc, c.id.slice(2)))}<small>${c.court === m.court ? '같은 코트' : c.court ? wkCourtLabel(s, c.court, m.slot) + '코트' : '쉬는 중'} · ${c.g}경기${(() => { const mt = metOf(c.id); return mt.tm || mt.op ? ` · <span class="${mt.warn ? 'warn' : ''}">팀 ${mt.tm}·상대 ${mt.op}${mt.warn ? ' ⚠3회' : ''}</span>` : ''; })()}</small></button>`).join('')}<button type="button" class="chip" data-wk-pick-close="1">닫기</button></div></div>`;
    }
    const rs = doc.results?.[m.id] || null; const canScore = !adj && wkDoneOpen(doc) && wkCanWrite(); const editing = canScore && W.score === m.id; // 경기 기록(점수): 누구나 입력, 완료와 같은 7일 유예
    const teamTag = (ids) => { if (doc.tour?.mode !== 'team') return ''; const i = (doc.tour.teams || []).findIndex((t) => t.includes(ids[0].slice(2))); return i >= 0 ? `<span class="team-tag tc${i}">${esc(tourTeamName(doc.tour, i))}</span>` : ''; }; // 팀전: 양쪽 팀 이름
    const winA = rs && rs.a > rs.b, winB = rs && rs.b > rs.a;
    const scoreEd = editing ? `<div class="wk-score-ed" data-wk-score-ed="${esc(m.id)}"><span class="sub">${esc(wkName(doc, m.aIds[0].slice(2)))}·${esc(wkName(doc, m.aIds[1].slice(2)))}</span><input type="number" inputmode="numeric" min="0" max="6" class="sc-a" value="${rs ? rs.a : ''}" aria-label="A 점수"><b>:</b><input type="number" inputmode="numeric" min="0" max="6" class="sc-b" value="${rs ? rs.b : ''}" aria-label="B 점수"><span class="sub">${esc(wkName(doc, m.bIds[0].slice(2)))}·${esc(wkName(doc, m.bIds[1].slice(2)))}</span><button type="button" class="small primary" data-wk-score-save="${esc(m.id)}">저장</button>${rs ? `<button type="button" class="small" data-wk-score-clear="${esc(m.id)}">지우기</button>` : ''}<button type="button" class="small" data-wk-score-close="1">닫기</button></div>` : '';
    return `<div class="mcard wk ${code ? 't-' + code : ''} ${done ? 'decided' : ''} ${gone ? 'conflict' : ''} ${adj ? 'adjusting' : ''} ${pk ? 'picking' : ''} ${editing ? 'scoring' : ''}" data-wk-done="${esc(m.id)}" role="button" tabindex="0" title="${adj ? '이름을 누르면 바꿀 사람을 고릅니다' : !(wkDoneOpen(doc) && wkCanWrite()) ? '' : done ? '완료 표시 취소' : '경기가 끝나면 눌러 완료 표시 (흐리게)'}">
      <div class="mhead"><b class="court">${esc(wkCourtLabel(s, m.court, m.slot))}<small>코트</small></b><span class="tag type ${code}">${esc(label)}</span>${gone ? '<span class="warn">⚠ 불참자 포함</span>' : ''}${rs ? `<span class="tag wk-score">${rs.a} : ${rs.b}</span>` : done ? '<span class="tag wk-done">✓ 완료</span>' : ''}${canScore ? `<button type="button" class="sc-btn ${editing ? 'on' : ''}" data-wk-score="${esc(m.id)}" title="${rs ? '점수 고치기' : '점수 기록'}">${rs ? '✎' : '점수'}</button>` : ''}</div>
      <div class="mbody"><div class="side ${winA ? 'w' : ''}">${teamTag(m.aIds)}<div><b>${nm(m.aIds[0], 'a', 0)}</b> · <b>${nm(m.aIds[1], 'a', 1)}</b></div></div><div class="vs" aria-hidden="true"></div><div class="side ${winB ? 'w' : ''}">${teamTag(m.bIds)}<div><b>${nm(m.bIds[0], 'b', 0)}</b> · <b>${nm(m.bIds[1], 'b', 1)}</b></div></div></div>${scoreEd}${picker}</div>`;
  }
  function wkScheduleHtml(doc, s, closed) {
    let html = ''; const att = wkAttendees(doc); const sch = doc.schedule; const today = isToday(doc.date); const tour = tourOf(doc); const team = tour?.mode === 'team'; const word = tour ? '대회' : '모임'; const fix = closed && wkCanWrite() && wkFixOpen(doc); /* 지난 대회의 조 최종 수정 (결과 보관 전) */
    if (sch || !closed) html += `<div class="wk-title"><svg class="genie" aria-hidden="true"><use href="#i-genie"/></svg><div><h3>대진표</h3><span class="sub">${sch ? (W.adjust && (!closed || fix) ? (team ? '이름을 누르고 자리를 바꿀 같은 팀 사람을 고르세요 (다른 코트 = 맞교환, 쉬는 사람 = 교체) · 끝나면 조정 완료' : '이름을 누르고 자리를 바꿀 사람을 고르세요 (같은 코트 상대편 = 조 변경, 다른 코트 = 맞교환, 쉬는 사람 = 교체) · 끝나면 조정 완료') : !closed ? '카드를 누르면 완료 표시, 점수 버튼으로 기록 · 조 조정과 다시 섞기는 대진표 비밀번호' : wkDoneOpen(doc) && wkCanWrite() ? `지난 ${word} · 완료 표시와 점수 기록은 ${word} 후 ${WK_DONE_GRACE_DAYS}일까지${fix ? ' · 실제로 뛴 조가 달랐다면 결과 보관 전에 조 최종 수정' : ''}` : `지난 ${word}의 대진입니다`) : team ? '참가자가 모이면 팀 대 팀으로 지니가 짜 드립니다' : '참석이 모이면 지니가 골고루 섞어 드립니다'}</span></div></div>`;
    if (!closed) {
      const stale = sch && wkSchHash(sch) !== wkInputHash(doc); const fromSlot = wkFromSlot(doc, s); const left = fromSlot < maxSlots(s); const tyNow = wkTypesOf(doc); const typesOpen = W.typesOpen ?? !!tyNow;
      if (!sch) html += `<div class="row wk-gen"><button id="wk-gen" class="primary big" ${att.length < 4 ? 'disabled' : ''}><svg class="ic"><use href="#i-ball"/></svg>대진 생성</button><span class="hint">${att.length < 4 ? `4명 이상 ${tour ? '참가' : '참석'}하면 만들 수 있습니다.` : tour ? `${team ? '팀 대 팀으로' : '파트너를 바꿔 가며'} 시간대별 대진을 만듭니다 (여복 ${s.minWomenDoubles || 0}경기 · 잡복 없음 · 지난 대회와 같은 조는 되도록 피함 — 여복 제외). 참가가 같으면 누가 눌러도 같은 판이 나옵니다.` : '참석한 사람으로 시간대별 대진을 만듭니다. 참석과 경기 종류가 같으면 누가 눌러도 같은 판이 나오고, 모두의 화면에 뜹니다.'}</span></div>${att.length >= 4 && !tour ? wkTypesHtml(doc) : ''}`;
      else html += `<div class="row wk-gen"><span class="sub">대진 #${sch.seed}${sch.gen > 1 ? ` (${sch.gen}번째)` : ''}${sch.by ? ' · ' + esc(wkName(doc, sch.by)) : ''}${sch.at ? ' · ' + new Date(sch.at).toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : ''}</span>${stale ? `<span class="warn">${team ? '참가·팀이 바뀌었습니다' : tour ? '참가가 바뀌었습니다' : '참석이 바뀌었습니다'}</span>` : ''}${stale && left ? `<button id="wk-regen-left" class="primary">${fromSlot > 0 ? '남은 시간대 다시 짜기' : '대진 다시 만들기'}</button>` : ''}<button id="wk-adjust" class="small ${W.adjust ? 'on' : ''}"><svg class="ic"><use href="#i-edit"/></svg>${W.adjust ? '조정 완료' : '조 조정'}</button><button id="wk-reshuffle" class="small" ${W.adjust ? 'disabled' : ''}>다시 섞기</button>${W.adjust || tour ? '' : `<button id="wk-types-toggle" class="small ${typesOpen ? 'on' : ''}" aria-expanded="${typesOpen ? 'true' : 'false'}">경기 종류${tyNow ? ` ${WK_TYPES.filter(([c]) => tyNow[c]).length}/${WK_TYPES.length}` : ''}</button>`}</div>${!W.adjust && typesOpen && !tour ? wkTypesHtml(doc) : ''}`;
    } else if (fix) { /* 대회 날이 지난 뒤: 조만 바로잡는다 (점수·완료 표시는 그대로, 다시 섞기·재생성 없음) */
      html += `<div class="row wk-gen"><button id="wk-adjust" class="small ${W.adjust ? 'on' : ''}"><svg class="ic"><use href="#i-edit"/></svg>${W.adjust ? '조정 완료' : '조 최종 수정'}</button><span class="hint">실제로 뛴 조가 대진표와 달랐다면 결과 보관 전에 바로잡으세요 · 점수와 완료 표시는 그대로 둡니다 (대진표 비밀번호)</span></div>`;
    }
    if (sch) {
      const ms = [...sch.matches].sort((a, b) => a.slot - b.slot || a.court - b.court); const rc = wkRuleCheck(doc, s, ms);
      const filter = W.filter || 'all'; // 완료한 경기도 자리에 흐리게 남긴다 ('남은 대진' 은 선택)
      const isLeft = (m) => !doc.done[m.id]; // 예정 시각과 무관하게 완료 표시한 경기만 '남은 대진'에서 뺀다
      const leftN = ms.filter(isLeft).length;
      const meId = W.me && doc.attendance[W.me] ? W.me : ''; const isMine = (m) => !!meId && [...m.aIds, ...m.bIds].includes('p:' + meId); const mineN = ms.filter(isMine).length;
      const meSel = `<select id="wk-me" class="me" aria-label="내 이름"><option value="">이름 선택…</option>${[...att].sort((a, b) => a.name.localeCompare(b.name, 'ko')).map((p) => `<option value="${esc(p.id)}" ${p.id === meId ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>`;
      html += `<div class="row wk-filter"><button class="chip ${filter === 'all' ? 'on' : ''}" data-wk-filter="all">전체 ${ms.length}</button><button class="chip ${filter === 'me' ? 'on' : ''}" data-wk-filter="me">내 경기${meId ? ' ' + mineN : ''}</button>${filter === 'me' ? meSel : ''}<button class="chip ${filter === 'left' ? 'on' : ''}" data-wk-filter="left">남은 대진 ${leftN}</button>${closed ? '' : '<span class="hint">경기가 끝나면 카드를 눌러 완료 표시(흐리게). 다시 누르면 되살아납니다.</span>'}</div>`;
      html += '<div class="legend"><span class="tag type fm">혼복</span><span class="tag type mm">남복</span><span class="tag type ff">여복</span></div>';
      const nSlots = ms.length ? Math.max(...ms.map((m) => m.slot)) + 1 : 0; let shown = 0;
      for (let slot = 0; slot < nSlots; slot++) {
        let rows = ms.filter((m) => m.slot === slot); if (filter === 'left') rows = rows.filter(isLeft); if (filter === 'me') rows = rows.filter(isMine); if (!rows.length) continue; shown += rows.length;
        const t0 = slotStartMin(s, slot), t1 = t0 + s.matchMinutes; const st8 = today ? wkSlotStatus(t0, t1) : '';
        html += `<div class="slot ${st8}"><div class="slot-title"><span class="t">${hhmm(t0)}</span><span class="to">~ ${hhmm(t1)}</span>${st8 === 'live' ? '<span class="live">진행 중</span>' : ''}</div><div class="cards match-cards">${rows.map((m) => wkCardHtml(m, doc, !!doc.done[m.id], closed, s)).join('')}</div></div>`;
      }
      if (!shown) html += `<p class="hint">${filter === 'me' ? (meId ? '내 경기가 없습니다.' : '위에서 이름을 고르면 내 경기만 보입니다.') : filter === 'left' ? '남은 대진이 없습니다. 모두 완료했습니다 🎾' : '경기가 없습니다.'}</p>`;
      html += wkSummaryHtml(doc, s, ms);
      if (document.body.classList.contains('editor') && !team) html += `<p class="hint wk-rules">${rc.issues.length ? `<b>⚠ 룰 체크 ${rc.issues.length}건</b><br>${rc.issues.map(esc).join('<br>')}${closed ? '' : '<br>조 조정으로 자리를 바꾸거나 다시 섞기로 해결할 수 있습니다.'}` : '✓ 룰 체크 통과 — 잡복 원칙(여자 쪽 합이 1.5 이상 부족 금지) · 시간대 중복 · 경기 수 차이 1 이내 · 도착 직후 휴식 없음 (잡복 0.5 부족·파트너≠최고 남자·혼복 남자 급·연속 휴식은 참고 줄)'}${rc.notes.length ? `<br><span class="sub">참고: ${rc.notes.map(esc).join(' / ')}</span>` : ''}</p>`; // 관리자 화면에만 (멤버 화면에 위반 표시는 두지 않음)
    } else if (closed) html += `<p class="hint">${wkClosed(doc) ? `이 ${word}에는 대진이 없었습니다.` : '대진은 관리자가 만들면 여기에 표시됩니다.'}</p>`;
    return html;
  }
  /** 정기 모임 룰 체크 — 생성·조 조정 뒤 판이 규칙을 지키는지: 잡복 원칙(여자−0.5+파트너 ≥ 상대 남자 합), 혼복 남자 NTRP, 같은 시간대 중복, 경기 수 차이 */
  /** 기대 경기 수 — 시간대마다 (자리 수 ÷ 그 시간대에 있는 사람 수)를 머무는 시간대 전체에 누적한 값. 오래 있는 사람이 그만큼 더 뛰는 것이 공정의 기준이다 (경기 수를 전원 같게 맞추면 오래 있는 사람이 더 쉬게 된다).
   *  게스트는 최대 경기 보장이라 자리를 먼저 차지하고, 남은 자리를 그 시간대의 회원이 똑같이 나눈다.
   *  people: [{ id, guest }], n: 시간대 수, av(id, slot): 그 시간대에 있는가, seatsAt(slot): 자리 수(계획: 코트×4 / 실제: 경기×4), guestSeatsAt(slot): 게스트가 쓴 자리(없으면 min(게스트 수, 자리))
   *  people 의 yield(양보)가 참이면 기대를 1 줄인다 (그 사람이 자리가 모자랄 때 먼저 빠지고, 올림 몫을 받지 않는다). 하한(Eq 기반·0경기 금지)은 그대로.
   *  반환 { E: 기대(게스트 우선 반영), Eq: 균등 기대(게스트 구분 없음 — 회원 하한 계산용), upTo(id, slot): slot 앞까지의 누적 기대 } */
  function expectedGames(people, n, av, seatsAt, guestSeatsAt) {
    const E = {}, Eq = {}, pre = {}; for (const p of people) { E[p.id] = 0; Eq[p.id] = 0; pre[p.id] = []; }
    for (let sl = 0; sl < n; sl++) {
      for (const p of people) pre[p.id][sl] = E[p.id];
      const here = people.filter((p) => av(p.id, sl)); const seats = Math.max(0, seatsAt(sl) | 0); if (here.length < 4 || seats <= 0) continue;
      const gs = here.filter((p) => p.guest), ms = here.filter((p) => !p.guest); const gSeats = Math.min(seats, guestSeatsAt ? Math.max(0, guestSeatsAt(sl) | 0) : gs.length);
      const mShare = ms.length ? Math.min(1, Math.max(0, seats - gSeats) / ms.length) : 0, gShare = gs.length ? Math.min(1, gSeats / gs.length) : 0, eq = Math.min(1, seats / here.length);
      for (const p of here) { E[p.id] += p.guest ? gShare : mShare; Eq[p.id] += eq; }
    }
    const yd = {}; for (const p of people) if (p.yield) { yd[p.id] = 1; E[p.id] = Math.max(0, E[p.id] - 1); }
    return { E, Eq, upTo: (id, slot) => (pre[id] && pre[id][slot] != null ? pre[id][slot] : (E[id] || 0) + (yd[id] || 0)) - (yd[id] || 0) };
  }
  const seatsOfMatches = (ms, isGuest) => { const seatsAt = [], gSeatsAt = []; for (const m of ms) { const all = [...(m.aIds || []), ...(m.bIds || [])].map((x) => (x.startsWith('p:') ? x.slice(2) : x)); seatsAt[m.slot] = (seatsAt[m.slot] || 0) + all.length; gSeatsAt[m.slot] = (gSeatsAt[m.slot] || 0) + all.filter(isGuest).length; } return { seatsAt: (sl) => seatsAt[sl] || 0, guestSeatsAt: (sl) => gSeatsAt[sl] || 0 }; }; // 실제 대진의 시간대별 자리 수·게스트가 쓴 자리
  const flE = (x) => Math.floor(x + 1e-6), ceE = (x) => Math.ceil(x - 1e-6), fmtE = (x) => (Math.round(x * 10) / 10).toFixed(1);
  const hardFloorOf = (Eq, av, maxG, topEq) => Math.max(Math.min(av, maxG - 2 - Math.max(0, flE(topEq - Eq))), maxG >= 2 ? 1 : 0); // 게스트 보장보다 위인 회원 하한: 전체 최다보다 3경기 이상 뒤지지 않음(최다인 사람이 더 오래 있어 균등 기대가 큰 만큼은 빼 줌) + 누군가 2경기 뛰면 0경기 금지
  const memFloorOf = (E, Eq, av, maxG, topEq) => Math.max(flE(E), hardFloorOf(Eq, av, maxG, topEq)); // 회원 하한 (판 점수·룰 체크·요약표 공통) = 기대의 내림 ∨ 위의 하한
  const topEqOf = (people, gOf, EqOf, maxG) => { const t = people.filter((p) => gOf(p) === maxG).map(EqOf); return t.length ? Math.min(...t) : 0; }; // 최다 경기인 사람들의 균등 기대 중 최소
  function wkRuleCheck(doc, s, ms, types) { // types: 아직 저장 전인 판을 잴 때 그 판의 경기 종류 (없으면 대진에 기록된 값)
    const att = doc.attendance || {}; const L = W.index?.levels || {}; const lv = (id) => { const a = att[id]; if (!a) return 0; return Number.isFinite(L[id]) ? L[id] : (Number.isFinite(a.lv) ? a.lv : WK_GUEST_NTRP) - (a.g === 'F' ? 0.5 : 0); };
    const g = (id) => (att[id]?.g === 'F' ? 'F' : 'M'); const nm = (id) => wkName(doc, id); const bad = {}, soft = {}; const issues = [], notes = []; // bad[mid] = 위반, soft[mid] = 참고
    const n = maxSlots(s); const avOk = (id, i) => { const a = att[id]; const t0 = slotStartMin(s, i); return !!a && toMin(a.from) <= t0 && toMin(a.until) >= t0 + s.matchMinutes; }; // 시간대 i 에 참석 중
    const TY = types === undefined ? wkSchTypes(doc.schedule) : types; // 이 대진을 만들 때 뺀 경기 종류 (뺀 종류 때문에 못 만드는 것은 위반으로 세지 않는다)
    const seatOk = (id, i) => { if (!TY) return true; const av = Object.keys(att).filter((x) => avOk(x, i)); const wn = av.filter((x) => g(x) === 'F').length; return typeSeat(g(id) === 'F', wn, av.length - wn, TY); };
    const flag = (m, why) => { (bad[m.id] ??= []).push(why); }; const note = (m, why) => { (soft[m.id] ??= []).push(why); };
    for (const m of ms) {
      const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2));
      if ([...A, ...B].some((id) => !att[id])) { flag(m, '불참자 포함'); continue; }
      const wa = A.filter((id) => g(id) === 'F').length, wb = B.filter((id) => g(id) === 'F').length; const sa = A.reduce((a, id) => a + lv(id), 0), sb = B.reduce((a, id) => a + lv(id), 0);
      if (wa + wb === 1) { const wSide = wa ? sa : sb, mSide = wa ? sb : sa; if (mSide - wSide >= 1.5) flag(m, `잡복 원칙: 여자 쪽 ${wSide} < 남자 쪽 ${mSide}`); else if (mSide > wSide) note(m, `잡복: 여자 쪽 ${wSide} < 남자 쪽 ${mSide} (${mSide - wSide} 부족, 파트너 다양성 위해 허용)`); const side = wa ? A : B, other = wa ? B : A; const mate = side.find((id) => g(id) !== 'F'); if (mate && other.some((id) => lv(id) > lv(mate))) note(m, `잡복: 여자 파트너(${nm(mate)} ${lv(mate)})가 최고 남자가 아님`); }
      else if (wa === 1 && wb === 1) { const w1 = A.find((id) => g(id) === 'F'), m1 = A.find((id) => g(id) !== 'F'), w2 = B.find((id) => g(id) === 'F'), m2 = B.find((id) => g(id) !== 'F'); if (fmMixBad(lv(w1), lv(m1), lv(w2), lv(m2))) note(m, `혼복 남자 NTRP 다름 (${lv(m1)} vs ${lv(m2)})`); if (Math.abs(sa - sb) >= 1) note(m, `혼복 팀 합 차이 ${Math.abs(sa - sb)} (${sa} vs ${sb})`); } // 남자가 둘뿐인 시간대 등 불가피한 경우가 있어 참고로만
      else if (wa + wb === 3) { if (Math.abs(sa - sb) >= 1) note(m, `잡복(여 3·남 1) 팀 합 차이 ${Math.abs(sa - sb)} (${sa} vs ${sb})`); } // 일찍 온 사람이 여 3·남 1 이면 여+남 vs 여+여 로라도 코트를 쓴다
      else if (wa !== wb) flag(m, '양쪽 조 구성이 다름');
      else if (Math.abs(sa - sb) >= 1) note(m, `${wa ? '여복' : '남복'} 팀 합 차이 ${Math.abs(sa - sb)} (${sa} vs ${sb})`); // 여복·남복 NTRP 균형은 참고
    }
    const seen = {}; for (const m of ms) for (const x of [...m.aIds, ...m.bIds]) { const k = m.slot + '|' + x; if (seen[k]) { flag(m, `${nm(x.slice(2))} 같은 시간대 중복`); } seen[k] = true; }
    const ffMs = ms.filter((m) => [...m.aIds, ...m.bIds].every((x) => g(x.slice(2)) === 'F')).sort((a, b) => a.slot - b.slot || a.court - b.court); const minFFIds = new Set(ffMs.slice(0, s.minWomenDoubles || 0).map((m) => m.id)); // 최소 여복에 해당하는 코트 (시간순)
    { const slotsOf = {}; for (const m of ms) for (const x of [...m.aIds, ...m.bIds]) (slotsOf[x.slice(2)] ??= new Set()).add(m.slot); const nS = isFinite(n) ? n : 0; // 도착한 첫 시간대에 쉬는데 이미 뛴 사람이 뛰고 있으면 위반
      for (const id of Object.keys(att)) { let f = -1; for (let i = 0; i < nS; i++) if (avOk(id, i)) { f = i; break; } if (f < 0 || slotsOf[id]?.has(f) || !seatOk(id, f)) continue; const ms2 = ms.filter((m) => m.slot === f); if (!ms2.length) continue; const man = g(id) !== 'F'; const early = ms2.filter((m) => !(man && minFFIds.has(m.id))).flatMap((m) => [...m.aIds, ...m.bIds]).map((x) => x.slice(2)).filter((q) => !att[q]?.guest && [...(slotsOf[q] || [])].some((sl) => sl < f)); /* 여복 코트의 이미 뛴 여성 때문에 막 도착한 남자가 쉬는 것은 허용 (여복 우선) */ if (early.length) for (const m of ms2.filter((m) => [...m.aIds, ...m.bIds].some((x) => early.includes(x.slice(2))))) flag(m, `${nm(id)} 도착 직후 휴식 (이미 뛴 ${early.filter((q) => [...m.aIds, ...m.bIds].includes('p:' + q)).map(nm).join('·')} 출전)`); } }
    const games = {}; for (const m of ms) for (const x of [...m.aIds, ...m.bIds]) games[x.slice(2)] = (games[x.slice(2)] || 0) + 1;
    { const k2 = (a, b) => (a < b ? a + '|' + b : b + '|' + a); const pc = {}, oc = {}; for (const m of ms) { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); if (A.length === 2) pc[k2(A[0], A[1])] = (pc[k2(A[0], A[1])] || 0) + 1; if (B.length === 2) pc[k2(B[0], B[1])] = (pc[k2(B[0], B[1])] || 0) + 1; const wHere = Object.keys(att).filter((id) => g(id) === 'F' && avOk(id, m.slot)).length; for (const x of A) for (const y of B) { if (g(x) === 'F' && g(y) === 'F' && wHere <= 2) continue; /* 여성이 2명뿐인 시간대의 여성끼리 상대는 피할 수 없음 */ oc[k2(x, y)] = (oc[k2(x, y)] || 0) + 1; } }
      const r3 = [...Object.entries(pc).filter(([, v]) => v >= 3).map(([k, v]) => `${k.split('|').map(nm).join('+')} 같은 팀 ${v}회`), ...Object.entries(oc).filter(([, v]) => v >= 3).map(([k, v]) => `${k.split('|').map(nm).join(' vs ')} 상대 ${v}회`)]; if (r3.length) issues.push(`같은 조합 3회 이상 (조정 권장): ${r3.join(', ')}`); } // 같은 팀·같은 상대 3회 이상은 조정이 필요한 수준
    const pastFrom = wkClosed(doc) ? Infinity : wkFromSlot(doc, s); // 이 시간대 앞은 이미 시작했거나 지난 모임 — 다시 짤 수 없다
    const slotOn = []; if (isFinite(n)) for (let i = 0; i < n; i++) { const av = Object.keys(att).filter((id) => avOk(id, i)); const wn = av.filter((id) => g(id) === 'F').length; slotOn[i] = typeCap(wn, av.length - wn, courtsAtSlot(s, i), TY) >= 1; } // 코트가 서는 시간대
    const avail = (id) => { let c = 0; if (isFinite(n)) for (let i = 0; i < n; i++) if (slotOn[i] && avOk(id, i) && seatOk(id, i)) c++; return c; }; // 머무는 동안 실제로 뛸 수 있는 시간대 수
    const ids = Object.keys(att); const maxG = ids.length ? Math.max(...ids.map((id) => games[id] || 0)) : 0;
    if (isFinite(n)) for (let i = 0; i < n; i++) { const av = ids.filter((id) => avOk(id, i)); const Wn = av.filter((id) => g(id) === 'F').length, Mn = av.length - Wn; let cap = Math.min(courtsAtSlot(s, i), Math.floor(av.length / 4)); for (; cap >= 1; cap--) { const lo = Math.max(0, 4 * cap - Mn), hi = Math.min(Wn, 4 * cap); if (lo <= hi) break; } if (TY) cap = typeCap(Wn, Mn, courtsAtSlot(s, i), TY); const cnt = ms.filter((m) => m.slot === i).length; if (cnt < cap) (pastFrom > i ? notes : issues).push(`${hhmm(slotStartMin(s, i))} 빈 코트: 참석 ${av.length}명(여 ${Wn})으로 ${cap}경기 가능한데 ${cnt}경기${pastFrom > i ? ' (이미 지난 시간대)' : ''}`); } // 코트 종류(여복 4·혼복 2·잡복 1·남복 0)로 채울 수 있는 코트 수보다 경기가 적으면 위반
    const memIds = ids.filter((id) => !att[id].guest); const gm = (id) => games[id] || 0;
    const sx = seatsOfMatches(ms, (x) => !!att[x]?.guest); const X = expectedGames(ids.map((id) => ({ id, guest: !!att[id].guest, yield: !!att[id].y })), isFinite(n) ? n : 0, (id, i) => avOk(id, i), sx.seatsAt, sx.guestSeatsAt); // 기대 경기 수 (이 대진의 실제 자리 기준, 게스트 우선) — 공정의 기준: 머문 시간대마다 자리/인원 비율 누적
    const nyIds = memIds.filter((id) => !att[id].y), ylIds = memIds.filter((id) => att[id].y); const maxM = Math.max(0, ...ids.filter((id) => !att[id].y).map(gm)); // 양보를 뺀 전 선수(게스트 포함) 1경기 차이 이내
    const topEq = topEqOf(ids, gm, (id) => X.Eq[id] || 0, maxG); const hardOf = (id) => hardFloorOf(X.Eq[id] || 0, avail(id), maxG, topEq); const floorOf = (id) => Math.max(att[id].y ? 0 : Math.min(avail(id), maxM - 1), hardOf(id)); // 회원 하한: 최다 −1(양보 제외), 전체 최다 −2(최다인 사람이 더 오래 있던 만큼은 빼 줌), 누군가 2경기 뛰면 0경기 금지
    const shortIds = memIds.filter((id) => gm(id) < avail(id) && gm(id) < floorOf(id)); const short = shortIds.map((id) => `${nm(id)} ${gm(id)} (최다 ${maxM}${hardOf(id) > Math.min(avail(id), maxM - 1) ? ` · 최소 ${hardOf(id)}` : ''})`);
    let memSeats = 0, memCap = 0; if (isFinite(n)) for (let i = 0; i < n; i++) { memSeats += sx.seatsAt(i) - sx.guestSeatsAt(i); memCap += Math.min(sx.seatsAt(i), memIds.filter((id) => avOk(id, i)).length); } const needFloor = memIds.reduce((a, id) => a + (avail(id) >= 1 ? Math.min(avail(id), floorOf(id)) : 0), 0); const slack = Math.max(0, needFloor - Math.max(memSeats, memCap)); // 하한의 합이 회원 자리보다 많으면(짧게 머무는 사람의 올림 때문) 그만큼은 누군가 1경기 모자랄 수밖에 없다. 회원 자리는 게스트가 쓰고 남은 자리이되, 게스트 보장보다 위인 하한(최다 −2·0경기 금지)만큼은 게스트를 밀어내고라도 확보할 수 있으므로(앉을 수 있는 자리 한도 안에서) 게스트가 다 차지한 판 자체를 '불가피'로 보지 않는다
    if (short.length) (shortIds.length <= slack && shortIds.every((id) => gm(id) >= floorOf(id) - 1) ? notes : issues).push(`경기 수 부족: ${short.join(', ')}${shortIds.length <= slack ? ' (자리 수상 불가피)' : ''}`);
    { const yv = ylIds.filter((id) => { const ref = nyIds.filter((q) => avail(q) >= avail(id)).map(gm); return ref.length && gm(id) > 0 && gm(id) >= Math.min(...ref); }).map((id) => `${nm(id)} ${gm(id)}`); if (yv.length) issues.push(`양보한 사람이 가장 적게 뛰지 않음: ${yv.join(', ')}`); } // 양보: 자기만큼(이상) 머문 회원 누구보다 적어야
    { const mixG = {}, allG = {}; let anyW = false; for (const m of ms) { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); const wa = A.filter((id) => g(id) === 'F').length, wb = B.filter((id) => g(id) === 'F').length; const mixed = wa + wb > 0 && wa + wb < 4; if (wa + wb > 0) anyW = true; for (const id of [...A, ...B]) { allG[id] = (allG[id] || 0) + 1; if (mixed && g(id) !== 'F') mixG[id] = (mixG[id] || 0) + 1; } }
      const low = anyW && (!TY || TY.FM || TY.MIX) ? ids.filter((id) => g(id) !== 'F' && (allG[id] || 0) >= 2 && (mixG[id] || 0) < Math.ceil((allG[id] || 0) / 2)).map((id) => `${nm(id)} ${mixG[id] || 0}/${allG[id]}`) : []; if (low.length) notes.push(`섞인 경기(혼복·잡복)가 절반 미만인 남자: ${low.join(', ')}`); } // 여성이 적은 날은 피할 수 없어 참고로만
    { const canGive = memIds.some((id) => gm(id) >= 2 && gm(id) - 1 >= floorOf(id)); /* 회원 중 하한을 지키면서 자리를 내줄 수 있는 사람이 있는가 — 없으면 게스트가 자리보다 많아 생긴 불가피한 부족 */
      const gAll = ids.filter((id) => att[id].guest && (games[id] || 0) < Math.min(maxG, avail(id))); const gBad = gAll.filter((id) => canGive || (games[id] || 0) < Math.min(maxG, avail(id)) - 1 || (games[id] || 0) < Math.min(avail(id), maxM - 1)); const gOk = gAll.filter((id) => !gBad.includes(id)); const fmt = (a) => a.map((id) => `${nm(id)} ${games[id] || 0}`).join(', ');
      if (gBad.length) issues.push(`게스트가 최다(${maxG})보다 적게 뜀: ${fmt(gBad)}`); if (gOk.length) notes.push(`게스트가 최다(${maxG})보다 1경기 적음: ${fmt(gOk)} (게스트가 자리보다 많아 회원 최소 경기를 지키느라 허용)`); }
    { const playedAt = {}; for (const m of ms) for (const x of [...m.aIds, ...m.bIds]) (playedAt[x.slice(2)] ??= new Set()).add(m.slot); const dbl = []; for (const id of ids) { const a = att[id]; const set = playedAt[id] || new Set(); for (let sl = 1; sl < n; sl++) { const av = (i) => { const t0 = slotStartMin(s, i); return toMin(a.from) <= t0 && toMin(a.until) >= t0 + s.matchMinutes; }; if (av(sl - 1) && av(sl) && !set.has(sl - 1) && !set.has(sl) && seatOk(id, sl - 1) && seatOk(id, sl)) { dbl.push(`${nm(id)} ${hhmm(slotStartMin(s, sl - 1))}~`); break; } } } if (dbl.length) notes.push(`연속 2회 휴식: ${dbl.join(', ')} (경기 수 균등을 위해 허용)`); }
    if ((s.minWomenDoubles || 0) >= 1 && ffMs.length < s.minWomenDoubles && isFinite(n) && (!TY || TY.FF)) { let can = false; for (let i = 0; i < n && !can; i++) if (courtsAtSlot(s, i) >= 1 && Object.keys(att).filter((id) => g(id) === 'F' && avOk(id, i)).length >= 4) can = true; if (can) notes.push(`여복 ${ffMs.length}경기 (설정 최소 ${s.minWomenDoubles}) — ${TY ? '고른 경기 종류로 코트를 채우다 보니' : '여복을 넣으면 누군가 2경기 이상 뒤져서'} 생략됐습니다. 조 조정으로 직접 만들 수 있습니다`); }
    for (const m of ms) if (bad[m.id]) issues.push(`${hhmm(slotStartMin(s, m.slot))} ${wkCourtLabel(s, m.court, m.slot)}코트 — ${bad[m.id].join(' · ')}`);
    for (const m of ms) if (soft[m.id]) notes.push(`${hhmm(slotStartMin(s, m.slot))} ${wkCourtLabel(s, m.court, m.slot)}코트 — ${soft[m.id].join(' · ')}`);
    { const men = ids.filter((id) => g(id) !== 'F').sort((a, b) => lv(b) - lv(a)); if (men.length >= 4 && (!TY || TY.MM)) { const th = lv(men[3]); let feasible = false; if (isFinite(n)) for (let i = 0; i < n && !feasible; i++) if (courtsAtSlot(s, i) >= 1 && men.filter((id) => lv(id) >= th && avOk(id, i)).length >= 4) feasible = true; // 어떤 시간대에 th 이상 남자 4명이 함께 있어야 성립
      const top = ms.find((m) => { const all = [...m.aIds, ...m.bIds].map((x) => x.slice(2)); if (!all.every((id) => att[id] && g(id) !== 'F' && lv(id) >= th)) return false; const lo = Math.min(...all.map(lv)); return men.every((id) => lv(id) <= lo || all.includes(id) || !avOk(id, m.slot)); }); // 그 시간대에 있는 더 높은 남자는 전원 포함 = 그 시간대의 최상위 4명
      notes.push(top ? `상위 남복 있음: ${hhmm(slotStartMin(s, top.slot))} ${wkCourtLabel(s, top.court, top.slot)}코트` : feasible ? (TY ? '상위 남복 없음 (고른 경기 종류로는 만들기 어려울 수 있음)' : '상위 남복 없음 (다시 섞기로 만들 수 있음)') : '상위 남복 불가 (상위 남자 4명이 같은 시간대에 없음)'); } }
    return { bad, issues, notes };
  }
  /** 인당 경기 수 요약 (접기) */
  function wkSummaryHtml(doc, s, ms) {
    const att = wkAttendees(doc); if (!att.length || !ms.length) return '';
    const games = {}, tc = {}; const g = (id) => (doc.attendance[id]?.g === 'F' ? 'F' : 'M');
    const typeOf = (m) => { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); const ta = [g(A[0]), g(A[1])].sort().join(''), tb = [g(B[0]), g(B[1])].sort().join(''); return ta === tb ? ta : 'MIX'; };
    const wl = {}; let scored = 0; for (const m of ms) { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); const t = typeOf(m); for (const x of [...A, ...B]) { games[x] = (games[x] || 0) + 1; (tc[x] ??= { FF: 0, FM: 0, MM: 0, MIX: 0 })[t]++; } const rs = doc.results?.[m.id]; if (rs && rs.a !== rs.b) { scored++; const wIds = rs.a > rs.b ? A : B, lIds = rs.a > rs.b ? B : A; for (const x of wIds) (wl[x] ??= { w: 0, l: 0 }).w++; for (const x of lIds) (wl[x] ??= { w: 0, l: 0 }).l++; } } // 점수가 있는 경기의 승-패
    const rows = [...att].sort((a, b) => (games[b.id] || 0) - (games[a.id] || 0) || a.name.localeCompare(b.name, 'ko'));
    const rel = {}; for (const m of ms) { const A = m.aIds.map((x) => x.slice(2)), B = m.bIds.map((x) => x.slice(2)); for (const [T, O] of [[A, B], [B, A]]) for (const x of T) { const r = (rel[x] ??= { p: {}, o: {} }); for (const y of T) if (y !== x) r.p[y] = (r.p[y] || 0) + 1; for (const y of O) r.o[y] = (r.o[y] || 0) + 1; } } // 사람별 파트너·상대 횟수
    const nmOf = (id) => esc(doc.attendance[id]?.n || id); const listOf = (o) => Object.entries(o).sort((a, b) => b[1] - a[1] || nmOf(a[0]).localeCompare(nmOf(b[0]), 'ko')).map(([id, c]) => (c >= 3 ? `<b class="x3">${nmOf(id)} ${c}</b>` : c >= 2 ? `<b>${nmOf(id)} ${c}</b>` : `${nmOf(id)} ${c}`)).join(' · ') || '—';
    const oppHtml = !document.body.classList.contains('editor') ? '' : `<details class="wk-opp"><summary>같은 팀·상대 횟수 <span class="sub">(이름 뒤 숫자 = 횟수, 2회는 굵게, 3회 이상은 빨강 = 조정 권장)</span></summary><div class="table-wrap"><table class="stand summary"><thead><tr><th>이름</th><th>같은 팀이 된 사람 (횟수)</th><th>상대한 사람 (횟수)</th></tr></thead><tbody>${rows.map((p) => { const r = rel[p.id] || { p: {}, o: {} }; return `<tr><td><b class="${p.guest ? 'gname' : 'pname'} ${p.gender === 'F' ? 'f' : 'm'}">${esc(p.name)}</b></td><td class="list">${listOf(r.p)}</td><td class="list">${listOf(r.o)}</td></tr>`; }).join('')}</tbody></table></div></details>`;
    const cnts = rows.map((p) => games[p.id] || 0); const mn = Math.min(...cnts), mx = Math.max(...cnts);
    const n = maxSlots(s); const avOk = (id, i) => { const a = doc.attendance[id]; const t0 = slotStartMin(s, i); return !!a && toMin(a.from) <= t0 && toMin(a.until) >= t0 + s.matchMinutes; }; const sx = seatsOfMatches(ms, (x) => !!doc.attendance[x]?.guest); const X = expectedGames(att.map((p) => ({ id: p.id, guest: !!p.guest, yield: !!p.yield })), isFinite(n) ? n : 0, avOk, sx.seatsAt, sx.guestSeatsAt); // 기대 경기 수 (머문 시간대마다 자리/인원 비율 누적)
    const TY = wkSchTypes(doc.schedule); const slotOn = []; const slotW = [], slotM = []; if (isFinite(n)) for (let i = 0; i < n; i++) { const av = att.filter((p) => avOk(p.id, i)); const wn = av.filter((p) => p.gender === 'F').length; slotW[i] = wn; slotM[i] = av.length - wn; slotOn[i] = typeCap(wn, av.length - wn, courtsAtSlot(s, i), TY) >= 1; } const avail = (id) => { let c = 0; const fe = att.find((p) => p.id === id)?.gender === 'F'; if (isFinite(n)) for (let i = 0; i < n; i++) if (slotOn[i] && avOk(id, i) && typeSeat(fe, slotW[i], slotM[i], TY)) c++; return c; }; const maxG = Math.max(0, ...att.map((p) => games[p.id] || 0)); const topEq = topEqOf(att, (p) => games[p.id] || 0, (p) => X.Eq[p.id] || 0, maxG); const nyAtt = att.filter((p) => !p.guest && !p.yield); const maxM = Math.max(0, ...att.filter((p) => !p.yield).map((p) => games[p.id] || 0)); const isLow = (p, gN) => gN < avail(p.id) && gN < Math.max(p.yield ? 0 : Math.min(avail(p.id), maxM - 1), hardFloorOf(X.Eq[p.id] || 0, avail(p.id), maxG, topEq)); const isHi = (p, gN) => { if (!p.yield) return false; const ref = nyAtt.filter((q) => avail(q.id) >= avail(p.id)).map((q) => games[q.id] || 0); return ref.length > 0 && gN > 0 && gN >= Math.min(...ref); }; // 룰 체크의 '경기 수 부족'·'양보 위반'과 같은 기준
    const tot = { FM: 0, MM: 0, FF: 0, MIX: 0 }; for (const m of ms) tot[typeOf(m)]++;
    const teamOfP = (id) => { if (doc.tour?.mode !== 'team') return ''; const i = (doc.tour.teams || []).findIndex((t) => t.includes(id)); return i >= 0 ? ` <span class="team-tag tc${i}">${esc(tourTeamName(doc.tour, i))}</span>` : ''; };
    return `<div class="wk-summary"><h3>인당 경기 수 <span class="sub">(최소 ${mn} · 최대 ${mx} · 총 ${ms.length}경기 = 혼복 ${tot.FM} · 남복 ${tot.MM} · 여복 ${tot.FF}${tot.MIX ? ` · 잡복 ${tot.MIX}` : ''})</span></h3><div class="table-wrap"><table class="stand summary"><thead><tr><th>이름</th><th>시간</th><th class="num">경기</th><th class="num" title="머문 시간대마다 (자리 ÷ 인원)을 더한 값 — 오래 있을수록 큼">기대</th><th class="num">혼복</th><th class="num">남복</th><th class="num">여복</th>${tot.MIX ? '<th class="num">잡복</th>' : ''}${scored ? '<th class="num">승-패</th>' : ''}</tr></thead><tbody>${rows.map((p) => { const t = tc[p.id] || {}; const gN = games[p.id] || 0; const e = X.E[p.id] || 0; return `<tr class="${!p.guest && isHi(p, gN) ? 'hi' : ''} ${isLow(p, gN) ? 'lo' : ''}"><td><b class="${p.guest ? 'gname' : 'pname'} ${p.gender === 'F' ? 'f' : 'm'}">${esc(p.name)}</b>${p.yield ? ' <span class="ymark">양보</span>' : ''}${teamOfP(p.id)}</td><td class="sub">${esc(p.from.slice(0, 2))}~${esc(p.until.slice(0, 2))}</td><td class="num"><b>${gN}</b></td><td class="num sub">${fmtE(e)}</td><td class="num">${t.FM || '-'}</td><td class="num">${t.MM || '-'}</td><td class="num">${t.FF || '-'}</td>${tot.MIX ? `<td class="num">${t.MIX || '-'}</td>` : ''}${scored ? `<td class="num">${wl[p.id] ? `${wl[p.id].w}-${wl[p.id].l}` : '—'}</td>` : ''}</tr>`; }).join('')}</tbody></table></div>${oppHtml}</div>`;
  }
  // ================= 코트 예약 현황 (data/courts.json — 월별 표, 누구나 보기 · 수정은 대진표 비밀번호 또는 관리자) =================
  // ---- 아래 두 함수는 tools/gas-proxy/Code.gs 의 같은 이름 함수와 본문이 같다. 한쪽을 고치면 다른 쪽도 같이 고칠 것 ----
  /** 코트 예약 문서 정리: { v, rev, courts:[라벨], times:['18','20'], res:{ 'YYYY-MM-DD': { '20': ['이름', '', …] } } } */
  function courtsClean(raw) {
    var d = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    var courts = (Array.isArray(d.courts) ? d.courts : []).slice(0, 8).map(function (x) { return String(x == null ? '' : x).trim().slice(0, 8); }).filter(Boolean);
    if (!courts.length) courts = ['1번', '2번', '3번'];
    var times = []; (Array.isArray(d.times) ? d.times : []).slice(0, 8).forEach(function (x) { var t = String(x == null ? '' : x).trim(); if (/^\d{1,2}(:\d{2})?$/.test(t) && times.indexOf(t) < 0) times.push(t); });
    if (!times.length) times = ['18', '20'];
    var res = {}; var src = d.res && typeof d.res === 'object' && !Array.isArray(d.res) ? d.res : {};
    Object.keys(src).filter(function (k) { return courtsDateOk(k, null); }).sort().slice(-400).forEach(function (day) { // 실제 날짜만, 최근 400일치만 (파일 크기 상한)
      var rows = src[day]; if (!rows || typeof rows !== 'object') return; var outDay = {};
      times.forEach(function (t) { var arr = rows[t]; if (!Array.isArray(arr)) return; var row = courts.map(function (_, i) { return String(arr[i] == null ? '' : arr[i]).trim().slice(0, 12); }); if (row.some(Boolean)) outDay[t] = row; });
      if (Object.keys(outDay).length) res[day] = outDay;
    });
    return { v: 1, rev: d.rev | 0, courts: courts, times: times, res: res, updatedAt: String(d.updatedAt || '').slice(0, 30) };
  }
  /** 실제 달력 날짜(YYYY-MM-DD)인지. now(ms)를 주면 그 앞뒤 400일 안인지도 본다 (먼 미래 날짜로 옛 예약을 밀어내지 못하게) */
  function courtsDateOk(d, now) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(d))) return false;
    var t = Date.parse(d + 'T00:00:00Z'); if (!isFinite(t) || new Date(t).toISOString().slice(0, 10) !== d) return false;
    return now == null || Math.abs(t - now) <= 400 * 86400000;
  }
  /** 코트 예약 칸 변경: changes = [{ d:'YYYY-MM-DD', t:'20', c:코트 순번(0~), n:'이름'|'' , p?:'내가 본 값' }] (최대 80칸, 날짜는 오늘 앞뒤 400일). p 가 현재 값과 다르면(다른 사람이 먼저 바꿈) STALE */
  function applyCourtsChanges(doc, changes, now) {
    if (!Array.isArray(changes) || !changes.length || changes.length > 80) return { code: 'INVALID' };
    var nowMs = now == null ? Date.now() : now; var next = JSON.parse(JSON.stringify(doc.res || {}));
    for (var i = 0; i < changes.length; i++) {
      var ch = changes[i];
      if (!ch || !courtsDateOk(ch.d, nowMs) || doc.times.indexOf(String(ch.t)) < 0 || !Number.isInteger(ch.c) || ch.c < 0 || ch.c >= doc.courts.length || typeof ch.n !== 'string') return { code: 'INVALID' };
      var n = ch.n.trim().slice(0, 12); var day = next[ch.d] || (next[ch.d] = {}); var row = day[String(ch.t)] || (day[String(ch.t)] = doc.courts.map(function () { return ''; }));
      var cur = row[ch.c] || '';
      if (ch.p != null && String(ch.p) !== cur && cur !== n) return { code: 'STALE' };
      row[ch.c] = n;
    }
    Object.keys(next).forEach(function (dk) { Object.keys(next[dk]).forEach(function (tk) { if (!next[dk][tk].some(Boolean)) delete next[dk][tk]; }); if (!Object.keys(next[dk]).length) delete next[dk]; });
    doc.res = next; doc.rev = (doc.rev | 0) + 1; doc.updatedAt = new Date().toISOString();
    return { ok: true };
  }
  // ---- /courts shared ----
  const C = { doc: null, month: '', day: '', edit: false, draft: {}, sel: null, busy: false, msg: '', brush: null, mine: (() => { try { return localStorage.getItem('tennisweet.ct.mine') === '1'; } catch { return false; } })() }; // mine = 내 예약만 보기 (이 기기에 기억) // brush = 수정 중 고른 이름 (null = 안 고름 → 칸을 누르면 고르기 창, '' = 지우개) // day = 날짜별 보기에서 고른 날 (기본 오늘). 수정 중(edit)에는 doc 을 바꾸지 않는다 — 저장 때 보내는 p(내가 본 값)가 흐려지지 않도록
  const CT_PATH = 'courts.json';
  async function courtsRead() { if (WK_MOCK) { const m = wkMock.get(CT_PATH); if (m) return m; try { const r = await fetch('data/' + CT_PATH + '?_=' + Date.now(), { cache: 'no-store' }); return r.ok ? await r.json() : null; } catch { return null; } } return dataRead(CT_PATH); }
  async function courtsRefresh() {
    if (!C.day) C.day = ymdOf(); if (!C.month) C.month = C.day.slice(0, 7);
    if (C.busy || C.edit) { renderCourts(); return; }
    if (!W.index) { try { await weeklyRefresh(); } catch {} } // 저장 수단(프록시 주소)을 알아야 수정 버튼을 보일 수 있다
    const raw = await courtsRead(); if (C.busy || C.edit) return; const d = courtsClean(raw);
    if (raw || !C.doc) { if (!C.doc || (d.rev | 0) >= (C.doc.rev | 0)) C.doc = d; } // 읽기 실패(null)면 보던 내용을 유지
    renderCourts();
  }
  /** 날짜 고르기: 그 날의 예약을 위 카드에 보여 주고, 월 표도 그 달로 옮긴다 */
  function ctPickDay(ymd) { if (!courtsDateOk(ymd, null) || ymd < '2000-01-01' || ymd > '2100-12-31') return; C.day = ymd; C.month = ymd.slice(0, 7); renderCourts(); }
  const ctDayShift = (ymd, by) => { const d = new Date(ymd + 'T00:00:00'); d.setDate(d.getDate() + by); return ymdOf(d); };
  const ctKey = (d, t, c) => `${d}|${t}|${c}`;
  const ctSaved = (d, t, c) => C.doc?.res?.[d]?.[t]?.[c] || '';
  const ctVal = (d, t, c) => { const k = ctKey(d, t, c); return k in C.draft ? C.draft[k] : ctSaved(d, t, c); };
  const ctTime = (t) => (String(t).includes(':') ? String(t) : `${t}~${+t + WK_COURT_BLOCK}시`); // 코트 예약은 2시간 단위 (18 → 18~20시)
  const ctIsWeekend = (ymd) => { const g = new Date(ymd + 'T00:00:00').getDay(); return g === 0 || g === 6; };
  /** 그 달에 주말 예약(저장·초안)이 있거나 고른 날이 그 달의 주말이면 토·일 열도 보인다 (평소에는 월~금) */
  /** 월 표에 토·일 열을 붙일지: 그 달에 주말 예약(저장된 것 또는 수정 중 초안)이 있을 때만. 고른 날짜나 오늘이 주말이라는 이유로는 붙이지 않는다 (주말 예약은 '날짜별 보기'에서 넣을 수 있고, 넣으면 열이 생긴다) */
  function ctHasWeekend(month) { const hit = (ymd) => ymd.slice(0, 7) === month && ctIsWeekend(ymd); for (const d of Object.keys(C.doc?.res || {})) if (hit(d)) return true; for (const k of Object.keys(C.draft)) if (hit(k.split('|')[0])) return true; return false; }
  /** 그 달의 주 목록 (월요일 시작). 보이는 요일 중 그 달 날짜가 하나도 없는 주는 뺀다. 앞뒤 달 날짜는 흐리게 표시 */
  function ctWeeks(month, weekend) {
    const [y, m] = month.split('-').map(Number); const first = new Date(y, m - 1, 1), last = new Date(y, m, 0); const idx = weekend ? [0, 1, 2, 3, 4, 5, 6] : [0, 1, 2, 3, 4];
    const mon = new Date(first); mon.setDate(first.getDate() - ((first.getDay() + 6) % 7)); const weeks = [];
    for (; mon <= last; mon.setDate(mon.getDate() + 7)) { const days = idx.map((i) => { const x = new Date(mon); x.setDate(mon.getDate() + i); return { ymd: ymdOf(x), inMonth: x.getMonth() === m - 1, md: `${x.getMonth() + 1}/${x.getDate()}`, dow: '월화수목금토일'[i] }; }); if (days.some((x) => x.inMonth)) weeks.push(days); }
    return weeks;
  }
  const ctShift = (month, by) => { const [y, m] = month.split('-').map(Number); const d = new Date(y, m - 1 + by, 1); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
  /** 표 구성(시간 줄·코트 수)에 없는 초안 칸을 버린다 → 버린 개수 */
  function ctPruneDraft() { const doc = C.doc; if (!doc) return 0; let n = 0; for (const k of Object.keys(C.draft)) { const [d, t, c] = k.split('|'); if (doc.times.indexOf(t) < 0 || +c >= doc.courts.length) { delete C.draft[k]; n++; } else if (C.draft[k] === ctSaved(d, t, +c)) delete C.draft[k]; } return n; }
  function renderCourts() {
    const top = $('#ct-top'), box = $('#ct-view'), card = $('#ct-daycard'); if (!box || !top || !card) return; const doc = C.doc;
    if (!doc) { top.innerHTML = ''; card.hidden = true; box.innerHTML = '<p class="hint">불러오는 중…</p>'; return; }
    const [y, m] = C.month.split('-').map(Number); const weekend = ctHasWeekend(C.month); const weeks = ctWeeks(C.month, weekend); const today = ymdOf(); const meName = W.me ? String(playerById(W.me)?.name || '').trim().slice(0, 12) : ''; // 저장값·브러시와 같은 길이(12자)로
    const nC = doc.courts.length; const nDraft = Object.keys(C.draft).length; const canEdit = wkCanWrite(); const dows = weekend ? '월화수목금토일' : '월화수목금';
    const names = C.edit ? ctNames() : [];
    const palette = C.edit ? `<div class="ct-palette"><div class="chips">${names.map((n) => `<button type="button" class="chip ${n === C.brush ? 'on' : ''}" data-ct-brush="${esc(n)}" aria-pressed="${n === C.brush}">${esc(n)}</button>`).join('')}<button type="button" class="chip eraser ${C.brush === '' ? 'on' : ''}" data-ct-brush="" aria-pressed="${C.brush === ''}">지우개</button></div><p class="hint">${C.brush === null ? '이름을 고른 뒤 칸을 누르면 그 이름이 들어갑니다 (이름을 안 고르고 칸을 누르면 고르기 창이 뜹니다)' : C.brush === '' ? '지우개: 누르는 칸의 예약을 지웁니다' : `<b>${esc(C.brush)}</b> — 칸을 누르면 이 이름이 들어가고, 같은 이름이 있는 칸을 누르면 지워집니다`}</p></div>` : '';
    $('#tab-courts').classList.toggle('ct-editing', C.edit); $('#tab-courts').classList.toggle('ct-mine', C.mine && !C.edit && !!meName);
    const cell = (day, t, ci) => { const v = ctVal(day.ymd, t, ci); const k = ctKey(day.ymd, t, ci); return `<td class="ct-cell c${ci % 3} ${v ? 'on' : ''} ${day.inMonth ? '' : 'out'} ${k in C.draft ? 'chg' : ''} ${v && v === meName ? 'me' : ''} ${day.ymd === today ? 'today' : ''} ${ci === 0 ? 'first' : ''}" ${C.edit ? `data-ct="${esc(k)}" role="button" tabindex="0" aria-label="${esc(day.md)} ${esc(ctTime(t))} ${esc(doc.courts[ci])}${v ? ' ' + esc(v) : ' 비어 있음'}"` : ''}>${v ? esc(v) : C.edit ? '<span class="plus" aria-hidden="true">+</span>' : ''}</td>`; };
    // 머리: 월 이동 + 수정
    top.innerHTML = `<div class="ct-head"><div class="ct-nav"><button type="button" class="small" id="ct-prev" aria-label="이전 달">◀</button><h3>${y}년 ${m}월 코트 예약 현황</h3><button type="button" class="small" id="ct-next" aria-label="다음 달">▶</button>${C.month !== today.slice(0, 7) ? '<button type="button" class="small" id="ct-today">이번 달</button>' : ''}</div>
      <div class="ct-actions">${C.edit ? `<span class="sub">${nDraft ? `바꾼 칸 ${nDraft}개` : '칸을 눌러 예약자를 넣거나 지우세요'}</span><button type="button" class="small primary" id="ct-save" ${nDraft && !C.busy ? '' : 'disabled'}>${C.busy ? '저장 중…' : '저장'}</button><button type="button" class="small" id="ct-cancel" ${C.busy ? 'disabled' : ''}>취소</button>` : `<button type="button" class="small ${C.mine ? 'primary' : ''}" id="ct-mine" aria-pressed="${C.mine}" title="내가 예약한 칸만 보기">내 예약만</button><button type="button" class="small" id="ct-xlsx" title="이 달 코트 예약 현황을 엑셀 파일(.xlsx)로 내려받기">엑셀 저장</button>${canEdit ? '<button type="button" class="small" id="ct-edit"><svg class="ic"><use href="#i-edit"/></svg>수정</button>' : ''}`}</div></div>
      <p class="hint ct-legend">${doc.courts.map((c, ci) => `<span class="ct-swatch c${ci % 3}">${esc(c)}</span>`).join('')}<span>칸의 이름 = 그 코트를 예약한 사람${doc.updatedAt ? ' · ' + new Date(doc.updatedAt).toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }) + ' 수정' : ''}</span>${C.msg ? `<span class="warn">${esc(C.msg)}</span>` : ''}</p>${palette}${C.mine && !C.edit ? ctMineHtml(meName, y, m) : ''}`;
    // 날짜별 보기: 오늘(기본) 또는 고른 날짜의 예약 — 시간 줄 × 코트 칸. 날짜 입력칸은 다시 만들지 않는다 (입력·선택 도중에 닫히지 않게)
    const dsel = C.day || today; const dObj = { ymd: dsel, inMonth: true, md: fmtDate(dsel) }; const dayN = doc.times.reduce((a, t) => a + doc.courts.filter((_, ci) => ctVal(dsel, t, ci)).length, 0);
    card.hidden = false; $('#ct-dayname').innerHTML = `${esc(fmtDate(dsel))}${dsel === today ? ' <span class="tag type fm">오늘</span>' : ''}`; $('#ct-dtoday').classList.toggle('on', dsel === today); $('#ct-daycount').textContent = dayN ? `예약 ${dayN}면` : '예약 없음';
    { const inp = $('#ct-day'); if (inp.value !== dsel && document.activeElement !== inp) inp.value = dsel; }
    $('#ct-dayview').innerHTML = `<div class="table-wrap"><table class="ct-table ct-daytable"><thead><tr class="ct-courts"><th class="ct-lbl"></th>${doc.courts.map((c) => `<th>${esc(c)} 코트</th>`).join('')}</tr></thead><tbody>${doc.times.map((t) => `<tr><th class="ct-lbl ct-time">${esc(ctTime(t))}</th>${doc.courts.map((_, ci) => cell(dObj, t, ci)).join('')}</tr>`).join('')}</tbody></table></div>`;
    // 넓은 화면: 요일이 가로 (주마다 날짜 줄 · 코트 줄 · 시간 줄)
    const wide = `<div class="table-wrap ct-wide"><table class="ct-table ${weekend ? 'ct-7' : ''}"><thead><tr><th class="ct-lbl"></th>${dows.split('').map((d) => `<th colspan="${nC}" class="ct-dow">${d}</th>`).join('')}</tr></thead>${weeks.map((days) => `<tbody>
      <tr class="ct-dates"><th class="ct-lbl"></th>${days.map((d) => `<th colspan="${nC}" class="ct-date ${d.inMonth ? '' : 'out'} ${d.ymd === today ? 'today' : ''} ${d.ymd === C.day ? 'sel' : ''}" data-ct-day="${d.ymd}" role="button" tabindex="0" title="${esc(d.md)} 예약 보기">${esc(d.md)}</th>`).join('')}</tr>
      <tr class="ct-courts"><th class="ct-lbl">코트</th>${days.map(() => doc.courts.map((c, ci) => `<th class="${ci === 0 ? 'first' : ''}">${esc(c)}</th>`).join('')).join('')}</tr>
      ${doc.times.map((t) => `<tr><th class="ct-lbl ct-time">${esc(ctTime(t))}</th>${days.map((d) => doc.courts.map((_, ci) => cell(d, t, ci)).join('')).join('')}</tr>`).join('')}</tbody>`).join('')}</table></div>`;
    // 좁은 화면(폰): 주마다 표 하나, 날짜가 세로 · 시간×코트가 가로
    const narrow = `<div class="ct-narrow">${weeks.map((days) => `<div class="table-wrap"><table class="ct-table ct-week"><thead><tr><th class="ct-lbl"></th>${doc.times.map((t) => `<th colspan="${nC}" class="ct-dow">${esc(ctTime(t))}</th>`).join('')}</tr><tr class="ct-courts"><th class="ct-lbl">코트</th>${doc.times.map(() => doc.courts.map((c, ci) => `<th class="${ci === 0 ? 'first' : ''}">${esc(c)}</th>`).join('')).join('')}</tr></thead><tbody>${days.map((d) => `<tr><th class="ct-lbl ct-day ${d.inMonth ? '' : 'out'} ${d.ymd === today ? 'today' : ''} ${d.ymd === C.day ? 'sel' : ''}" data-ct-day="${d.ymd}" role="button" tabindex="0" title="${esc(d.md)} 예약 보기"><b>${d.dow}</b> ${esc(d.md)}</th>${doc.times.map((t) => doc.courts.map((_, ci) => cell(d, t, ci)).join('')).join('')}</tr>`).join('')}</tbody></table></div>`).join('')}</div>`;
    // 이번 달 예약 횟수 (그 달의 모든 날짜 — 주말 포함)
    const cnt = {}; const lastDay = new Date(y, m, 0).getDate(); for (let dd = 1; dd <= lastDay; dd++) { const ymd = `${C.month}-${String(dd).padStart(2, '0')}`; for (const t of doc.times) for (let ci = 0; ci < nC; ci++) { const v = ctVal(ymd, t, ci); if (v) cnt[v] = (cnt[v] || 0) + 1; } }
    const tallyAll = Object.entries(cnt).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'ko')); const tally = C.mine && !C.edit && meName ? tallyAll.filter(([n]) => n === meName) : tallyAll; const total = tally.reduce((a, x) => a + x[1], 0);
    const sum = total ? `<p class="hint ct-tally"><b>${m}월 예약 ${total}건</b> · ${tally.map(([n, c]) => `${esc(n)} ${c}`).join(' · ')}</p>` : `<p class="hint">${m}월에는 아직 예약이 없습니다.${canEdit && !C.edit ? ' [수정]을 눌러 넣을 수 있습니다.' : ''}</p>`;
    const setOpen = !!$('#tab-courts .ct-settings')?.open;
    const settings = document.body.classList.contains('editor') && !C.edit ? `<details class="ct-settings" ${setOpen ? 'open' : ''}><summary>표 설정 (관리자) — 코트 이름·시간 줄</summary><form id="ct-form-settings" class="row" autocomplete="off"><label class="inline">코트 <input name="courts" value="${esc(doc.courts.join(', '))}" style="width:180px"></label><label class="inline">시간 <input name="times" value="${esc(doc.times.join(', '))}" style="width:140px"></label><button type="submit" class="small">저장</button><span class="hint">쉼표로 구분 (예: 1번, 2번, 3번 / 18, 20). 같은 이름의 코트는 예약이 그대로 따라가고, 코트나 시간 줄을 없애면 그 예약도 지워집니다(저장 전에 몇 칸인지 묻습니다).</span></form></details>` : '';
    box.innerHTML = `<h4 class="ct-monthtitle">${m}월 전체${weekend ? ' (토·일 포함)' : ''}</h4>${wide}${narrow}` + sum + settings;
  }
  /** 이미지 저장용 상태: on 이면 수정·초안·'내 예약만'을 잠시 끄고 저장된 현황만 그린다(그동안 busy 로 입력 막음), off 면 원래대로 되돌린다 */
  let ctCapSaved = null;
  function ctSetCapture(on) {
    if (on) { if (ctCapSaved) return; ctCapSaved = { edit: C.edit, mine: C.mine, draft: C.draft, brush: C.brush, busy: C.busy }; ctCloseCell(); C.edit = false; C.mine = false; C.draft = {}; C.brush = null; C.busy = true; renderCourts(); }
    else { if (!ctCapSaved) return; Object.assign(C, ctCapSaved); ctCapSaved = null; renderCourts(); }
  }
  /** '내 예약만' 상자: 내 이름이 없으면 고르는 칸, 있으면 이 달 내 예약 목록 (날짜순) */
  function ctMineHtml(meName, y, m) {
    const doc = C.doc; if (!doc) return '';
    if (!meName) { const opts = [...state.players].filter((p) => p.name).sort((a, b) => a.name.localeCompare(b.name, 'ko')).map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join(''); return `<div class="ct-mine-box"><label class="inline">내 이름 <select id="ct-me" class="me" aria-label="내 이름"><option value="">이름 선택…</option>${opts}</select></label><span class="hint">이름을 고르면 내가 예약한 칸만 또렷하게 보이고, 정기 모임 탭의 '내 이름'과 같이 기억됩니다.</span></div>`; }
    const items = []; const lastDay = new Date(y, m, 0).getDate();
    for (let dd = 1; dd <= lastDay; dd++) { const ymd = `${C.month}-${String(dd).padStart(2, '0')}`; for (const t of doc.times) doc.courts.forEach((c, ci) => { if (ctVal(ymd, t, ci) === meName) items.push(`<button type="button" class="chip ${ymd === (C.day || ymdOf()) ? 'on' : ''}" data-ct-day="${ymd}" title="${esc(fmtDate(ymd))} 예약 보기">${esc(fmtDate(ymd))} ${esc(ctTime(t))} <small>${esc(c)}</small></button>`); }); }
    return `<div class="ct-mine-box"><p class="sub"><b>${esc(meName)}</b> 님의 ${m}월 예약 ${items.length ? `<b>${items.length}건</b>` : '없음'} <button type="button" class="small" id="ct-me-change">이름 바꾸기</button></p>${items.length ? `<div class="chips">${items.join('')}</div>` : `<p class="hint">이 달에 ${esc(meName)} 이름으로 예약된 칸이 없습니다.</p>`}</div>`;
  }
  /** 선택지 = 클럽 명단 이름 (가나다순) */
  function ctNames() { return [...new Set([...state.players].map((p) => String(p.name || '').trim().slice(0, 12)).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'ko')); }
  /** 수정 중 칸 누름: 고른 이름(brush)이 있으면 바로 넣거나(같은 이름이면 지움) 지우개면 비우고, 안 골랐으면 고르기 창 */
  function ctTapCell(k) {
    if (!C.edit || C.busy) return; if (C.brush === null) { ctOpenCell(k); return; }
    const [d, t, c] = k.split('|'); if (!courtsDateOk(d, Date.now())) { toast('오늘 기준 앞뒤 400일 이내의 날짜만 수정할 수 있습니다'); return; }
    const v = ctVal(d, t, +c); ctSetDraft(k, C.brush === '' || v === C.brush ? '' : C.brush);
  }
  function ctOpenCell(k) {
    const [d, t, c] = k.split('|'); const doc = C.doc; if (!doc || C.busy) return;
    if (!courtsDateOk(d, Date.now())) { toast('오늘 기준 앞뒤 400일 이내의 날짜만 수정할 수 있습니다'); return; }
    C.sel = k; $('#ct-modal-title').textContent = `${fmtDate(d)} ${ctTime(t)} · ${doc.courts[+c] || ''} 코트`;
    const cur = ctVal(d, t, +c); const names = ctNames();
    $('#ct-name-chips').innerHTML = names.length ? names.map((n) => `<button type="button" class="chip ${n === cur ? 'on' : ''}" data-ct-name="${esc(n)}">${esc(n)}</button>`).join('') : '<span class="hint">클럽 명단에 선수가 없습니다 (관리자가 선수 탭에서 넣어야 합니다)</span>';
    $('#ct-modal').hidden = false; $('#ct-close')?.focus();
  }
  const ctFocus = (sel) => { const el = $('#tab-courts')?.querySelector(sel); if (el) { try { el.focus({ preventScroll: true }); } catch { el.focus(); } } };
  function ctCloseCell({ refocus = true } = {}) { const k = C.sel; C.sel = null; const mdl = $('#ct-modal'); if (mdl) mdl.hidden = true; if (k && refocus) ctFocus(`[data-ct="${k}"]`); } // 닫으면 그 칸으로 포커스 복귀 (키보드 사용자)
  function ctSetDraft(k, name) { const [d, t, c] = k.split('|'); const v = String(name || '').trim().slice(0, 12); if (v === ctSaved(d, t, +c)) delete C.draft[k]; else C.draft[k] = v; ctCloseCell({ refocus: false }); renderCourts(); ctFocus(`[data-ct="${k}"]`); }
  /** 서식 있는 엑셀(.xlsx)의 색·글꼴 — 화면과 같은 팔레트 (윔블던 그린·퍼플, 코트별 칸 색) */
  const XL = { font: 'Arial', deep: 'FF7D3A25', court: 'FF9C4B30', accent: 'FF3D4468', ink: 'FF2A211D', muted: 'FF6B5F58', faint: 'FFB9BDB6', rule: 'FFCDBFB0', grid: 'FFE6DFD5', dateBg: 'FFF6F0E7', lblBg: 'FFF7F6F1', zebra: 'FFFAF9F5', white: 'FFFFFFFF', sat: 'FF1D4A8F', sun: 'FFB03060', courts: ['FFDDE7F4', 'FFE8E0F0', 'FFF7E1D4'] };
  const xlFill = (argb) => ({ type: 'pattern', pattern: 'solid', fgColor: { argb } });
  const xlFont = (o = {}) => ({ name: XL.font, family: 2, charset: 129, size: 10, color: { argb: XL.ink }, ...o }); // Arial(어느 기기에나 있음) + family 2(고딕) · charset 129(한글): 한글은 기기의 고딕(윈도 맑은 고딕, 아이폰·맥 Apple SD 고딕)으로 대체되고 숫자도 명조로 바뀌지 않는다
  const xlLine = (argb = XL.grid, style = 'thin') => ({ style, color: { argb } });
  const XL_CENTER = { horizontal: 'center', vertical: 'middle', shrinkToFit: true };
  /** 엑셀 통합 문서 만들기 (화면·전역 상태를 읽지 않는다 — 넘겨받은 doc·month 만 쓴다). 반환 { wb, count } */
  function ctBuildXlsx(EX, { doc, month, weekend, logo, stamp }) {
    const saved = (d, t, c) => doc.res?.[d]?.[t]?.[c] || '';
    const [y, m] = month.split('-').map(Number); const weeks = ctWeeks(month, weekend); const nC = doc.courts.length; const nD = weekend ? 7 : 5; const W = 1 + nD * nC;
    const wb = new EX.Workbook(); wb.creator = '테니스윗'; wb.created = new Date();
    // 1) 현황표 — 화면의 넓은 배치: 요일 머리(짙은 녹색) · 주마다 날짜 줄 · 코트 줄 · 시간 줄, 예약 칸은 코트 색. 가로 A4 한 장에 인쇄 (보통 달은 줄여지지 않고 100% 로 들어가는 높이)
    const ws = wb.addWorksheet(`${m}월 현황표`, {
      properties: { tabColor: { argb: XL.court } }, views: [{ state: 'frozen', xSplit: 1, ySplit: 5, showGridLines: false }],
      pageSetup: { paperSize: 9, orientation: 'landscape', fitToPage: true, fitToWidth: 1, fitToHeight: 1, horizontalCentered: true, verticalCentered: false, printTitlesRow: '5:5', margins: { left: 0.3, right: 0.3, top: 0.45, bottom: 0.45, header: 0.2, footer: 0.2 } },
    });
    ws.headerFooter.oddFooter = '&L&8테니스윗 코트 예약 현황&R&8&P / &N';
    ws.getColumn(1).width = 10; for (let c = 2; c <= W; c++) ws.getColumn(c).width = W - 1 > 15 ? 7.5 : 8.5; // 9 는 ExcelJS 기본값이라 파일에 안 써지므로 피한다 · 8.5 면 평일 3코트(15열)가 가로 A4 에 100% 로 들어간다
    ws.getRow(1).height = 30; ws.getRow(2).height = 14; ws.getRow(3).height = 18; ws.getRow(4).height = 4;
    if (logo) { try { ws.addImage(wb.addImage({ base64: logo, extension: 'png' }), { tl: { col: 0.25, row: 0.2 }, ext: { width: 46, height: 46 }, editAs: 'oneCell' }); } catch {} }
    Object.assign(ws.getCell(1, 2), { value: `${y}년 ${m}월 코트 예약 현황`, font: xlFont({ size: 18, bold: true, color: { argb: XL.deep } }), alignment: { vertical: 'middle' } });
    Object.assign(ws.getCell(2, 2), { value: `테니스윗 테니스 클럽 · ${stamp} 기준 · 칸의 이름 = 그 코트를 예약한 사람`, font: xlFont({ size: 9, color: { argb: XL.muted } }), alignment: { vertical: 'middle' } });
    doc.courts.forEach((c, ci) => { const w = xlLine(XL.white, 'medium'); Object.assign(ws.getCell(3, 2 + ci), { value: `${c} 코트`, fill: xlFill(XL.courts[ci % 3]), font: xlFont({ size: 9, bold: true }), alignment: XL_CENTER, border: { top: w, bottom: w, left: w, right: w } }); });
    ws.getRow(5).height = 20; Object.assign(ws.getCell(5, 1), { fill: xlFill(XL.deep) });
    '월화수목금토일'.slice(0, nD).split('').forEach((d, i) => { const c0 = 2 + i * nC; Object.assign(ws.getCell(5, c0), { value: d, fill: xlFill(XL.deep), font: xlFont({ size: 11, bold: true, color: { argb: XL.white } }), alignment: XL_CENTER, border: { left: xlLine('FF2F6A4E') } }); if (nC > 1) ws.mergeCells(5, c0, 5, c0 + nC - 1); });
    let r = 6, other = false; const lastCol = W;
    const edge = (col, base, end = col) => ({ ...base, left: (col - 2) % nC === 0 ? xlLine(XL.rule, 'medium') : xlLine(), right: end === lastCol ? xlLine(XL.rule, 'medium') : xlLine() });
    for (const days of weeks) {
      ws.getRow(r).height = 18; Object.assign(ws.getCell(r, 1), { fill: xlFill(XL.dateBg), border: { top: xlLine(XL.rule), bottom: xlLine() } });
      days.forEach((d, i) => { if (!d.inMonth) other = true; const c0 = 2 + i * nC; Object.assign(ws.getCell(r, c0), { value: `${d.md}(${d.dow})`, fill: xlFill(XL.dateBg), font: xlFont({ size: 11, bold: true, color: { argb: d.inMonth ? XL.deep : XL.faint } }), alignment: XL_CENTER, border: edge(c0, { top: xlLine(XL.rule), bottom: xlLine() }, c0 + nC - 1) }); if (nC > 1) ws.mergeCells(r, c0, r, c0 + nC - 1); });
      r++; ws.getRow(r).height = 13; Object.assign(ws.getCell(r, 1), { value: '코트', font: xlFont({ size: 8, color: { argb: XL.muted } }), alignment: XL_CENTER, fill: xlFill(XL.lblBg), border: { bottom: xlLine() } });
      days.forEach((d, i) => doc.courts.forEach((c, ci) => { const col = 2 + i * nC + ci; Object.assign(ws.getCell(r, col), { value: c, font: xlFont({ size: 8, color: { argb: d.inMonth ? XL.muted : XL.faint } }), alignment: XL_CENTER, border: edge(col, { bottom: xlLine() }) }); }));
      r++;
      for (const t of doc.times) {
        ws.getRow(r).height = 22; Object.assign(ws.getCell(r, 1), { value: ctTime(t), font: xlFont({ size: 9, bold: true, color: { argb: XL.deep } }), alignment: XL_CENTER, fill: xlFill(XL.lblBg), border: { bottom: xlLine() } });
        days.forEach((d, i) => doc.courts.forEach((_, ci) => { const col = 2 + i * nC + ci; const v = saved(d.ymd, t, ci); const cell = ws.getCell(r, col); if (v) { cell.value = v; cell.fill = xlFill(XL.courts[ci % 3]); } cell.font = xlFont({ bold: true, color: { argb: d.inMonth ? XL.ink : XL.faint } }); cell.alignment = XL_CENTER; cell.border = edge(col, { bottom: xlLine() }); }));
        r++;
      }
      ws.getRow(r).height = 6; r++; // 주 사이 간격
    }
    if (other) ws.getRow(r).height = 13; if (other) Object.assign(ws.getCell(r, 2), { value: '흐린 날짜는 앞뒤 달입니다', font: xlFont({ size: 8, color: { argb: XL.muted } }) });
    // 2) 목록 — 그 달의 예약만 (주말 포함), 날짜순 · 필터 · 줄무늬 · 코트 색
    const head = (row) => { row.height = 22; row.eachCell((c) => { c.fill = xlFill(XL.deep); c.font = xlFont({ bold: true, color: { argb: XL.white } }); c.alignment = XL_CENTER; }); };
    const wl = wb.addWorksheet('목록', { properties: { tabColor: { argb: XL.accent } }, views: [{ state: 'frozen', ySplit: 1, showGridLines: false }], pageSetup: { paperSize: 9, orientation: 'portrait', fitToPage: true, fitToWidth: 1, fitToHeight: 0, printTitlesRow: '1:1' } });
    wl.columns = [{ header: '날짜', key: 'd', width: 13 }, { header: '요일', key: 'w', width: 6 }, { header: '시간', key: 't', width: 11 }, { header: '코트', key: 'c', width: 8 }, { header: '예약자', key: 'n', width: 14 }]; head(wl.getRow(1));
    const lastDay = new Date(y, m, 0).getDate(); const cnt = {}; let count = 0;
    for (let dd = 1; dd <= lastDay; dd++) {
      const ymd = `${month}-${String(dd).padStart(2, '0')}`; const g = new Date(ymd + 'T00:00:00').getDay();
      for (const t of doc.times) doc.courts.forEach((c, ci) => {
        const v = saved(ymd, t, ci); if (!v) return; cnt[v] = (cnt[v] || 0) + 1; count++;
        const row = wl.addRow({ d: new Date(Date.UTC(y, m - 1, dd)), w: '일월화수목금토'[g], t: ctTime(t), c, n: v }); row.height = 19;
        row.eachCell((cell, col) => { cell.font = xlFont(col === 5 ? { bold: true } : col === 2 && (g === 0 || g === 6) ? { bold: true, color: { argb: g === 6 ? XL.sat : XL.sun } } : {}); cell.alignment = XL_CENTER; cell.border = { bottom: xlLine() }; cell.fill = xlFill(col === 4 ? XL.courts[ci % 3] : count % 2 ? XL.white : XL.zebra); });
        row.getCell(1).numFmt = 'yyyy-mm-dd';
      });
    }
    if (count) wl.autoFilter = { from: 'A1', to: 'E1' }; else { wl.mergeCells(2, 1, 2, 5); Object.assign(wl.getCell(2, 1), { value: `${m}월에는 예약이 없습니다`, font: xlFont({ color: { argb: XL.muted } }), alignment: XL_CENTER }); }
    // 3) 집계 — 이름별 예약 수 (화면 아래 집계와 같다) + 막대
    const tally = Object.entries(cnt).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'ko')); const top = tally.length ? tally[0][1] : 1;
    const wt = wb.addWorksheet('집계', { properties: { tabColor: { argb: 'FFC9D81C' } }, views: [{ state: 'frozen', ySplit: 1, showGridLines: false }] });
    wt.columns = [{ header: '이름', key: 'n', width: 14 }, { header: `${m}월 예약 수`, key: 'k', width: 12 }, { header: '비중', key: 'b', width: 34 }]; head(wt.getRow(1));
    tally.forEach(([n, k], i) => { const row = wt.addRow({ n, k, b: '█'.repeat(Math.max(1, Math.round((k / top) * 20))) + `  ${Math.round((k / count) * 100)}%` }); row.height = 19; row.eachCell((cell, col) => { cell.font = xlFont(col === 1 ? { bold: true } : col === 3 ? { size: 9, color: { argb: XL.court } } : {}); cell.alignment = col === 3 ? { vertical: 'middle' } : XL_CENTER; cell.border = { bottom: xlLine() }; cell.fill = xlFill(i % 2 ? XL.zebra : XL.white); }); });
    const tot = wt.addRow({ n: '합계', k: count, b: '' }); tot.height = 22; tot.eachCell({ includeEmpty: true }, (cell) => { cell.font = xlFont({ bold: true, color: { argb: XL.deep } }); cell.alignment = cell.col === 3 ? { vertical: 'middle' } : XL_CENTER; cell.fill = xlFill(XL.dateBg); cell.border = { top: xlLine(XL.deep, 'double') }; });
    return { wb, count };
  }
  /** 엑셀에 넣을 로고: webp 는 엑셀이 못 읽으므로 128px PNG(data URL)로 바꿔 둔다. 실패하면 로고 없이 만든다 */
  let ctLogoCache = null;
  function ctLogoPng() {
    if (!ctLogoCache) ctLogoCache = new Promise((res) => { const img = new Image(); const t = setTimeout(() => res(null), 2000); img.onload = () => { clearTimeout(t); try { const cv = document.createElement('canvas'); cv.width = cv.height = 128; cv.getContext('2d').drawImage(img, 0, 0, 128, 128); res(cv.toDataURL('image/png')); } catch { res(null); } }; img.onerror = () => { clearTimeout(t); res(null); }; img.src = 'assets/logo-mark.webp'; }).then((v) => { if (!v) ctLogoCache = null; return v; });
    return ctLogoCache;
  }
  /** 이 달 코트 예약 현황을 서식 있는 엑셀(.xlsx)로 내려받기: 현황표 · 목록 · 집계. ExcelJS 는 눌렀을 때만 CDN 에서 불러온다 (이미지 저장의 html2canvas 와 같은 방식) */
  let ctXlsxBusy = false;
  async function courtsExportXlsx() {
    const doc = C.doc; if (!doc || C.busy) return; if (ctXlsxBusy) { toast('엑셀 파일을 만드는 중입니다'); return; } ctXlsxBusy = true;
    const month = C.month; const weekend = ctHasWeekend(month); // 누른 시점의 달·문서로 고정 (스크립트 로딩 중 월을 옮기거나 자동 갱신이 돌아도 그대로)
    const btn = $('#ct-xlsx'); const label = btn ? btn.innerHTML : ''; if (btn) { btn.disabled = true; btn.textContent = '만드는 중…'; }
    try {
      await loadScript('https://cdnjs.cloudflare.com/ajax/libs/exceljs/4.4.0/exceljs.min.js', () => !!window.ExcelJS);
      const EX = window.ExcelJS; if (!EX) throw new Error('엑셀 라이브러리를 불러오지 못했습니다');
      const logo = await ctLogoPng(); const stamp = new Date().toLocaleString('ko-KR', { year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      const { wb, count } = ctBuildXlsx(EX, { doc, month, weekend, logo, stamp });
      const buf = await wb.xlsx.writeBuffer(); const blob = new Blob([buf], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
      const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = `테니스윗_코트예약_${month}.xlsx`; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 60000);
      toast(`엑셀 파일을 내려받습니다 · ${+month.slice(5)}월 예약 ${count}건`);
    } catch (e) { toast('엑셀 파일을 만들지 못했습니다: ' + (e && e.message || e), 6000); }
    finally { ctXlsxBusy = false; const b = $('#ct-xlsx') || btn; if (b) { b.disabled = false; b.innerHTML = label || '엑셀 저장'; } } // 그 사이 다시 그려졌으면 새 버튼을 복원
  }
  async function courtsSave() {
    const keys = Object.keys(C.draft); if (!keys.length || C.busy) return;
    if (!adminKey && !(await wkRequireAuth('courts'))) return; // 멤버는 비밀번호 (대진표와 같은 것)
    const changes = keys.map((k) => { const [d, t, c] = k.split('|'); return { d, t, c: +c, n: C.draft[k], p: ctSaved(d, t, +c) }; }); // p = 수정을 시작할 때 본 값 (수정 중에는 doc 이 바뀌지 않는다)
    C.busy = true; C.msg = ''; renderCourts(); let res;
    try {
      if (WK_MOCK) { const doc = courtsClean(await courtsRead()); const r = applyCourtsChanges(doc, changes); if (r.ok) wkMock.set(CT_PATH, doc); res = r.ok ? { ok: true, doc } : { ok: false, code: r.code, doc }; await new Promise((ok) => setTimeout(ok, 200)); }
      else if (adminKey) { let fail = null, result = null; const ok = await dataAdminUpdate(CT_PATH, (cur) => { const doc = courtsClean(cur); const r = applyCourtsChanges(doc, changes); if (!r.ok) { fail = { ok: false, code: r.code, doc }; return null; } result = doc; return doc; }, `코트 예약 ${changes.length}칸 수정`); res = fail || (ok && result ? { ok: true, doc: result } : { ok: false, code: 'GITHUB' }); }
      else { const url = W.index?.proxy; if (!url) res = { ok: false, code: 'NOPROXY' }; else { try { const r = await fetch(url, { method: 'POST', body: JSON.stringify({ v: 1, club: 'tennisweet', op: 'courts', auth: WK_PW_HASH, key: wkAuthKey() || '', value: changes, by: W.me || '' }), redirect: 'follow' }); res = await r.json(); } catch (e) { res = { ok: false, code: 'NETWORK' }; } } }
    } catch (e) { res = { ok: false, code: 'ERROR' }; } finally { C.busy = false; }
    if (res && res.ok) { C.doc = courtsClean(res.doc); if (!WK_MOCK) wkFresh[CT_PATH] = { v: JSON.parse(JSON.stringify(C.doc)), t: Date.now() }; C.draft = {}; C.edit = false; C.brush = null; toast(`코트 예약을 저장했습니다 (${changes.length}칸)`); renderCourts(); return; }
    const code = res && res.code; const gotDoc = !!(res && res.doc && typeof res.doc === 'object' && Array.isArray(res.doc.courts)); let clash = '', pruned = 0;
    if (gotDoc) { C.doc = courtsClean(res.doc); clash = changes.filter((ch) => C.doc.times.indexOf(ch.t) >= 0 && ch.c < C.doc.courts.length).filter((ch) => { const now = ctSaved(ch.d, ch.t, ch.c); return now !== ch.p && now !== ch.n; }).map((ch) => `${fmtDate(ch.d)} ${ctTime(ch.t)} ${C.doc.courts[ch.c] || ''} = ${ctSaved(ch.d, ch.t, ch.c) || '비어 있음'}`).join(', '); pruned = ctPruneDraft(); }
    if (code === 'AUTH') wkForgetKey();
    C.msg = code === 'STALE' ? `다른 분이 방금 같은 칸을 바꿨습니다${clash ? ` (지금 ${clash})` : ''} · 그대로 덮어쓰려면 다시 저장, 아니면 그 칸을 고치거나 취소하세요` : code === 'AUTH' ? '비밀번호 확인이 필요합니다 · 저장을 다시 누르면 비밀번호를 묻습니다' : code === 'INVALID' ? (pruned ? `표 구성이 바뀌어 ${pruned}칸을 뺐습니다 · 확인하고 다시 저장하세요` : gotDoc ? '저장할 수 없는 칸이 있습니다 (날짜는 오늘 앞뒤 400일 이내) · 확인하고 다시 저장하세요' : '저장하지 못했습니다 — 저장 서버가 옛 버전이라 코트 예약을 아직 못 받습니다 (관리자가 Apps Script 새 버전 배포 필요)') : code === 'NOPROXY' ? '저장 서버 주소가 없어 관리자만 저장할 수 있습니다' : '저장하지 못했습니다 · 잠시 뒤 다시 시도하세요';
    toast(C.msg, 6000); renderCourts();
  }
  $('#tab-courts')?.addEventListener('click', async (e) => {
    const t = e.target;
    if (t.closest('#ct-prev')) { C.month = ctShift(C.month, -1); renderCourts(); return; }
    if (t.closest('#ct-next')) { C.month = ctShift(C.month, 1); renderCourts(); return; }
    if (t.closest('#ct-today')) { C.month = ymdOf().slice(0, 7); renderCourts(); return; }
    if (t.closest('#ct-dtoday')) { ctPickDay(ymdOf()); return; }
    if (t.closest('#ct-dprev')) { ctPickDay(ctDayShift(C.day || ymdOf(), -1)); return; }
    if (t.closest('#ct-dnext')) { ctPickDay(ctDayShift(C.day || ymdOf(), 1)); return; }
    if (t.closest('#ct-edit')) { if (!wkCanWrite() || C.edit || C.busy) return; if (!adminKey && !(await wkRequireAuth('courts'))) return; await courtsRefresh(); C.edit = true; C.msg = ''; { const me = W.me ? String(playerById(W.me)?.name || '').trim().slice(0, 12) : ''; C.brush = me && ctNames().includes(me) ? me : null; } renderCourts(); return; } // 최신 내용에서 시작 · 내 이름이 있으면 미리 고름
    if (t.closest('#ct-cancel')) { if (C.busy) return; if (Object.keys(C.draft).length && !confirm('바꾼 칸을 저장하지 않고 닫을까요?')) return; C.draft = {}; C.edit = false; C.brush = null; C.msg = ''; renderCourts(); courtsRefresh(); return; }
    if (t.closest('#ct-save')) { await courtsSave(); return; }
    if (t.closest('#ct-xlsx')) { await courtsExportXlsx(); return; }
    if (t.closest('#ct-mine')) { C.mine = !C.mine; try { localStorage.setItem('tennisweet.ct.mine', C.mine ? '1' : '0'); } catch {} renderCourts(); return; }
    if (t.closest('#ct-me-change')) { W.me = ''; try { localStorage.removeItem('tennisweet.me'); } catch {} renderCourts(); renderWeeklyView(); return; }
    const br = t.closest('[data-ct-brush]'); if (br && C.edit) { const v = br.dataset.ctBrush; C.brush = C.brush === v ? null : v; renderCourts(); ctFocus(`[data-ct-brush="${v}"]`); return; }
    const cellEl = t.closest('[data-ct]'); if (cellEl && C.edit && !C.busy) { ctTapCell(cellEl.dataset.ct); return; }
    const dh = t.closest('[data-ct-day]'); if (dh) { ctPickDay(dh.dataset.ctDay); $('#ct-daycard')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); return; }
  });
  $('#tab-courts')?.addEventListener('change', (e) => { if (e.target.id === 'ct-day' && e.target.value) ctPickDay(e.target.value); if (e.target.id === 'ct-me') { W.me = e.target.value || ''; try { if (W.me) localStorage.setItem('tennisweet.me', W.me); else localStorage.removeItem('tennisweet.me'); } catch {} renderCourts(); renderWeeklyView(); } });
  $('#tab-courts')?.addEventListener('keydown', (e) => { if (e.key !== 'Enter' && e.key !== ' ') return; const cellEl = e.target.closest?.('[data-ct]'); if (cellEl) { if (C.edit && !C.busy) { e.preventDefault(); ctTapCell(cellEl.dataset.ct); } return; } const dh = e.target.closest?.('[data-ct-day]'); if (dh) { e.preventDefault(); ctPickDay(dh.dataset.ctDay); } });
  $('#tab-courts')?.addEventListener('submit', async (e) => { // 관리자: 코트 이름·시간 줄
    const f = e.target; if (f.id !== 'ct-form-settings') return; e.preventDefault(); if ((!adminKey && !WK_MOCK) || C.busy) return; const fd = new FormData(f);
    const courts = String(fd.get('courts') || '').split(/[,，]+/).map((x) => x.trim().slice(0, 8)).filter(Boolean).slice(0, 8), times = String(fd.get('times') || '').split(/[,，\s]+/).map((x) => x.trim().replace(/시$/, '')).filter(Boolean);
    if (!courts.length || !times.length) { toast('코트와 시간을 하나 이상 넣으세요'); return; } if (new Set(courts).size !== courts.length) { toast('코트 이름이 겹칩니다'); return; }
    // 예약은 코트 순번으로 저장되므로, 이름이 같은 코트는 열을 따라가게 다시 놓는다 (이름만 바꾼 경우는 같은 자리 유지)
    const mut = (cur) => { const old = courtsClean(cur); const map = courts.map((lb, j) => { const i = old.courts.indexOf(lb); return i >= 0 ? i : (courts.length === old.courts.length && courts.indexOf(old.courts[j]) < 0 ? j : -1); }); const res = {}; for (const [d, rows] of Object.entries(old.res)) { res[d] = {}; for (const [t, arr] of Object.entries(rows)) res[d][t] = map.map((i) => (i >= 0 ? arr[i] || '' : '')); } const doc = courtsClean({ ...old, courts, times, res }); doc.rev = (old.rev | 0) + 1; doc.updatedAt = new Date().toISOString(); return doc; };
    const count = (d) => Object.values(d.res).reduce((a, rows) => a + Object.values(rows).reduce((b, arr) => b + arr.filter(Boolean).length, 0), 0);
    const lost = C.doc ? count(C.doc) - count(mut(C.doc)) : 0; if (lost > 0 && !confirm(`이 설정으로 바꾸면 예약 ${lost}칸이 지워집니다. 계속할까요?`)) return;
    let next = null; C.busy = true; try { if (WK_MOCK) { next = mut(await courtsRead()); wkMock.set(CT_PATH, next); } else { const ok = await dataAdminUpdate(CT_PATH, (cur) => (next = mut(cur)), '코트 예약 표 설정'); if (!ok) next = null; } } finally { C.busy = false; }
    if (next) { C.doc = next; C.draft = {}; toast('표 설정을 저장했습니다'); renderCourts(); } else toast('표 설정을 저장하지 못했습니다');
  });
  $('#ct-modal')?.addEventListener('click', (e) => { const t = e.target; if (t.id === 'ct-modal' || t.closest('#ct-close')) { ctCloseCell(); return; } if (t.closest('#ct-clear')) { if (C.sel) ctSetDraft(C.sel, ''); return; } const nb = t.closest('[data-ct-name]'); if (nb && C.sel) ctSetDraft(C.sel, nb.dataset.ctName); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && C.sel) ctCloseCell(); });
  setInterval(() => { const tab = $('#tab-courts'); if (document.hidden || !tab?.classList.contains('active') || C.edit || C.busy || C.sel) return; if (tab.querySelector('.ct-settings')?.open || (tab.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName))) return; courtsRefresh(); }, 60000); // 보고 있을 때만 1분마다 갱신 (입력 중·설정을 펼친 동안은 건드리지 않는다)
  // ================= 관리자: 기록 모아보기 (정기 모임 세션 파일 + 지난 대회 아카이브 → 모임별·개인별 집계) =================
  const R = { recs: null, sel: null, busy: false }; const REC_MAX_SESSIONS = 12; // 기록에 넣는 정기 모임 수 (오늘 이전 최근 12회)
  /** 한 경기의 양쪽 선수 id 배열 (대회 아카이브는 unit → playerIds, 팀전은 aPlayers/bPlayers) */
  const recSide = (m, side, units) => (m[side + 'Players'] ? m[side + 'Players'].filter(Boolean) : (m[side + 'Ids'] || (m[side + 'Id'] ? [m[side + 'Id']] : [])).flatMap((u) => units?.[u]?.playerIds || [String(u).replace(/^p:/, '')]));
  /** 세션·아카이브 문서 → 공통 기록 {src,id,date,name,people:{id:{n,g,guest}},matches:[{slot,court,A,B,done,type,score,win}]} */
  function recFromDoc(src, id, doc) {
    const people = {}; const ses = src === 'weekly' || !!doc.attendance; // 세션 파일(정기 모임·멤버가 만든 대회) vs 옛 대회 보관본
    if (ses) for (const [pid, a] of Object.entries(doc.attendance || {})) people[pid] = { n: a.n, g: a.g === 'F' ? 'F' : 'M', guest: !!a.guest };
    else for (const p of doc.players || []) people[p.id] = { n: p.name, g: p.gender === 'F' ? 'F' : 'M', guest: false };
    const units = {}; for (const u of doc.units || []) units[u.id] = u;
    const nameOf = (pid) => people[pid]?.n || playerById(pid)?.name || pid; const gOf2 = (pid) => people[pid]?.g || (playerById(pid)?.gender === 'F' ? 'F' : 'M');
    const ms = (doc.schedule?.matches || []).map((m) => {
      const A = recSide(m, 'a', units), B = recSide(m, 'b', units); for (const pid of [...A, ...B]) if (!people[pid]) people[pid] = { n: nameOf(pid), g: gOf2(pid), guest: /^g:/.test(pid) };
      let type = 'ETC'; if (A.length === 2 && B.length === 2) { const ta = [gOf2(A[0]), gOf2(A[1])].sort().join(''), tb = [gOf2(B[0]), gOf2(B[1])].sort().join(''); type = ta === tb ? ta : 'MIX'; }
      let done = false, score = '', win = null; // win: 'a'|'b'|null (점수 있는 대회 경기만)
      if (ses) { done = !!doc.done?.[m.id]; const rs = doc.results?.[m.id]; if (rs) { done = true; score = `${rs.a}:${rs.b}`; win = rs.a > rs.b ? 'a' : rs.b > rs.a ? 'b' : null; } }
      else { const sets = Array.isArray(doc.results?.[m.id]) ? doc.results[m.id].filter((x) => x && x.a !== '' && x.b !== '' && x.a != null && x.b != null) : []; if (sets.length) { done = true; score = sets.map((x) => `${x.a}:${x.b}`).join(' '); let wa = 0, wb = 0; for (const x of sets) { if (+x.a > +x.b) wa++; else if (+x.b > +x.a) wb++; } win = wa > wb ? 'a' : wb > wa ? 'b' : null; } }
      return { id: m.id, slot: m.slot | 0, court: m.court | 0, A, B, done, type, score, win };
    });
    return { src, id, date: doc.date || id, name: src === 'weekly' ? `${fmtDate(doc.date || id)} 정기 모임` : (doc.tour?.name || doc.name || id), people, matches: ms, settings: doc.settings || {} };
  }
  async function recLoadAll() {
    const out = []; const ids = [...new Set([...(W.index?.past || []), ...wkSessions().map((x) => x.id)])].filter((id) => !TOUR_ID_RE.test(id) && id.slice(0, 10) < ymdOf()).sort().slice(-REC_MAX_SESSIONS); // 오늘 이전(끝난) 정기 모임 최근 12회만 — 오늘 모임은 아직 진행 중이라 제외. 끝난 모임은 보통 목록에서 빠져 past 에 있다
    { const tds = []; for (const t of (W.index?.tours || []).filter((x) => x.date < ymdOf())) { let d = W.id === t.id && W.doc ? W.doc : W.cache[t.id]; if (!d) { d = await dataRead(`weekly/sessions/${t.id}.json`); if (d) { try { d = assertWeekly(d); } catch { d = null; } } if (d) W.cache[t.id] = d; } if (d?.schedule?.matches?.length) tds.push(d); } for (const d of tourPlayedOnly(tds)) out.push(recFromDoc('tour', d.id, d)); } // 멤버가 만든 대회 (세션 파일) — 같은 날짜에 여럿이면 실제로 치른 것만
    for (const id of ids) { let d = W.id === id && W.doc ? W.doc : W.cache[id]; if (!d) { d = await dataRead(`weekly/sessions/${id}.json`); if (d) { try { d = assertWeekly(d); } catch { d = null; } } if (d) W.cache[id] = d; } if (d?.schedule?.matches?.length) out.push(recFromDoc('weekly', id, d)); }
    const aidx = T.index || (await archRead('archive/index.json')); for (const e of (aidx?.events || [])) { if (!e?.id || !/^[A-Za-z0-9_-]{1,40}$/.test(e.id)) continue; const d = await archRead(`archive/${e.id}.json`); if (d?.schedule?.matches?.length) out.push(recFromDoc('tour', e.id, d)); }
    return out.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0)); // 최근 순
  }
  /** 집계 옵션에 맞는 기록만: 기간·출처·완료/점수 있는 경기만 */
  function recFilter(recs, o) {
    const from = o.range === 'year' ? `${new Date().getFullYear()}-01-01` : o.range === '90' ? ymdOf(new Date(Date.now() - 90 * 86400000)) : '';
    return recs.filter((r) => (r.src === 'weekly' ? o.weekly : o.tour) && r.date >= from).map((r) => ({ ...r, matches: o.doneOnly ? r.matches.filter((m) => m.done) : r.matches }));
  }
  /** 개인별 집계 (게스트는 이름으로 합침) */
  function recAggregate(recs) {
    const P = {}; const isGuest = (r, pid) => !!r.people[pid]?.guest || /^g:/.test(pid); // 게스트는 기록에 넣지 않는다 (회원의 경기 수에는 게스트와 뛴 경기도 포함)
    const get = (r, pid) => (P[pid] ??= { key: pid, id: pid, name: playerById(pid)?.name || r.people[pid]?.n || pid, g: r.people[pid]?.g || 'M', att: 0, tours: 0, games: 0, done: 0, t: { FF: 0, FM: 0, MM: 0, MIX: 0, ETC: 0 }, w: 0, l: 0, partners: {}, opps: {}, last: '', list: [] });
    for (const r of recs) {
      for (const pid of Object.keys(r.people)) { if (isGuest(r, pid)) continue; const p = get(r, pid); if (r.src === 'weekly') p.att++; else p.tours++; if (r.date > p.last) p.last = r.date; }
      for (const m of r.matches) for (const side of ['A', 'B']) { const mine = m[side], other = m[side === 'A' ? 'B' : 'A']; for (const pid of mine) { if (isGuest(r, pid)) continue; const p = get(r, pid); p.games++; if (m.done) p.done++; p.t[m.type]++; if (m.win) { if (m.win === (side === 'A' ? 'a' : 'b')) p.w++; else p.l++; } for (const q of mine) if (q !== pid && !isGuest(r, q)) p.partners[q] = (p.partners[q] || 0) + 1; for (const q of other) if (!isGuest(r, q)) p.opps[q] = (p.opps[q] || 0) + 1; p.list.push({ r, m, side }); } }
    }
    return P;
  }
  const recTypeLabel = { FF: '여복', FM: '혼복', MM: '남복', MIX: '잡복', ETC: '기타' };
  function recTopHtml(map, P, n = 3) { return Object.entries(map).sort((a, b) => b[1] - a[1] || (P[a[0]]?.name || '').localeCompare(P[b[0]]?.name || '', 'ko')).slice(0, n).map(([k, c]) => `<span class="pname ${P[k]?.g === 'F' ? 'f' : 'm'}">${esc(P[k]?.name || k)}</span><small>${c}</small>`).join(' · ') || '<span class="sub">—</span>'; }
  function recOptions() { return { range: $('#wkr-range')?.value || 'all', weekly: $('#wkr-weekly')?.checked !== false, tour: $('#wkr-tour')?.checked !== false, doneOnly: !!$('#wkr-done')?.checked }; }
  function renderRecords() {
    const box = $('#wkr-view'); if (!box) return; if (!R.recs) { box.innerHTML = ''; return; }
    const recs = recFilter(R.recs, recOptions()); const P = recAggregate(recs);
    const people = Object.values(P).sort((a, b) => b.games - a.games || b.att - a.att || a.name.localeCompare(b.name, 'ko'));
    const totG = recs.reduce((a, r) => a + r.matches.length, 0), totD = recs.reduce((a, r) => a + r.matches.filter((m) => m.done).length, 0);
    const nm = (p) => `<b class="pname ${p.g === 'F' ? 'f' : 'm'}">${esc(p.name)}</b>`;
    let html = `<p class="sub">정기 모임 ${recs.filter((r) => r.src === 'weekly').length}회(오늘 이전 최근 ${REC_MAX_SESSIONS}회까지) · 대회 ${recs.filter((r) => r.src === 'tour').length}회 · 경기 ${totG} (완료·점수 ${totD}) · 회원 ${people.length}명 (게스트 제외)</p>`;
    if (!recs.length) { box.innerHTML = html + '<p class="hint">조건에 맞는 기록이 없습니다.</p>'; return; }
    html += `<h4>모임별</h4><div class="table-wrap"><table class="stand summary wkr"><thead><tr><th>날짜</th><th>모임</th><th class="num">참석</th><th class="num">경기</th><th class="num">완료</th><th class="num">혼복</th><th class="num">남복</th><th class="num">여복</th><th class="num">잡복</th></tr></thead><tbody>${recs.map((r) => { const t = { FF: 0, FM: 0, MM: 0, MIX: 0, ETC: 0 }; r.matches.forEach((m) => t[m.type]++); return `<tr><td>${esc(fmtDate(r.date))}</td><td>${r.src === 'tour' ? '🏆 ' : ''}${esc(r.name)}</td><td class="num">${Object.keys(r.people).length}</td><td class="num">${r.matches.length}</td><td class="num">${r.matches.filter((m) => m.done).length}</td><td class="num">${t.FM}</td><td class="num">${t.MM}</td><td class="num">${t.FF}</td><td class="num">${t.MIX}</td></tr>`; }).join('')}</tbody></table></div>`;
    const hasTour = recs.some((r) => r.src === 'tour'); const hasWL = people.some((p) => p.w || p.l); // 점수가 있는 경기(정기 모임·대회)가 있으면 승-패 열
    html += `<h4>개인별 <span class="sub">이름을 누르면 상세</span></h4><div class="table-wrap"><table class="stand summary wkr"><thead><tr><th>이름</th><th class="num">참석</th>${hasTour ? '<th class="num">대회</th>' : ''}<th class="num">경기</th><th class="num">완료</th><th class="num">혼복</th><th class="num">남복</th><th class="num">여복</th><th class="num">잡복</th>${hasWL ? '<th class="num">승-패</th>' : ''}<th>자주 짝</th><th>자주 상대</th></tr></thead><tbody>${people.map((p) => `<tr class="rec-row ${R.sel === p.key ? 'sel' : ''}" data-rec="${esc(p.key)}"><td>${nm(p)}</td><td class="num">${p.att}</td>${hasTour ? `<td class="num">${p.tours}</td>` : ''}<td class="num"><b>${p.games}</b></td><td class="num">${p.done}</td><td class="num">${p.t.FM}</td><td class="num">${p.t.MM}</td><td class="num">${p.t.FF}</td><td class="num">${p.t.MIX}</td>${hasWL ? `<td class="num">${p.w || p.l ? `${p.w}-${p.l}` : '—'}</td>` : ''}<td class="wkr-pairs">${recTopHtml(p.partners, P)}</td><td class="wkr-pairs">${recTopHtml(p.opps, P)}</td></tr>`).join('')}</tbody></table></div>`;
    const sel = R.sel && P[R.sel];
    if (sel) {
      const rows = [...sel.list].sort((x, y) => (x.r.date < y.r.date ? 1 : x.r.date > y.r.date ? -1 : x.r.id < y.r.id ? -1 : x.r.id > y.r.id ? 1 : x.m.slot - y.m.slot || x.m.court - y.m.court));
      const who = (r, ids) => ids.map((pid) => { const q = P[pid], a = r.people[pid]; const guest = !q; return `<span class="${guest ? 'gname' : 'pname'} ${(q?.g || a?.g) === 'F' ? 'f' : 'm'}">${guest ? '<span class="gmark">G</span>' : ''}${esc(q?.name || a?.n || pid)}</span>`; }).join(' · ');
      html += `<div class="wkr-detail"><h4>${nm(sel)} <span class="sub">경기 ${sel.games} · 완료 ${sel.done}${sel.w || sel.l ? ` · ${sel.w}승 ${sel.l}패` : ''} · 마지막 ${esc(fmtDate(sel.last))}</span> <button type="button" class="small" id="wkr-close">닫기</button></h4>
        <div class="row wkr-lists"><div><b>짝</b> ${recTopHtml(sel.partners, P, 99)}</div><div><b>상대</b> ${recTopHtml(sel.opps, P, 99)}</div></div>
        <div class="table-wrap"><table class="stand summary wkr"><thead><tr><th>날짜</th><th>시간</th><th class="num">코트</th><th>종류</th><th>파트너</th><th>상대</th><th>결과</th></tr></thead><tbody>${rows.map(({ r, m, side }) => { const mine = m[side].filter((x) => x !== sel.key), other = m[side === 'A' ? 'B' : 'A']; const st = r.settings; const t0 = st.startTime ? slotStartMin({ startTime: st.startTime, matchMinutes: st.matchMinutes || 30, breakMinutes: st.breakMinutes || 0 }, m.slot) : null; const res = m.win ? (m.win === (side === 'A' ? 'a' : 'b') ? '승' : '패') + ` ${esc(m.score)}` : m.score ? esc(m.score) : m.done ? '✓ 완료' : '—'; return `<tr><td>${esc(fmtDate(r.date))}${r.src === 'tour' ? ` 🏆 <small>${esc(r.name)}</small>` : ''}</td><td>${t0 == null ? '' : hhmm(t0)}</td><td class="num">${m.court ? esc(wkCourtLabel(st.startTime ? { ...st, matchMinutes: st.matchMinutes || 30, breakMinutes: st.breakMinutes || 0 } : st, m.court, m.slot)) : ''}</td><td>${recTypeLabel[m.type]}</td><td>${who(r, mine)}</td><td>${who(r, other)}</td><td>${res}</td></tr>`; }).join('')}</tbody></table></div></div>`;
    }
    box.innerHTML = html; const csv = $('#wkr-csv'); if (csv) csv.hidden = !people.length;
  }
  function recCsv() {
    const recs = recFilter(R.recs || [], recOptions()); const P = recAggregate(recs); const people = Object.values(P).sort((a, b) => b.games - a.games || a.name.localeCompare(b.name, 'ko'));
    const top = (map) => Object.entries(map).sort((a, b) => b[1] - a[1]).map(([k, c]) => `${P[k]?.name || k} ${c}`).join(' / ');
    const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [['이름', '참석', '대회', '경기', '완료', '혼복', '남복', '여복', '잡복', '승', '패', '마지막', '짝', '상대'].map(q).join(',')];
    for (const p of people) lines.push([p.name, p.att, p.tours, p.games, p.done, p.t.FM, p.t.MM, p.t.FF, p.t.MIX, p.w, p.l, p.last, top(p.partners), top(p.opps)].map(q).join(','));
    const blob = new Blob(['\ufeff' + lines.join('\n')], { type: 'text/csv;charset=utf-8' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `tennisweet-records-${ymdOf()}.csv`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  $('#wkr-load')?.addEventListener('click', async () => { if (R.busy) return; R.busy = true; const st = $('#wkr-status'); const b = $('#wkr-load'); b.disabled = true; if (st) st.textContent = '불러오는 중…'; try { R.recs = await recLoadAll(); if (st) st.textContent = `${R.recs.length}건 · ${new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' })}`; renderRecords(); } catch (e) { if (st) st.textContent = '불러오지 못했습니다: ' + e.message; } finally { R.busy = false; b.disabled = false; } });
  $$('#wkr-range, #wkr-weekly, #wkr-tour, #wkr-done').forEach((el) => el.addEventListener('change', renderRecords));
  $('#wkr-csv')?.addEventListener('click', recCsv);
  $('#wkr-view')?.addEventListener('click', (e) => { const t = e.target; if (t.closest('#wkr-close')) { R.sel = null; renderRecords(); return; } const row = t.closest('[data-rec]'); if (row) { R.sel = R.sel === row.dataset.rec ? null : row.dataset.rec; renderRecords(); if (R.sel) $('.wkr-detail')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); } });
  async function wkScheduleClick(t) {
    if (t.closest('#wk-gen')) { await wkGenerate('full'); return; }
    if (t.closest('#wk-regen-left')) { await wkGenerate('left'); return; }
    if (t.closest('#wk-reshuffle')) { await wkGenerate('reshuffle'); return; }
    if (t.closest('#wk-types-toggle')) { W.typesOpen = !(W.typesOpen ?? !!(W.doc && wkTypesOf(W.doc))); renderWeeklyView(); return; }
    { const b = t.closest('[data-wk-type]'); if (b && W.doc) { const ty = wkTypesOf(W.doc); const on = WK_TYPES.map(([c]) => c).filter((c) => !ty || ty[c]); const c = b.dataset.wkType; const next = on.includes(c) ? on.filter((x) => x !== c) : WK_TYPES.map(([k]) => k).filter((k) => k === c || on.includes(k)); if (!next.length) { toast('경기 종류를 하나 이상 남겨 주세요'); return; } if (W.typesOpen == null) W.typesOpen = true; wkTypesSave(W.doc, next); renderWeeklyView(); return; } }
    const fb = t.closest('[data-wk-filter]'); if (fb) { W.filter = fb.dataset.wkFilter; renderWeeklyView(); return; }
    if (t.closest('#wk-adjust')) { if (W.adjust) { W.adjust = false; W.pick = null; renderWeeklyView(); return; } if (!W.doc || !wkEditOpen(W.doc) || !wkCanWrite()) return; if (!(await wkRequireAuth())) return; W.adjust = true; W.pick = null; renderWeeklyView(); return; } // 비밀번호 한 번 → 여러 조를 고친 뒤 '조정 완료'
    if (t.closest('[data-wk-pick-close]')) { W.pick = null; renderWeeklyView(); return; }
    const pb = t.closest('[data-wk-pick]'); if (pb) { const [mid, side, idx] = pb.dataset.wkPick.split('|'); W.pick = W.pick && W.pick.mid === mid && W.pick.side === side && +W.pick.idx === +idx ? null : { mid, side, idx: +idx }; renderWeeklyView(); if (W.pick) $('.wk-picker')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); return; }
    const sw = t.closest('[data-wk-swap]'); if (sw && W.pick && W.doc && wkEditOpen(W.doc) && wkCanWrite()) { await wkSwap(sw.dataset.wkSwap); return; }
    const sb = t.closest('[data-wk-score]'); if (sb) { const mid = sb.dataset.wkScore; W.score = W.score === mid ? null : mid; renderWeeklyView(); if (W.score) { const inp = $('.wk-score-ed .sc-a'); inp?.focus(); inp?.select(); } return; }
    if (t.closest('[data-wk-score-close]')) { W.score = null; renderWeeklyView(); return; }
    const sv = t.closest('[data-wk-score-save]'); if (sv) { await wkSaveScore(sv.dataset.wkScoreSave); return; }
    const sc = t.closest('[data-wk-score-clear]'); if (sc) { W.score = null; await wkSend({ op: 'set', path: 'results.' + sc.dataset.wkScoreClear, value: null }); return; }
    if (t.closest('.wk-score-ed')) return; // 입력칸 클릭은 완료 토글이 아니다
    const card = t.closest('[data-wk-done]'); if (card && W.adjust) return; // 조정 중에는 카드를 탭해도 완료 표시로 바뀌지 않게
    if (card && W.doc && wkDoneOpen(W.doc) && wkCanWrite()) { const mid = card.dataset.wkDone; const done = !!W.doc.done[mid]; await wkSend({ op: 'set', path: 'done.' + mid, value: done ? null : true }); } // 다시 누르면 완료 취소
  }
  /** 점수 저장: 카드의 입력칸(A:B 게임 수, 0~6) → results.<mid>. 둘 다 비었으면 점수 삭제. 저장하면 완료로도 표시된다 */
  async function wkSaveScore(mid) {
    const ed = $(`[data-wk-score-ed="${CSS.escape(mid)}"]`); if (!ed || !W.doc) return;
    const a = ed.querySelector('.sc-a').value.trim(), b = ed.querySelector('.sc-b').value.trim();
    if (!a && !b) { W.score = null; if (W.doc.results?.[mid]) await wkSend({ op: 'set', path: 'results.' + mid, value: null }); else renderWeeklyView(); return; }
    const na = parseInt(a, 10), nb = parseInt(b, 10); if (!Number.isInteger(na) || !Number.isInteger(nb) || na < 0 || nb < 0 || na > WK_SCORE_MAX || nb > WK_SCORE_MAX) { toast(`점수는 0~${WK_SCORE_MAX} 사이의 게임 수 두 개를 넣으세요`); return; }
    W.score = null; await wkSend({ op: 'set', path: 'results.' + mid, value: { a: na, b: nb } });
  }
  /** 조 조정: 고른 자리(W.pick)의 사람을 pid 로 바꾼다. pid 가 같은 시간대 다른 코트에 있으면 맞교환, 쉬는 사람이면 교체 */
  async function wkSwap(pid) {
    const doc = W.doc, pk = W.pick; if (!doc?.schedule || !pk) return;
    if (W.failed.some((op) => op.session === doc.id)) { W.pick = null; renderWeeklyView(); toast('저장하지 못한 변경이 있습니다 · 먼저 "다시 시도"로 보낸 뒤 조를 조정하세요'); return; }
    const ms = doc.schedule.matches; const m = ms.find((x) => x.id === pk.mid); if (!m) return;
    const cur = m[pk.side + 'Ids'][pk.idx]; const nid = 'p:' + pid; if (cur === nid) { W.pick = null; renderWeeklyView(); return; }
    const copy = (x) => ({ id: x.id, aIds: x.aIds.slice(), bIds: x.bIds.slice() });
    const e1 = copy(m); const value = [e1]; const prev = { [m.id]: [m.aIds.slice(), m.bIds.slice()] };
    const here = [...m.aIds, ...m.bIds].includes(nid); const other = here ? null : ms.find((x) => x.slot === m.slot && x.id !== m.id && [...x.aIds, ...x.bIds].includes(nid));
    e1[pk.side + 'Ids'][pk.idx] = nid; // 쉬는 사람이면 그대로 교체(빠진 사람은 이 시간대 휴식)
    if (here) { for (const side of ['a', 'b']) e1[side + 'Ids'] = e1[side + 'Ids'].map((x, i) => (x === nid && !(side === pk.side && i === pk.idx) ? cur : x)); } // 같은 코트: 두 자리를 맞바꿔 조 구성 변경
    else if (other) { const e2 = copy(other); for (const side of ['a', 'b']) { const i = e2[side + 'Ids'].indexOf(nid); if (i >= 0) e2[side + 'Ids'][i] = cur; } value.push(e2); prev[other.id] = [other.aIds.slice(), other.bIds.slice()]; }
    if (!here && !other) { // 교체(쉬는 사람 투입)는 경기 수가 옮겨간다: 누군가 새로 최다보다 2경기 이상 적어지면 확인
      const s = wkSettings(doc); const n = maxSlots(s); const gc = {}; for (const x of ms) for (const id of [...x.aIds, ...x.bIds]) gc[id] = (gc[id] || 0) + 1; const after = { ...gc, [cur]: (gc[cur] || 0) - 1, [nid]: (gc[nid] || 0) + 1 };
      const avail = (id) => { const a = doc.attendance[id.slice(2)]; let c = 0; for (let i = 0; i < n; i++) { const t0 = slotStartMin(s, i); if (a && toMin(a.from) <= t0 && toMin(a.until) >= t0 + s.matchMinutes) c++; } return c; };
      const ids = wkAttendees(doc).map((p) => 'p:' + p.id); const gap = (g) => { const mx = Math.max(0, ...ids.map((id) => g[id] || 0)); return ids.filter((id) => (g[id] || 0) <= mx - 2 && (g[id] || 0) < avail(id)); };
      const was = gap(gc); const nw = gap(after).filter((id) => !was.includes(id));
      if (nw.length && !confirm(`이 조정으로 ${nw.map((id) => `${wkName(doc, id.slice(2))} ${after[id] || 0}경기`).join(', ')} — 최다보다 2경기 이상 적어집니다.\n계속할까요?`)) { W.pick = null; renderWeeklyView(); return; }
    }
    W.pick = null; // 조정 모드는 '조정 완료'를 누를 때까지 유지
    const keep = wkClosed(doc) && wkFixOpen(doc); const seenOf = (d, id) => JSON.stringify([d.results?.[id] || null, !!d.done?.[id]]); /* 조 최종 수정: 점수 유지 표시(keep) + 내가 본 점수·완료(seen, 그사이 바뀌었으면 자동 재전송하지 않는다) */
    await wkSend(keep ? { op: 'edit', base: doc.rev, value, prev, keep: true, seen: Object.fromEntries(value.map((e) => [e.id, seenOf(doc, e.id)])) } : { op: 'edit', base: doc.rev, value, prev });
  }
  /** 관리자: 모임 삭제 (목록에서 빼고 세션 파일도 지움) */
  async function wkDeleteSession(id) {
    if (!SESSION_RE.test(id)) return;
    const d = W.id === id ? W.doc : (W.cache[id] || null); const n = d ? Object.keys(d.attendance || {}).length : null;
    if (!confirm(`${fmtDate(id)} 모임을 목록에서 뺄까요?${n ? `\n참석 ${n}명의 체크·대진·완료 기록은 저장소 파일에 그대로 남습니다. 같은 날짜를 다시 만들면 새로 비웁니다.` : ''}`)) return;
    const day = id.slice(0, 10), today = ymdOf(); const played = (st) => { if (day < today) return true; if (day > today) return false; if (!st) return true; const now = new Date(); return now.getHours() * 60 + now.getMinutes() >= toMin(st); }; // 이미 한 모임만 과거 대진으로 남긴다 (오늘이라도 시작 전이면 취소). 시작 시각은 목록 항목에서 읽는다 (화면에 안 불러온 모임도 같게)
    const ok = await dataAdminUpdate('weekly/index.json', (cur) => { const idx = cur && typeof cur === 'object' ? cur : { v: 1, sessions: [] }; const ent = (idx.sessions || []).find((x) => x.id === id); idx.sessions = (idx.sessions || []).filter((x) => x.id !== id); if (played(ent?.startTime || (d ? wkSettings(d).startTime : ''))) idx.past = [...new Set([...(idx.past || []), id])].sort().slice(-WK_HIST_MAX * 3); idx.updatedAt = new Date().toISOString(); return idx; }, `정기 모임 ${id} 목록에서 제외`);
    if (!ok) return; // 세션 파일(기록)은 지우지 않는다 — 목록에서만 빠진다. 이미 한 모임이면 past 에 남겨 다음 대진이 과거 대진으로 참조한다 (아직 안 한 모임을 빼는 건 취소라 남기지 않음)
    delete wkFresh[`weekly/sessions/${id}.json`]; await wkProxyRefresh(id);
    delete W.cache[id]; if (W.id === id) { W.id = null; W.doc = null; W.srvRev = -1; } toast(`${fmtDate(id)} 모임을 목록에서 뺐습니다 (기록은 남음)`); await weeklyRefresh();
  }
  /** 관리자 토큰으로 정기 모임 파일 삭제 (main·gh-pages, 없으면 무시) */
  async function dataAdminDelete(path, msg) {
    if (WK_MOCK) { wkMock.set(path, null); return true; }
    const tok = await loadToken(); if (!tok) return false; let ok = true;
    for (const br of GH.branches) {
      try {
        const url = `https://api.github.com/repos/${GH.owner}/${GH.repo}/contents/${WK_PATH(path)}`;
        const cur = await fetch(`${url}?ref=${br}&_=${Date.now()}`, { headers: ghHeaders(tok), cache: 'no-store' }); if (cur.status === 404) continue; if (!cur.ok) { ok = false; continue; }
        const { sha } = await cur.json();
        const res = await fetch(url, { method: 'DELETE', headers: { ...ghHeaders(tok), 'Content-Type': 'application/json' }, body: JSON.stringify({ message: msg, sha, branch: br }) }); if (!res.ok && br === 'main') ok = false;
      } catch { ok = false; }
    }
    if (!ok) toast('파일 삭제는 실패했지만 목록에서는 뺐습니다'); return ok;
  }
  // ---- 관리자: 날짜 만들기 · 프록시 주소 ----
  $('#wk-form-session')?.addEventListener('submit', async (e) => {
    e.preventDefault(); const f = e.target; const fd = new FormData(f); const date = String(fd.get('date') || ''); if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return;
    const st = wkSettingsFromForm(fd); if (!st) return;
    const id = date; const btn = f.querySelector('button[type=submit]'); const label = btn.innerHTML; btn.disabled = true; btn.textContent = '만드는 중… (5초 정도)';
    try {
      // 같은 날짜 파일이 이미 있으면(목록에 있든, 목록에서 뺐든) 새 설정으로 다시 만들지 묻는다 — 확인하면 참석·대진·완료·점수를 비우고 rev 만 이어 간다 (멤버 폰의 rev 가 뒤로 가지 않도록)
      let existing = null; try { existing = W.id === id && W.doc ? W.doc : (W.cache[id] || await dataRead(`weekly/sessions/${id}.json`)); } catch {}
      const inList = wkSessions().some((x) => x.id === id);
      if (existing || inList) { const n = existing ? Object.keys(existing.attendance || {}).length : 0; const has = !!existing?.schedule?.matches?.length; if (!confirm(`${fmtDate(date)} 모임이 이미 있습니다${existing ? ` (참석 ${n}명${has ? ' · 대진 있음' : ''}${existing.settings ? ` · ${existing.settings.startTime}~${existing.settings.endTime} ${wkCourtsLabel(wkSettings(existing))}` : ''})` : ''}.\n새 설정으로 다시 만들까요? 기존 참석·대진·완료·점수는 지워집니다 (저장소 이력에만 남음).`)) return; }
      const [ok1, ok2] = await Promise.all([ // 세션 파일과 목록을 동시에 (각각 원본·사본 동시 커밋)
        dataAdminUpdate(`weekly/sessions/${id}.json`, (cur) => ({ v: 1, id, date, status: 'open', rev: ((cur && cur.rev) | 0) + 1, settings: st, attendance: {}, schedule: null, done: {}, results: {}, createdAt: new Date().toISOString() }), `정기 모임 ${date} ${existing || inList ? '다시 ' : ''}생성`),
        dataAdminUpdate('weekly/index.json', (cur) => { const idx = cur && typeof cur === 'object' ? cur : { v: 1, sessions: [] }; idx.v = 1; idx.sessions = (idx.sessions || []).filter((x) => x.id !== id); idx.sessions.push({ id, date, courts: st.courts, matchMinutes: st.matchMinutes, startTime: st.startTime, endTime: st.endTime, courtsLabel: wkCourtsLabel(st) }); idx.sessions.sort((a, b) => (a.date < b.date ? 1 : -1)); idx.updatedAt = new Date().toISOString(); return idx; }, `정기 모임 ${date} 목록 추가`),
      ]);
      if (ok1 && ok2) { toast(`${fmtDate(date)} 모임을 ${existing || inList ? '새 설정으로 다시 ' : ''}만들었습니다 · 아래 목록에 추가됨`, 5000); delete W.cache[id]; W.id = id; W.doc = null; W.srvRev = -1; W.adjust = null; W.pick = null; W.score = null; W.cnEdit = false; if (adminKey || WK_MOCK) await wkSaveLevels({ quiet: true }); await weeklyRefresh(); await wkProxyRefresh(id); $('#wk-admin-list')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
    } finally { btn.disabled = false; btn.innerHTML = label; }
  });
  /** 레벨 산출: NTRP(관리자 키로 복호화된 값), 여성은 −0.5 보정. 누구나 대진을 만들 수 있으려면 이 값이 공개 파일(index.json)에 있어야 한다 — 화면에는 표시하지 않는다 */
  const WK_GUEST_NTRP = 3.5; // 레벨을 모르는 참석자(게스트·구력 모름)는 3.5 로 간주 (여성은 −0.5 → 3.0)
  const wkLevelOf = (p) => { const v = W.index?.levels?.[p.id]; if (Number.isFinite(v)) return v; const raw = Number.isFinite(p.lv) ? p.lv : WK_GUEST_NTRP; return raw - (p.gender === 'F' ? 0.5 : 0); }; // 회원: 레벨 갱신값(이미 여성 −0.5) · 게스트: 입력한 구력을 환산한 값(lv, 없으면 3.5) 에서 여성 −0.5
  function wkLevelsFromPlayers() {
    const out = {};
    for (const p of state.players) { const v = parseFloat(ntrp.get(p.id)); if (!Number.isFinite(v) || v <= 0) continue; out[p.id] = Math.round((v - (p.gender === 'F' ? 0.5 : 0)) * 100) / 100; }
    return out;
  }
  async function wkSaveLevels({ quiet = false } = {}) {
    if (!adminKey && !WK_MOCK) { if (!quiet) toast('관리자 로그인 상태에서만 갱신할 수 있습니다'); return false; }
    const levels = wkLevelsFromPlayers(); const n = Object.keys(levels).length;
    if (!n) { if (!quiet) toast('NTRP 가 입력된 선수가 없습니다'); return false; }
    const ok = await dataAdminUpdate('weekly/index.json', (cur) => { const idx = cur && typeof cur === 'object' ? cur : { v: 1, sessions: [] }; idx.levels = levels; idx.levelsAt = new Date().toISOString(); idx.updatedAt = idx.levelsAt; return idx; }, `정기 모임 레벨 갱신 (${n}명)`);
    if (ok) { if (!quiet) toast(`레벨을 갱신했습니다 · ${n}명`); await weeklyRefresh(); }
    return ok;
  }
  $('#wk-levels')?.addEventListener('click', () => wkSaveLevels());
  $('#wk-form-proxy')?.addEventListener('submit', async (e) => {
    e.preventDefault(); const url = String(new FormData(e.target).get('proxy') || '').trim();
    if (!url && W.index?.proxy) { if (!confirm('저장 서버 주소를 지우면 멤버 폰에서 참석·대진표 저장이 막히고 보기 전용이 됩니다.\n정말 지울까요?')) { const pi = e.target.querySelector('[name=proxy]'); if (pi) pi.value = W.index.proxy; return; } }
    if (url && !PROXY_RE.test(url)) { alert('Apps Script 웹앱 주소 형식이 아닙니다 (https://script.google.com/macros/s/…/exec).'); return; }
    const st = $('#wk-proxy-status'); if (st) st.textContent = '저장 중…';
    if (await dataAdminUpdate('weekly/index.json', (cur) => { const idx = cur && typeof cur === 'object' ? cur : { v: 1, sessions: [] }; idx.proxy = url; idx.updatedAt = new Date().toISOString(); return idx; }, '정기 모임 저장 서버 주소 설정')) { toast(url ? '저장 서버 주소를 저장했습니다' : '저장 서버 주소를 지웠습니다'); if (st) st.textContent = (url ? '✓ 저장됨 ' : '✓ 지움 ') + new Date().toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' }); await weeklyRefresh(); } else if (st) st.textContent = '저장 실패';
  });
  $('#wk-ping')?.addEventListener('click', async () => {
    const url = String($('#wk-form-proxy [name=proxy]')?.value || '').trim(); if (WK_MOCK) { toast('로컬 모의 저장소에서는 확인할 수 없습니다'); return; } if (!PROXY_RE.test(url)) { toast('주소를 먼저 입력하세요'); return; }
    const st = $('#wk-proxy-status'); if (st) st.textContent = '확인 중…';
    try { const r = await fetch(url, { method: 'POST', body: JSON.stringify({ v: 1, club: 'tennisweet', session: '2000-01-01', op: 'ping' }), redirect: 'follow' }); const j = await r.json(); const old = j.ok && (j.v | 0) < PROXY_VERSION_NEED; const msg = j.ok ? (old ? `⚠ 연결은 되지만 서버 코드가 옛 버전(v${j.v | 0}, 필요 v${PROXY_VERSION_NEED}) — Apps Script 편집기에 tools/gas-proxy/Code.gs 를 붙여 넣고 배포 관리 → 새 버전` : `✓ 연결됨 · 서버 v${j.v | 0} · 서버 시각 ${new Date(j.t).toLocaleTimeString('ko-KR')}`) : '응답은 왔지만 형식이 다릅니다'; toast(msg, old ? 8000 : undefined); if (st) st.textContent = msg; } catch (e) { toast('연결 실패: ' + e.message); if (st) st.textContent = '✗ 연결 실패: ' + e.message; }
  });
  /** 생성 폼(정기 모임·대회) → 시간·코트 설정: 시작·종료·경기 시간·여복·2시간 구간별 코트 수와 번호. 틀리면 알리고 null */
  function wkSettingsFromForm(fd) {
    const st = { startTime: String(fd.get('startTime') || '18:00'), endTime: String(fd.get('endTime') || '22:00'), matchMinutes: Math.max(5, parseInt(fd.get('matchMinutes'), 10) || 30), breakMinutes: 0, courts: 2, minWomenDoubles: Math.max(0, parseInt(fd.get('minWomenDoubles'), 10) || 0) };
    if (!TIME_RE.test(st.startTime) || !TIME_RE.test(st.endTime) || toMin(st.startTime) >= toMin(st.endTime)) { alert('시작·종료 시각을 확인하세요.'); return null; }
    const blockOf = {}; for (const b of wkCourtBlocks(st)) for (const h of b.hours) blockOf[h] = b.key; // 시각 → 구간 입력칸
    { const cb = {}; let mx = 0; for (const h of wkHours(st)) { const v = Math.max(Math.max(0, Math.min(8, parseInt(fd.get('c_' + blockOf[h]), 10) || 0)), wkParseCourtList(fd.get('n_' + blockOf[h])).length); cb[String(h)] = v; mx = Math.max(mx, v); } /* 번호를 코트 수보다 많이 적으면 코트 수를 거기에 맞춘다 */ if (!mx) { alert('코트 수를 입력하세요.'); return null; } st.courts = mx; if (new Set(Object.values(cb)).size > 1) st.courtsByHour = cb; } // 시간대마다 코트 수가 다르면 저장
    { const v = wkCourtNamesFromForm(wkHours(st), (h) => fd.get('n_' + blockOf[h]) ?? '', null); if (Array.isArray(v)) st.courtNames = v; else if (v) st.courtNamesByHour = v; } // 실제 코트 번호: 시간대마다 같으면 공통, 다르면 시간대별
    return st;
  }
  /** 생성 폼(정기 모임·대회): 시작~종료 사이 2시간 구간별 코트 수·번호 입력칸 (기본은 이전 값 또는 2) */
  function wkRenderCourtInputs(f = $('#wk-form-session'), box = $('#wk-court-hours')) {
    if (!f || !box) return;
    const st = { startTime: f.startTime.value || '18:00', endTime: f.endTime.value || '22:00' }; if (!TIME_RE.test(st.startTime) || !TIME_RE.test(st.endTime)) return;
    const prev = {}; box.querySelectorAll('input').forEach((i) => (prev[i.name] = i.value));
    box.innerHTML = wkCourtBlocks(st).map((b) => `<span class="wk-ch"><label class="inline">${b.from}~${b.to}시 <input name="c_${b.key}" type="number" min="0" max="8" value="${esc(prev['c_' + b.key] ?? '2')}" style="width:52px" aria-label="${b.from}~${b.to}시 코트 수">면</label><label class="inline">번호 <input name="n_${b.key}" maxlength="80" value="${esc(prev['n_' + b.key] ?? '')}" placeholder="예: 5, 7" style="width:92px" aria-label="${b.from}~${b.to}시 코트 번호"></label></span>`).join(''); // 코트는 2시간 단위로 예약하므로 구간마다 한 칸
  }
  $('#wk-form-session')?.addEventListener('change', (e) => { if (e.target.name === 'startTime' || e.target.name === 'endTime') wkRenderCourtInputs(); });
  /** 모임 생성 폼: 고른 날짜의 코트 예약 현황에서 시작·종료 시각과 2시간 구간별 코트 수·번호를 채운다 (예약자가 적힌 코트만). quiet = 예약이 없을 때 조용히 */
  async function wkFillFromCourts({ quiet = false, form = null, box = null } = {}) {
    const f = form || $('#wk-form-session'); const cbox = box || $('#wk-court-hours'); const date = f?.date.value; if (!f || !/^\d{4}-\d{2}-\d{2}$/.test(date || '')) { if (!quiet) toast('날짜를 먼저 고르세요'); return false; }
    const doc = courtsClean(await courtsRead()); if (f.date.value !== date) return false; // 읽는 사이 날짜를 바꿨으면 버린다
    const day = doc.res[date] || {}; const used = (t) => doc.courts.map((_, i) => i).filter((i) => (day[t] || [])[i]); const pad = (n) => String(n).padStart(2, '0');
    const starts = doc.times.filter((t) => /^\d{1,2}$/.test(t) && used(t).length).map(Number).sort((x, y) => x - y);
    if (!starts.length) { if (!quiet) toast(`${fmtDate(date)} 코트 예약이 없습니다 · 시간과 코트를 직접 넣거나 코트 예약 탭에서 먼저 넣으세요`, 5000); return false; }
    if (!f.isConnected) return false; f.startTime.value = `${pad(starts[0])}:00`; f.endTime.value = `${pad(Math.min(23, starts[starts.length - 1] + WK_COURT_BLOCK))}:00`; wkRenderCourtInputs(f, cbox); const parts = [];
    for (const b of wkCourtBlocks({ startTime: f.startTime.value, endTime: f.endTime.value })) { const idx = used(String(b.b)); const nums = idx.map((i) => doc.courts[i].replace(/번$/, '')).join(', '); const ci = f.querySelector(`[name="c_${b.key}"]`), ni = f.querySelector(`[name="n_${b.key}"]`); if (!ci || !ni) continue; ci.value = String(idx.length); ni.value = nums; parts.push(`${b.from}~${b.to}시 ${idx.length}면${nums ? `(${nums})` : ''}`); }
    toast(`${fmtDate(date)} 코트 예약을 불러왔습니다 · ${parts.join(' · ')}`, 5000); return true;
  }
  $('#wk-fill-courts')?.addEventListener('click', () => wkFillFromCourts());
  $('#wk-form-session [name=date]')?.addEventListener('change', () => wkFillFromCourts()); // 날짜를 고르면 그 날 예약으로 자동 설정 (예약이 없으면 알리고 그대로 둔다)
  function weeklyBoot() { const f = $('#wk-form-session [name=date]'); if (f && !f.value) { const d = new Date(); d.setDate(d.getDate() + ((6 - d.getDay() + 7) % 7 || 7)); f.value = ymdOf(d); } wkRenderCourtInputs(); weeklyRefresh(); } // 기본값: 다음 토요일

  // ================= ⑧ 대회 페이지 (이번 대회 + 지난 대회 보관 — 대진과 참가자만, 점수·순위·NTRP 는 저장하지 않음) =================
  const ARCH_RE = /^[A-Za-z0-9_-]{1,30}$/;
  const T = { index: null, indexErr: '', doc: null, open: null, form: null }; // open = 지금 연 대회 id (멤버가 만든 대회), form = 'new'|'edit' 폼
  async function archRead(path) { // 코드 저장소 data/archive/… (정적 파일). 로컬은 모의 저장소에 있으면 그것을, 없으면 실제 파일
    if (WK_MOCK) { const m = wkMock.get('data/' + path); if (m) return m; }
    try { const r = await fetch('data/' + path + '?_=' + Date.now(), { cache: 'no-store' }); if (!r.ok) return null; return await r.json(); } catch { return null; }
  }
  async function ghGetJson(tok, path, branch) {
    const r = await fetch(`https://api.github.com/repos/${GH.owner}/${GH.repo}/contents/${path}?ref=${branch}&_=${Date.now()}`, { headers: ghHeaders(tok), cache: 'no-store' });
    if (r.status === 404) return null; if (r.status === 401 || r.status === 403) throw Object.assign(new Error('AUTH'), { status: r.status }); if (!r.ok) throw new Error(`조회 실패 (${r.status})`);
    const b = await r.json(); let json = null; try { json = JSON.parse(new TextDecoder().decode(unb64(String(b.content || '').replace(/\n/g, '')))); } catch {} return { sha: b.sha || null, json };
  }
  /** 관리자 토큰으로 코드 저장소 data/… 파일 갱신: main 원본 + gh-pages 서빙 사본 (게시하기와 같은 방식). mutate(json|null) → 새 json, null 이면 중단 */
  async function repoAdminUpdate(path, mutate, msg, { quiet = false } = {}) {
    if (WK_MOCK) { const next = mutate(wkMock.get(path)); if (next == null) return false; wkMock.set(path, next); return true; }
    let tok = await loadToken(); if (!tok) { tok = await askToken(); if (!tok) return false; await saveToken(tok); }
    for (let retry = 0; retry < 4; retry++) {
      try {
        const got = await ghGetJson(tok, path, 'main'); const cur = got ? got.json : null; const next = mutate(cur); if (next == null) return false;
        const content = JSON.stringify(next, null, 1) + '\n';
        try { await ghPutFile(tok, 'main', content, msg, { path, expectSha: got ? got.sha : null }); } // 원본 먼저, 읽은 sha 기준(CAS)
        catch (e) { if (e.message === 'STALE' && retry < 3) continue; throw e; } // 그사이 다른 저장(멤버·프록시) → 다시 읽어 그 위에 적용
        const fails = []; for (const br of GH.branches.slice(1)) { try { await ghPutFile(tok, br, content, msg, { path }); } catch { fails.push(br); } } // 서빙 사본은 원본에 확정된 내용만
        if (fails.length) toast(`${fails.join(', ')} 사본 쓰기 실패 · 방문자 화면에는 다음 저장 때 반영됩니다`);
        return true;
      } catch (e) {
        if (e.message === 'STALE') { if (!quiet) toast('다른 저장이 몰려 있습니다 · 잠시 후 다시 시도하세요'); return false; } // CAS 4회 소진
        if ((e.message === 'AUTH' || e.message === 'NOPERM') && retry === 0) { forgetToken(); const t2 = await askToken(e.message === 'AUTH' ? '토큰이 거부되었습니다 (만료·오타). 새 토큰을 넣어 주세요.' : '이 토큰으로는 저장소에 쓸 수 없습니다. 새 토큰을 넣어 주세요.'); if (!t2) return false; await saveToken(t2); tok = t2; continue; }
        alert('저장 실패: ' + e.message); return false;
      }
    }
    return false;
  }
  /** 보관본 만들기: 화이트리스트로만 구성 (results·ntrpEnc·특별 규칙·토큰이 들어갈 길이 없음) */
  function buildArchive(id) {
    const s = state.settings, sch = state.schedule; if (!sch) return null;
    const ms = sch.matches.filter((m) => !m.bye).map((m) => { const o = { id: m.id, phase: m.phase, slot: m.slot, court: m.court }; for (const k of ['round', 'group', 'koRound', 'koSize', 'koIndex', 'third', 'aId', 'bId', 'aIds', 'bIds', 'aPlayers', 'bPlayers', 'aLabel', 'bLabel']) if (m[k] != null) o[k] = m[k]; return o; });
    const used = new Set(); ms.forEach((m) => matchPeople(m).filter(Boolean).forEach((x) => used.add(x))); state.units.forEach((u) => u.playerIds.forEach((x) => used.add(x)));
    return { v: 1, id, name: s.name || '', date: s.date || '', archivedAt: new Date().toISOString(),
      settings: { mode: s.mode, discipline: s.discipline, courts: s.courts, startTime: s.startTime, endTime: s.endTime || '', matchMinutes: s.matchMinutes, breakMinutes: s.breakMinutes, venue: venueOf() },
      players: state.players.filter((p) => used.has(p.id)).map((p) => ({ id: p.id, name: p.name, gender: p.gender || '' })),
      units: state.units.filter((u) => u.playerIds.length).map((u) => ({ id: u.id, name: u.name || '', playerIds: [...u.playerIds] })),
      schedule: { matches: ms, unitIds: [...(sch.unitIds || [])], groups: sch.groups || [], extraSlots: sch.extraSlots || 0 },
      results: Object.fromEntries(Object.entries(state.results || {}).filter(([mid, arr]) => ms.some((m) => m.id === mid) && Array.isArray(arr) && arr.some((r) => r && (r.a !== '' || r.b !== ''))).map(([mid, arr]) => [mid, arr.map((r) => ({ a: String(r?.a ?? ''), b: String(r?.b ?? '') }))])) };
  }
  /** 외부에서 온 보관본 검증: id 형식·금지 키 제거 (이중 방어) */
  function assertArchive(doc) {
    if (!doc || typeof doc !== 'object' || !ARCH_RE.test(String(doc.id || ''))) throw new Error('보관본 형식 오류');
    for (const k of ['ntrpEnc', 'ghTokenEnc', 'mustFace', 'sameNtrpGame', 'avoidPairs', 'notes']) delete doc[k];
    doc.players = (Array.isArray(doc.players) ? doc.players : []).filter((p) => p && ID_RE.test(String(p.id))).map((p) => ({ id: p.id, name: String(p.name || '').slice(0, 30), gender: p.gender === 'F' ? 'F' : p.gender === 'M' ? 'M' : '' }));
    doc.units = (Array.isArray(doc.units) ? doc.units : []).filter((u) => u && ID_RE.test(String(u.id))).map((u) => ({ id: u.id, name: String(u.name || '').slice(0, 30), playerIds: (Array.isArray(u.playerIds) ? u.playerIds : []).filter((x) => typeof x === 'string' && ID_RE.test(x)) }));
    doc.schedule = { matches: Array.isArray(doc.schedule?.matches) ? doc.schedule.matches : [] }; doc.results = doc.results && typeof doc.results === 'object' ? doc.results : {}; assertIds({ schedule: doc.schedule, results: doc.results });
    doc.settings = { ...(doc.settings || {}) }; for (const k of ['courts', 'matchMinutes', 'breakMinutes']) doc.settings[k] = Math.max(0, parseInt(doc.settings[k], 10) || 0); for (const k of ['startTime', 'endTime']) if (!TIME_RE.test(doc.settings[k] || '')) doc.settings[k] = k === 'startTime' ? '09:00' : '';
    { const v = doc.settings.venue; const LIM = { name: 60, time: 40, addr: 120, phone: 30, menu: 60, note: 200 }; const out = {}; for (const k of Object.keys(LIM)) out[k] = typeof v?.[k] === 'string' ? v[k].trim().slice(0, LIM[k]) : ''; doc.settings.venue = out; }
    doc.name = String(doc.name || '').slice(0, 60); doc.date = /^\d{4}-\d{2}-\d{2}$/.test(String(doc.date || '')) ? doc.date : '';
    return doc;
  }
  const MODE_KO = { team: '팀전', rotation: '개인전', individual: '고정조 대회' };
  function archiveHtml(doc) {
    const P = {}; doc.players.forEach((p) => (P[p.id] = p)); const U = {}; doc.units.forEach((u) => (U[u.id] = u));
    const pn = (id) => esc(P[id]?.name || '?'); const g = (id) => (P[id]?.gender === 'F' ? 'F' : 'M');
    const un = (id) => { const u = U[id]; return u ? `<b>${esc(u.name || u.playerIds.map((x) => P[x]?.name || '?').join('·'))}</b>` : '<span class="tbd">미정</span>'; };
    const people = (m, sd) => m[sd + 'Players'] ? m[sd + 'Players'].filter(Boolean) : (m[sd + 'Ids'] || [m[sd + 'Id']]).filter(Boolean).flatMap((id) => U[id]?.playerIds || []);
    const side = (m, sd) => m[sd + 'Players'] ? `<div>${un(m[sd + 'Id'])}<div class="sub">${m[sd + 'Players'].map((id) => (id ? pn(id) : '<i>미정</i>')).join(' · ')}</div></div>` : m[sd + 'Ids'] ? `<div>${m[sd + 'Ids'].map(un).join(' · ')}</div>` : `<div>${m[sd + 'Id'] ? un(m[sd + 'Id']) : `<span class="tbd">${esc(m[sd + 'Label'] || '미정')}</span>`}</div>`;
    const s = doc.settings; const slotT = (i) => hhmm(toMin(s.startTime || '09:00') + i * ((s.matchMinutes || 30) + (s.breakMinutes || 0)));
    const R = doc.results || {}; const scoreOf = (m) => { const arr = R[m.id]; if (!Array.isArray(arr)) return null; const r = arr.find((x) => x && (x.a !== '' || x.b !== '')); if (!r) return null; const a = Number(r.a), b = Number(r.b); return { a: r.a, b: r.b, w: r.a !== '' && r.b !== '' ? (a > b ? 'a' : b > a ? 'b' : '') : '' }; };
    const nameOf = (m, sd) => m[sd + 'Players'] ? (U[m[sd + 'Id']] ? (U[m[sd + 'Id']].name || '') : '') || m[sd + 'Players'].map((id) => P[id]?.name || '?').join('·') : m[sd + 'Ids'] ? m[sd + 'Ids'].map((id) => U[id]?.name || U[id]?.playerIds.map((x) => P[x]?.name || '?').join('·') || '?').join(' · ') : U[m[sd + 'Id']] ? (U[m[sd + 'Id']].name || U[m[sd + 'Id']].playerIds.map((x) => P[x]?.name || '?').join('·')) : '';
    const ms = [...doc.schedule.matches].filter((m) => !m.bye && scoreOf(m)).sort((a, b) => (a.slot ?? 0) - (b.slot ?? 0) || (a.court ?? 0) - (b.court ?? 0)); // 점수가 기록된 경기만
    let html = `<div class="row"><button id="arch-back">← 지난 대회 목록</button></div><div class="tour-card"><div class="tour-head"><b>${esc(doc.name || doc.id)}</b><span class="sub">${esc(doc.date)}${doc.date ? ' · ' : ''}${MODE_KO[s.mode] || ''} · 코트 ${s.courts || '?'}면 · 기록 ${ms.length}경기${s.venue.name ? ` · 회식 ${esc(s.venue.name)}` : ''}</span></div>
      <div class="chips">${doc.players.map((p) => `<span class="chip ${p.gender === 'F' ? 'f' : ''}">${esc(p.name)}</span>`).join('') || '<span class="tbd">참가자 정보 없음</span>'}</div></div>`;
    const nSlots = ms.length ? Math.max(...ms.map((m) => m.slot ?? 0)) + 1 : 0;
    for (let slot = 0; slot < nSlots; slot++) {
      const rows = ms.filter((m) => (m.slot ?? 0) === slot); if (!rows.length) continue;
      html += `<div class="slot"><div class="slot-title"><span class="t">${slotT(slot)}</span><span class="to">~ ${slotT(slot + 1)}</span></div><div class="cards match-cards">${rows.map((m) => {
        const A = people(m, 'a'), B = people(m, 'b'); const ta = A.length === 2 ? A.map(g).sort().join('') : '', tb = B.length === 2 ? B.map(g).sort().join('') : ''; const code = ta && ta === tb ? ta.toLowerCase() : '';
        const ph = m.phase === 'ko' ? `<span class="tag">${esc(m.third ? '3·4위전' : m.koSize === 2 ? '결승' : m.koSize === 4 ? '준결승' : `${m.koSize}강`)}</span>` : m.phase === 'group' ? `<span class="tag">${GROUP_NAMES[m.group] || ''}조</span>` : '';
        const sc = scoreOf(m); const foot = sc ? `<div class="mfoot"><span class="score-text"><b>${esc(sc.a || '-')}</b><span class="colon">:</span><b>${esc(sc.b || '-')}</b></span>${sc.w ? `<span class="done">${esc(nameOf(m, sc.w))} 승</span>` : ''}</div>` : '';
        return `<div class="mcard ${code ? 't-' + code : ''} ${sc?.w ? 'decided' : ''}"><div class="mhead"><b class="court">${m.court ?? ''}<small>코트</small></b>${ph}${code ? `<span class="tag type ${code}">${TYPE_LABEL[ta]}</span>` : ''}</div><div class="mbody"><div class="side ${sc?.w === 'a' ? 'w' : ''}">${side(m, 'a')}</div><div class="vs" aria-hidden="true"></div><div class="side ${sc?.w === 'b' ? 'w' : ''}">${side(m, 'b')}</div></div>${foot}</div>`; }).join('')}</div></div>`;
    }
    if (!ms.length) html += '<p class="hint">점수가 기록된 경기가 없습니다.</p>';
    else html += archivePodium(doc, ms, P, U, scoreOf);
    const v = s.venue || {}; if (v.name || v.addr || v.note) html += `<h3>회식 장소</h3>${venueCardHtml(v)}`;
    return html;
  }
  /** 보관본 순위 상위 3 (승률 → 경기당 평균 득실 → 승수 → 득게임): 개인전은 선수, 팀전은 개인 기록, 고정조는 조 */
  function archivePodium(doc, ms, P, U, scoreOf) {
    const mode = doc.settings.mode; const rows = {}; const row = (id) => (rows[id] ??= { id, p: 0, w: 0, l: 0, d: 0, gf: 0, ga: 0 });
    for (const m of ms) {
      const sc = scoreOf(m); if (!sc || sc.a === '' || sc.b === '') continue; const a = Number(sc.a), b = Number(sc.b); if (!Number.isFinite(a) || !Number.isFinite(b)) continue;
      const A = mode === 'team' ? (m.aPlayers || []).filter(Boolean) : (m.aIds || [m.aId]).filter(Boolean), B = mode === 'team' ? (m.bPlayers || []).filter(Boolean) : (m.bIds || [m.bId]).filter(Boolean);
      A.forEach((id) => { const r = row(id); r.p++; r.gf += a; r.ga += b; if (a > b) r.w++; else if (b > a) r.l++; else r.d++; });
      B.forEach((id) => { const r = row(id); r.p++; r.gf += b; r.ga += a; if (b > a) r.w++; else if (a > b) r.l++; else r.d++; });
    }
    const list = Object.values(rows).filter((r) => r.p > 0).sort(fairCmp).slice(0, 3); if (!list.length) return '';
    const nameOf = (id) => mode === 'team' ? (P[id]?.name || '?') : U[id] ? (U[id].name || U[id].playerIds.map((x) => P[x]?.name || '?').join('·')) : '?';
    const medal = ['🥇', '🥈', '🥉'];
    return `<h3>${mode === 'team' ? '개인 기록 상위 3' : '순위 상위 3'} <span class="sub">(승률 → 경기당 평균 득실 → 승수)</span></h3>
      <ol class="podium">${list.map((r, i) => `<li class="p${i + 1}"><span class="medal">${medal[i]}</span><span class="pname">${esc(nameOf(r.id))}</span><span class="pstat">${r.w}승 ${r.l}패${r.d ? ` ${r.d}무` : ''} · 승률 ${pct(r)} · 평균 득실 ${avgStr(r)}</span></li>`).join('')}</ol>`;
  }
  function renderTournament() {
    const box = $('#tour-view'); if (!box) return; const s = state.settings, sch = state.schedule; const editor = document.body.classList.contains('editor');
    const n = sch ? sch.matches.filter((m) => !m.bye).length : 0; const live = liveTournament(); const today = ymdOf();
    if (T.open) { const t = (W.index?.tours || []).find((x) => x.id === T.open); const sibs = t ? (W.index?.tours || []).filter((x) => x.date === t.date) : []; /* 같은 날짜에 이름을 달리해 만든 대회들 */ box.innerHTML = `<div class="row tour-back"><button type="button" id="tour-back">← 대회 목록</button>${t ? (sibs.length > 1 ? `<span class="sub">${esc(fmtDate(t.date))} · 같은 날 대회 ${sibs.length}개</span><span class="tour-sibs">${sibs.map((x) => `<button type="button" class="chip ${x.id === T.open ? 'on' : ''}" data-tour-open="${esc(x.id)}">${esc(x.name)}</button>`).join('')}</span>` : `<span class="sub">${esc(fmtDate(t.date))} · ${esc(t.name)}</span>`) : ''}</div>`; return; } // 대회 화면은 아래 #tour-session-host (정기 모임과 같은 화면)
    if (T.doc) { box.innerHTML = (T.doc.id === LIVE_ID ? `<div class="row"><button data-go-tab="schedule" class="primary"><svg class="ic"><use href="#i-court"/></svg>경기 일정표 (전체)</button><button data-go-tab="standings"><svg class="ic"><use href="#i-trophy"/></svg>순위</button></div>` : '') + archiveHtml(T.doc); return; } // 옛 보관본 보기
    const tours = W.index?.tours || []; const up = tours.filter((x) => x.date >= today && !x.archived).sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0)); const pastT = tours.filter((x) => x.date < today || x.archived); // 결과를 보관한 대회는 날짜와 상관없이 지난 대회
    let html = T.form === 'new' ? '' : `<div class="row tour-actions"><button type="button" class="primary big" id="tour-new" ${wkCanWrite() || !W.index ? '' : 'disabled'}><svg class="ic"><use href="#i-trophy"/></svg>대회 만들기</button><span class="hint">${!W.index || wkCanWrite() ? '대진표 비밀번호가 필요합니다 · 날짜를 고르면 그날 코트 예약에서 시간과 코트를 가져옵니다 · 같은 날짜에도 이름을 달리해 여러 개 만들 수 있습니다' : '저장 서버가 연결되지 않아 지금은 만들 수 없습니다'}</span></div>`;
    html += '<h3>다가오는 대회</h3>' + (!W.index ? '<p class="hint">불러오는 중…</p>' : up.length ? `<div class="cards">${up.map(tourCardHtml).join('')}</div>` : '<p class="hint">예정된 대회가 없습니다. 위의 [대회 만들기]로 시작하세요.</p>');
    if (editor && live) html += `<h3>진행 중인 대회 <span class="sub">(관리자 작업본 · 게시하기 방식)</span></h3><div class="tour-card"><div class="tour-head"><b>${esc(s.name || '(대회명 없음)')}</b><span class="sub">${esc(s.date || '날짜 없음')} · ${modeLabel()}${n ? ` · ${n}경기` : ' · 일정표 없음'}${state.publishedAt ? ` · ${new Date(state.publishedAt).toLocaleDateString('ko-KR')} 게시` : ''}</span></div>
        <div class="row"><button data-go-tab="setup"><svg class="ic"><use href="#i-settings"/></svg>대회 설정</button><button data-go-tab="players"><svg class="ic"><use href="#i-users"/></svg>참가 선수</button><button data-go-tab="schedule"><svg class="ic"><use href="#i-court"/></svg>일정표</button><button data-go-tab="standings"><svg class="ic"><use href="#i-trophy"/></svg>순위</button><button data-go-tab="venue"><svg class="ic"><use href="#i-cup"/></svg>회식 장소</button>${sch ? '<button id="tour-archive" title="대진·참가자·경기 기록을 지난 대회 목록에 보관 (순위표 제외)">📦 지난 대회로 보관</button>' : ''}</div></div>`;
    html += '<h3>지난 대회</h3>';
    const items = []; if (live) items.push({ date: s.date || '9999', html: `<button class="card tour-item live" data-arch="${LIVE_ID}"><b>${esc(s.name || '이번 대회')} <span class="tag type fm">진행 중</span></b><span class="sub">${esc(s.date || '')}${s.date ? ' · ' : ''}${modeLabel()} · ${n}경기 · 누르면 경기 기록, 전체 일정은 첫 화면의 경기 일정표</span></button>` });
    items.push(...pastT.map((x) => ({ date: x.date, html: tourCardHtml(x) })));
    if (T.index) items.push(...T.index.events.map((ev) => ({ date: ev.date, html: `<button class="card tour-item" data-arch="${esc(ev.id)}"><b>${esc(ev.name || ev.id)}</b><span class="sub">${esc(ev.date)}${ev.date ? ' · ' : ''}${esc(ev.mode)}${ev.players ? ` · ${ev.players}명` : ''}${ev.matches ? ` · ${ev.matches}경기` : ''}</span></button>` })));
    items.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
    html += items.length ? `<div class="cards">${items.map((x) => x.html).join('')}</div>` : `<p class="hint">${T.index ? '지난 대회가 아직 없습니다.' : esc(T.indexErr || '불러오는 중…')}</p>`;
    box.innerHTML = html; if (T.form === 'new') tourFormSameDay($('#tour-form'));
  }
  // ---- 대회 탭: 목록(다가오는 대회·지난 대회) · 만들기/수정 폼 · 대회 열기 (대회 화면은 #wk-view 를 #tour-session-host 로 옮겨 그린다) ----
  const tourCardHtml = (t) => { const today = ymdOf(); return `<button class="card tour-item ${t.date === today && !t.archived ? 'live' : ''}" data-tour-open="${esc(t.id)}"><b>🏆 ${esc(t.name)} <span class="tag type ${t.mode === 'team' ? 'mm' : 'fm'}">${t.mode === 'team' ? `팀전 ${t.teamCount}팀` : '개인전'}</span>${t.archived ? ' <span class="tag arch">📦 결과</span>' : t.date === today ? ' <span class="tag type fm">오늘</span>' : ''}</b><span class="sub">${esc(fmtDate(t.date))}${t.startTime ? ` · ${esc(t.startTime)}~${esc(t.endTime)}` : ''}${t.courts ? ` · 코트 ${t.courts}면` : ''}</span></button>`; };
  function coverTourMeta() { const today = ymdOf(); const ups = (W.index?.tours || []).filter((t) => t.date >= today && !t.archived).sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : a.id < b.id ? -1 : 1)); const up = ups[0]; const more = up ? ups.filter((t) => t.date === up.date).length - 1 : 0; /* 같은 날짜에 이름을 달리해 만든 대회가 더 있으면 '외 N개' */ return up ? `다음 대회 ${fmtDate(up.date)} · ${up.name}${more ? ` 외 ${more}개` : ''}` : T.index?.events?.length || (W.index?.tours || []).length ? `지난 대회 ${(T.index?.events?.length || 0) + (W.index?.tours || []).length}회` : ''; }
  function updateCoverTour() { if (liveTournament()) return; const el = $('#cover-meta'); if (el) el.textContent = coverTourMeta(); }
  /** 대회 열기·닫기 (주소에 #tournament/<id> 를 남겨 링크 복사로 그 대회를 건넬 수 있게) */
  function tourOpen(id) { if (!TOUR_ID_RE.test(String(id || ''))) return; T.open = id; T.doc = null; tourCloseForm(); if ($('#tab-tournament')?.classList.contains('active')) wkUse('tour', id); renderTournament(); /* 다른 탭으로 옮겨 갔으면 화면은 대회 탭을 열 때 옮긴다 */ if ($('#tab-tournament')?.classList.contains('active')) history.replaceState(null, '', '#tournament/' + id); window.scrollTo(0, 0); }
  function tourClose() { T.open = null; tourCloseForm(); wkUse('weekly'); renderTournament(); if ($('#tab-tournament')?.classList.contains('active')) history.replaceState(null, '', '#tournament'); }
  function tourCloseForm() { T.form = null; const h = $('#tour-form-host'); if (h) h.innerHTML = ''; }
  /** 만들기·수정 폼 (kind = 'new' | 'edit'). 날짜를 고르면 그날 코트 예약에서 시작·종료·구간별 코트 수·번호를 가져온다 (정기 모임 생성 폼과 같은 방식) */
  function tourOpenForm(kind, fromDoc) {
    const host = $('#tour-form-host'); if (!host) return; const edit = kind === 'edit'; const src = !edit && fromDoc && tourOf(fromDoc) ? fromDoc : null; /* src = [같은 날 하나 더]의 원본 대회 — 날짜·시간·코트·방식·회식을 그대로 채운다 */ const doc = edit ? W.doc : src; const t = doc ? tourOf(doc) : null; if (edit && !t) return;
    const st = doc ? wkSettings(doc) : { startTime: '19:00', endTime: '22:00', matchMinutes: 30, minWomenDoubles: 1 }; const v = t?.venue || {};
    const d = new Date(); d.setDate(d.getDate() + ((5 - d.getDay() + 7) % 7 || 7)); const date = doc ? doc.date : ymdOf(d); // 기본값: 다음 금요일 (수정·같은 날 하나 더는 그 대회의 날짜)
    const dupName = src ? (() => { const used = new Set((W.index?.tours || []).filter((x) => x.date === src.date).map((x) => tourNameKey(x.name))); const base = t.name.replace(/(?:\s*\((?:[2-9]|10)\))+\s*$/, '').slice(0, 35).trimEnd() || t.name.slice(0, 35).trimEnd(); /* 끝의 ' (2)' 같은 번호는 떼고 다음 빈 번호를 붙인다 */ for (let i = 2; i <= TOUR_PER_DAY + 1; i++) { const nm = `${base} (${i})`; if (!used.has(tourNameKey(nm))) return nm; } return ''; })() : ''; // 같은 날 하나 더: 겹치지 않는 이름을 미리 넣어 둔다 (고쳐 쓰면 된다)
    const mm = [30, 60].includes(st.matchMinutes) ? [30, 60] : [30, 60, st.matchMinutes].sort((a, b) => a - b);
    const vf = (k, label, max, ph) => `<label>${label} <input name="v_${k}" maxlength="${max}" value="${esc(v[k] || '')}" placeholder="${ph}"></label>`;
    T.form = kind;
    host.innerHTML = `<div class="tour-card tour-form-card"><h3>${edit ? '대회 수정' : src ? `같은 날 하나 더 만들기 <span class="sub">'${esc(t.name)}' 의 날짜·시간·코트 그대로</span>` : '새 대회 만들기'}</h3>
      <form id="tour-form" class="tour-form ${t?.mode === 'team' ? 'team' : ''}" data-kind="${kind}" autocomplete="off">
        <div class="row"><label class="inline grow">대회명 <input name="name" maxlength="40" required placeholder="예: 2026년 4분기 테니스윗 대회" value="${esc(edit ? t.name : dupName)}"></label><label class="inline">날짜 <input name="date" type="date" required value="${esc(date)}" ${edit ? 'disabled title="날짜를 바꾸려면 이 대회를 삭제하고 새로 만드세요"' : src ? 'readonly title="같은 날짜에 하나 더 만듭니다 · 다른 날짜는 목록의 [대회 만들기]"' : ''}></label></div>${edit ? '' : '<div class="row tour-same-day" id="tour-same-day"></div>'}
        <div class="row tour-mode"><span class="sub">방식</span><label class="inline radio"><input type="radio" name="mode" value="rotation" ${t?.mode === 'team' ? '' : 'checked'}> 개인전 <small>파트너를 바꿔 가며 · 개인 순위</small></label><label class="inline radio"><input type="radio" name="mode" value="team" ${t?.mode === 'team' ? 'checked' : ''}> 팀전 <small>팀 대 팀 · 팀 순위</small></label>
          <label class="inline tour-team-only">팀 수 <select name="teamCount" style="width:auto">${[2, 3, 4].map((n) => `<option value="${n}" ${(t?.teamCount || 2) === n ? 'selected' : ''}>${n}팀</option>`).join('')}</select></label><label class="inline tour-team-only grow">팀 이름 <input name="teamNames" maxlength="60" value="${esc(t ? t.teamNames.filter((x, i) => x !== `${i + 1}팀`).length ? t.teamNames.join(', ') : '' : '')}" placeholder="쉼표로 구분 · 예: 청팀, 백팀 (비우면 1팀, 2팀)"></label></div>
        <div class="row"><label class="inline">시작 <input name="startTime" type="time" value="${esc(st.startTime)}" style="width:auto"></label><label class="inline">종료 <input name="endTime" type="time" value="${esc(st.endTime)}" style="width:auto"></label><label class="inline">경기 <select name="matchMinutes" style="width:auto">${mm.map((x) => `<option value="${x}" ${st.matchMinutes === x ? 'selected' : ''}>${x}분</option>`).join('')}</select></label><label class="inline">여복 경기 수 <input name="minWomenDoubles" type="number" min="0" max="20" value="${st.minWomenDoubles ?? 1}" style="width:60px"></label></div>
        <span class="wk-ch-row"><span class="sub">2시간 구간별 코트 수 · 코트 번호 <small>(날짜를 고르면 그날 코트 예약에서 자동으로 채웁니다 · 번호를 비우면 1, 2…)</small></span><span id="tour-court-hours"></span><button type="button" class="small" id="tour-fill-courts">코트 예약에서 가져오기</button></span>
        <details class="tour-venue-form" ${v.name || v.addr || v.note ? 'open' : ''}><summary>회식 장소 (선택)</summary><div class="grid">${vf('name', '장소 이름', 60, '예: 통속으로')}${vf('time', '시간', 40, '예: 22:00부터')}${vf('addr', '주소', 120, '지도에 표시')}${vf('phone', '전화', 30, '')}${vf('menu', '메뉴·회비', 60, '')}${vf('note', '안내', 200, '')}</div></details>
        <div class="row"><button type="submit" class="primary">${edit ? '수정 저장' : '🏆 대회 만들기'}</button><button type="button" id="tour-form-cancel">취소</button><span class="hint">대진표 비밀번호가 필요합니다. ${edit ? '시간·코트·방식·팀 수를 바꾸면 이미 만든 대진과 점수가 지워집니다 (이름·회식·여복 경기 수는 그대로).' : '대회는 같은 날 정기 모임과 따로 참가 신청을 받습니다. 대회에서는 잡복을 짜지 않습니다. 같은 날짜에 이름을 달리해 여러 개 만들어 둘 수 있습니다.'}</span></div>
      </form></div>`;
    const f = $('#tour-form'), box = $('#tour-court-hours'); wkRenderCourtInputs(f, box);
    if (doc) { const cntAt = (h) => (doc.settings.courtsByHour && Number.isInteger(doc.settings.courtsByHour[String(h)]) ? doc.settings.courtsByHour[String(h)] : doc.settings.courts); const namesAt = (h) => doc.settings.courtNamesByHour?.[String(h)] || doc.settings.courtNames || []; for (const b of wkCourtBlocks({ startTime: st.startTime, endTime: st.endTime })) { const ci = f.querySelector(`[name="c_${b.key}"]`), ni = f.querySelector(`[name="n_${b.key}"]`); if (ci) ci.value = String(cntAt(b.from)); if (ni) ni.value = namesAt(b.from).slice(0, cntAt(b.from)).join(', '); } }
    else wkFillFromCourts({ quiet: true, form: f, box });
    if (!edit) tourFormSameDay(f, src?.id);
    host.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); f.querySelector('[name=name]')?.focus({ preventScroll: true }); if (src) f.querySelector('[name=name]')?.select();
  }
  /** 새 대회 폼: 고른 날짜에 이미 대회가 있으면 알리고, 그 대회의 참가자를 가져올지 고르게 한다 (같은 날짜에 이름을 달리해 여러 개 만들 수 있다) */
  function tourFormSameDay(f, prefer) {
    const box = f?.querySelector('#tour-same-day'); if (!box) return; const date = String(f.querySelector('[name=date]')?.value || ''); const same = (W.index?.tours || []).filter((x) => x.date === date);
    if (!same.length) { box.innerHTML = ''; return; } // 비어 있으면 CSS(:empty)가 줄을 숨긴다 (.row 는 hidden 속성이 먹지 않는다)
    const prev = f.querySelector('[name=copyFrom]'); const keep = prefer && same.some((x) => x.id === prefer) ? prefer : prev && (prev.value === '' || same.some((x) => x.id === prev.value)) ? prev.value : same[0].id; /* 고른 값은 유지, 처음에는 그날 첫 대회 ([같은 날 하나 더]는 그 원본 대회) */ const full = same.length >= TOUR_PER_DAY;
    box.innerHTML = `<span class="sub">이 날짜에 대회가 ${same.length}개 있습니다: ${same.map((x) => `'${esc(x.name)}'`).join(', ')} · ${full ? `같은 날짜에는 ${TOUR_PER_DAY}개까지라 더 만들 수 없습니다` : '이름을 다르게 지으면 하나 더 만들 수 있습니다'}</span>${full ? '' : `<label class="inline">참가자 <select name="copyFrom" style="width:auto"><option value="">가져오지 않음 (새로 받기)</option>${same.map((x) => `<option value="${esc(x.id)}" ${x.id === keep ? 'selected' : ''}>'${esc(x.name)}'에서 가져오기</option>`).join('')}</select></label>`}`;
  }
  /** 폼 → 대회 값 (틀리면 알리고 null) */
  function tourFormValue(f) {
    const fd = new FormData(f); const name = String(fd.get('name') || '').trim().slice(0, 40); if (!name) { toast('대회명을 입력하세요'); f.querySelector('[name=name]')?.focus(); return null; }
    const st = wkSettingsFromForm(fd); if (!st) return null; const clean = tourSettings(st); if (!clean) { alert('시간·코트를 확인하세요 (경기 10~180분, 코트 1~8면, 여복 0~20경기).'); return null; }
    const mode = fd.get('mode') === 'team' ? 'team' : 'rotation'; const teamCount = Math.min(4, Math.max(2, parseInt(fd.get('teamCount'), 10) || 2));
    const teamNames = String(fd.get('teamNames') || '').split(/[,，]/).map((x) => x.trim().slice(0, 12)).slice(0, teamCount); // 쉼표로만 나누고 빈 칸은 자리를 지킨다 (빈 이름 = n팀)
    const venue = {}; for (const k of VENUE_FIELDS) venue[k] = String(fd.get('v_' + k) || '').trim();
    return { name, mode, teamCount, teamNames, venue, settings: clean };
  }
  const TOUR_MSG = { AUTH: '대진표 비밀번호가 맞지 않습니다 · 다시 입력하세요', EXISTS: '같은 날짜에 같은 이름의 대회가 이미 있습니다 · 이름을 다르게 지어 주세요', OLDPROXY: '저장 서버(Apps Script)가 옛 버전이라 같은 날짜에 대회를 하나 더 만들 수 없습니다 · tools/gas-proxy/Code.gs 를 새 버전으로 배포한 뒤 다시 눌러 주세요', FULL: `같은 날짜에는 대회를 ${TOUR_PER_DAY}개까지 만들 수 있습니다 · 쓰지 않는 대회를 삭제하세요`, CLOSED: '지난 날짜의 대회는 만들 수 없습니다', INVALID: '저장 서버가 대회를 받지 못했습니다 — 저장 서버(Apps Script)가 옛 버전이면 관리자가 새 버전으로 배포해야 합니다', NOPROXY: '저장 서버가 연결되지 않아 지금은 관리자만 만들 수 있습니다', BUSY: '지금 저장이 몰려 있습니다 · 잠시 후 다시 시도하세요', NETWORK: '연결에 실패했습니다 · 다시 시도하세요', GITHUB: '저장하지 못했습니다 · 잠시 후 다시 시도하세요' };
  async function tourFormSubmit(f) {
    const v = tourFormValue(f); if (!v) return; const btn = f.querySelector('button[type=submit]');
    if (f.dataset.kind === 'edit') {
      const doc = W.doc; const t = tourOf(doc); if (!t || wkClosed(doc)) return;
      if ((W.index?.tours || []).some((x) => x.date === doc.date && x.id !== doc.id && tourNameKey(x.name) === tourNameKey(v.name))) { toast('같은 날짜에 같은 이름의 대회가 있습니다 · 이름을 다르게 지어 주세요', 5000); f.querySelector('[name=name]')?.focus(); return; }
      if (!(await wkRequireAuth('tour'))) return;
      if (v.mode === 'rotation') v.teamCount = t.teamCount; // 개인전은 팀 수를 쓰지 않는다 (숨은 칸 값 때문에 대진이 지워지지 않게)
      const shape = (s) => [s.startTime, s.endTime, s.matchMinutes, s.courts, JSON.stringify(s.courtsByHour || null)].join('|'); const teamShape = v.mode !== t.mode || (v.mode === 'team' && v.teamCount !== t.teamCount); const reset = teamShape || shape(v.settings) !== shape(doc.settings);
      if (reset && (doc.schedule || (t.teams && teamShape)) && !confirm(`시간·코트·방식·팀 수가 바뀌어 ${[doc.schedule ? '만든 대진과 점수' : '', t.teams && teamShape ? '팀 구성' : ''].filter(Boolean).join('·')}이(가) 지워집니다. 저장할까요?`)) return;
      btn.disabled = true; const ok = await wkSend({ op: 'tour-set', base: doc.rev, value: v }); btn.disabled = false; if (ok) { tourCloseForm(); toast('대회 정보를 저장했습니다'); } renderTournament(); return; // 거절되면 폼(입력한 값)을 그대로 둔다
    }
    const date = String(new FormData(f).get('date') || ''); if (!courtsDateOk(date, Date.now())) { toast('날짜를 확인하세요'); return; } if (wkClosed({ date })) { toast('지난 날짜에는 대회를 만들 수 없습니다'); return; }
    const sameDay = (W.index?.tours || []).filter((x) => x.date === date); // 같은 날짜에 여러 대회: 이름이 달라야 한다 (저장 서버도 같은 규칙 — 같은 이름이면 EXISTS)
    if (sameDay.some((x) => tourNameKey(x.name) === tourNameKey(v.name))) { toast(`${fmtDate(date)}에 같은 이름의 대회가 이미 있습니다 · 이름을 다르게 지어 주세요`, 5000); f.querySelector('[name=name]')?.focus(); return; }
    if (sameDay.length >= TOUR_PER_DAY) { toast(TOUR_MSG.FULL, 5000); return; }
    const copyFrom = String(new FormData(f).get('copyFrom') || ''); const copyOk = TOUR_ID_RE.test(copyFrom) && sameDay.some((x) => x.id === copyFrom); // 참가자 가져오기 (같은 날 대회에서만)
    if (copyOk && [...W.pending, ...W.failed].some((op) => op.session === copyFrom)) { toast('참가자를 가져올 대회에 아직 저장하지 못한 변경이 있습니다 · 저장된 뒤(또는 "다시 시도" 후) 다시 눌러 주세요', 6000); return; }
    if (!wkCanWrite()) { toast(TOUR_MSG.NOPROXY); return; } if (!(await wkRequireAuth('tour'))) return;
    const label = btn.innerHTML; btn.disabled = true; btn.textContent = '만드는 중… (5초 정도)';
    try {
      const res = await tourPostOp({ op: 'tour-create', value: { date, ...v, multi: true, ...(copyOk ? { copyFrom } : {}) } });
      if (!res.ok && res.code === 'EXISTS' && res.doc && TOUR_ID_RE.test(String(res.doc.id || ''))) { tourIndexLocal(res.index, res.doc.tour ? res.doc : null); renderTournament(); if (res.doc.tour && tourNameKey(res.doc.tour.name) !== tourNameKey(v.name)) { alert('저장 서버(Apps Script)가 옛 버전이라 같은 날짜에 대회를 하나 더 만들 수 없습니다.\n관리자가 tools/gas-proxy/Code.gs 를 새 버전으로 배포한 뒤 다시 눌러 주세요.'); return; } /* 이름이 다른데 EXISTS = 날짜마다 하나만 만들던 옛 서버 */ if (confirm(`${fmtDate(date)}에는 이미 '${res.doc.tour?.name || '대회'}'가 있습니다. 그 대회를 열까요?`)) tourOpen(res.doc.id); return; }
      if (!res.ok) { if (res.code === 'AUTH') wkForgetKey(); toast(res.detail && String(res.detail).startsWith('INDEX') ? '대회 파일은 만들었지만 목록에 넣지 못했습니다 · 이름을 바꾸지 말고 그대로 다시 [대회 만들기]를 누르세요' : TOUR_MSG[res.code] || '만들지 못했습니다: ' + (res.code || '?'), 6000); return; }
      if (res.doc && !WK_MOCK) wkFresh[`weekly/sessions/${res.doc.id}.json`] = { v: JSON.parse(JSON.stringify(res.doc)), t: Date.now() };
      delete W.cache[res.doc.id]; tourIndexLocal(res.index, res.doc); toast(res.copied ? `'${v.name}' 대회를 만들었습니다 · 참가자 ${res.copied}명을 가져왔습니다` : `'${v.name}' 대회를 만들었습니다 · ${copyOk ? '가져올 참가자가 없어 새로 받습니다' : '이제 참가 신청을 받으세요'}`, 5000); tourOpen(res.doc.id); updateCoverTour();
    } finally { btn.disabled = false; btn.innerHTML = label; }
  }
  /** 대회 목록에서 빼기 (파일은 남는다). 지난 대회·보관한 대회도 대진표 비밀번호로 뺄 수 있다 (프록시 v10) */
  async function tourDelete(doc) {
    const t = tourOf(doc); if (!t || doc.deleted || !wkCanWrite()) return; const n = Object.keys(doc.attendance || {}).length; const nr = Object.keys(doc.results || {}).length; const played = tourPlayed(doc); /* 지난 대회·보관한 대회도 뺄 수 있다 (만들어만 두고 쓰지 않은 대회 정리). 점수가 있는 대회는 한 번 더 분명히 묻는다 */
    if (!confirm(played ? `'${t.name}' 은(는) ${nr ? `점수가 기록된 경기 ${nr}개가 있는` : '완료 표시가 있거나 결과를 보관한'} 대회입니다.\n목록에서 빼면 지난 대회 목록과 기록 모아보기에서도 사라지고, 화면에서는 되돌릴 수 없습니다 (저장소 파일은 남습니다).\n정말 뺄까요?` : `'${t.name}' 대회를 목록에서 뺄까요?${n ? `\n참가 ${n}명${doc.schedule ? '·대진' : ''} 기록은 저장소 파일에 그대로 남습니다.` : ''}`)) return;
    if (!(await wkRequireAuth('tour'))) return;
    const res = await tourPostOp({ op: 'tour-del', session: doc.id }); if (!res.ok) { if (res.code === 'AUTH') wkForgetKey(); toast(res.code === 'CLOSED' ? '저장 서버가 옛 버전이라 지난 대회를 아직 빼지 못합니다 (관리자가 Apps Script 새 버전 배포 필요)' : TOUR_MSG[res.code] || '빼지 못했습니다: ' + (res.code || '?'), 6000); return; }
    delete W.cache[doc.id]; if (R.recs) { R.recs = null; R.sel = null; const st = $('#wkr-status'); if (st) st.textContent = ''; renderRecords(); } /* 불러 둔 기록 모아보기는 비운다 (같은 날 다른 대회가 대신 세어질 수 있어 다시 불러오게) */ if (res.index) tourIndexLocal(res.index, null); else if (W.index) W.index.tours = (W.index.tours || []).filter((x) => x.id !== doc.id);
    W.failed = W.failed.filter((op) => op.session !== doc.id); W.pending = W.pending.filter((op) => op.session !== doc.id); if (res.doc && W.id === doc.id) wkAdopt(res.doc, res.rev); // 뺀 대회에 대한 옛 변경이 다시 보내져 되살아나지 않게
    if (res.closedFile === false) { toast('목록에서는 뺐지만 대회 파일을 닫지 못했습니다 · 잠시 뒤 [대회 삭제]를 한 번 더 눌러 주세요', 7000); updateCoverTour(); return; }
    toast(`'${t.name}' 대회를 목록에서 뺐습니다`); tourClose(); updateCoverTour();
  }
  /** 대회 만들기·목록에서 빼기 전송: 로컬 = 모의 저장소, 운영 = 프록시(Code.gs tourPost), 관리자는 프록시가 옛 버전이거나 실패하면 자기 토큰으로 */
  async function tourPostOp(body) {
    const full = { v: 1, club: 'tennisweet', by: W.me || '', ...body, auth: WK_PW_HASH }; const k = wkAuthKey(); if (k) full.key = k;
    if (WK_MOCK) { if (!(adminKey || full.key)) return { ok: false, code: 'AUTH' }; await new Promise((r) => setTimeout(r, 200)); return tourLocalOp(full); }
    const url = W.index?.proxy;
    if (url) { try { const r = await fetch(url, { method: 'POST', body: JSON.stringify(full), redirect: 'follow' }); const j = await r.json(); if (!(adminKey && ['NETWORK', 'GITHUB', 'BUSY', 'AUTH', 'INVALID', 'CLOSED'].includes(j?.code))) return j; } catch (e) { if (!adminKey) return { ok: false, code: 'NETWORK', detail: e.message }; } }
    if (adminKey) return tourLocalOp(full);
    return { ok: false, code: 'NOPROXY' };
  }
  /** 프록시 없이 대회 op 적용 (로컬 모의 저장소·관리자 토큰) — Code.gs tourPost 와 같은 규칙 (지난 대회·보관한 대회도 뺄 수 있다) */
  async function tourLocalOp(body) {
    const now = new Date().toISOString();
    if (body.op === 'tour-del') {
      const id = String(body.session || ''); if (!TOUR_ID_RE.test(id)) return { ok: false, code: 'INVALID' };
      let index = null; const ok = await dataAdminUpdate('weekly/index.json', (c) => { index = tourIndexPut(c, null, id, now); return index; }, `대회 ${id} 목록에서 제외`);
      if (!ok && index) return { ok: false, code: 'GITHUB' }; // 이미 목록에 없으면 그대로 진행
      let doc = null; await dataAdminUpdate(`weekly/sessions/${id}.json`, (c) => { if (!c || typeof c !== 'object' || c.deleted) return null; c.status = 'closed'; c.deleted = true; c.rev = (c.rev | 0) + 1; c.updatedAt = now; doc = c; return c; }, `대회 ${id} 닫기 (목록에서 뺌)`); // 파일은 남기되 닫아 둔다 (Code.gs 와 같게)
      if (doc) { if (!WK_MOCK) wkFresh[`weekly/sessions/${id}.json`] = { v: JSON.parse(JSON.stringify(doc)), t: Date.now() }; await wkProxyRefresh(id); }
      return doc ? { ok: true, index, rev: doc.rev, doc } : { ok: true, index };
    }
    const v = body.value && typeof body.value === 'object' ? body.value : {}; const date = String(v.date || '');
    if (!courtsDateOk(date, Date.now())) return { ok: false, code: 'INVALID' }; if (wkClosed({ date })) return { ok: false, code: 'CLOSED' };
    const meta = tourMeta({ name: v.name, mode: v.mode, teamCount: v.teamCount, teamNames: v.teamNames, venue: v.venue, teams: null }); const st = tourSettings(v.settings); if (!meta || !st) return { ok: false, code: 'INVALID' };
    const readNow = async (p) => { let got = null, seen = false; await dataAdminUpdate(p, (cur) => { seen = true; got = cur ? JSON.parse(JSON.stringify(cur)) : null; return null; }, ''); if (!seen) throw new Error('READ'); return got; }; /* 읽지 못했으면(토큰 취소·조회 실패) '파일 없음'으로 넘기지 않고 멈춘다 */ // 쓰지 않고 지금 저장된 파일만 읽는다 (모의 저장소 / 관리자 토큰으로 원본 — Pages 사본은 1분쯤 늦다)
    let idx; try { idx = await readNow('weekly/index.json'); } catch { return { ok: false, code: 'GITHUB' }; } const listedIds = new Set((Array.isArray(idx?.tours) ? idx.tours : []).filter((x) => x && typeof x.id === 'string').map((x) => x.id));
    const ids = tourIdsOf(date); const slots = []; let scan = true; // 같은 날짜에 여러 대회 — Code.gs tourPost 와 같은 순서: 자리(<날짜>t, t2 … t9)를 차례로 읽고, 파일이 없고 뒤쪽 자리가 목록에도 없으면 멈춘다
    for (let i = 0; i < ids.length; i++) { let d = null; if (scan) { try { d = await readNow(`weekly/sessions/${ids[i]}.json`); } catch { return { ok: false, code: 'GITHUB' }; } if (!d && !ids.slice(i + 1).some((x) => listedIds.has(x))) scan = false; } slots.push({ id: ids[i], listed: listedIds.has(ids[i]), doc: d && typeof d === 'object' ? d : null }); }
    const pick = tourPickSlot(slots, meta.name);
    let rIndex = null; if (pick.repair.length) await dataAdminUpdate('weekly/index.json', (c) => { let o = null; for (const d of pick.repair) { const r = tourIndexPut(o || c, tourIndexEntry(d), null, now); if (r) o = r; } rIndex = o; return o; }, `대회 목록 복구 (${date})`); // 살아 있는데 목록에서만 빠진 대회: 덮어쓰지 않고 목록을 고친다
    if (pick.same) return { ok: false, code: 'EXISTS', doc: pick.same.doc, index: pick.same.listed ? null : rIndex }; // 같은 날 같은 이름의 대회가 이미 있다
    if (!pick.free) return { ok: false, code: 'FULL' };
    if (!WK_MOCK && W.index?.proxy && pick.free !== date + 't') { try { const r = await fetch(W.index.proxy, { method: 'POST', body: JSON.stringify({ v: 1, club: 'tennisweet', session: '2000-01-01', op: 'ping' }), redirect: 'follow' }); const j = await r.json(); if (j && j.ok && (j.v | 0) < PROXY_VERSION_NEED) return { ok: false, code: 'OLDPROXY' }; } catch {} } // 관리자 토큰 경로: 저장 서버가 옛 버전이면 둘째 자리부터는 만들지 않는다 (옛 서버는 t2 … 를 받지 못하고 목록에서 지운다). 서버에 닿지 않으면 막지 않는다
    const id = pick.free; let att = null; const from = String(v.copyFrom || ''); if (from && from !== id) { const ss = slots.find((x) => x.id === from); if (ss && ss.doc && ss.doc.tour && !ss.doc.deleted) att = tourCopyAttendance(ss.doc.attendance, st); } // 참가자 가져오기 (같은 날 다른 대회에서)
    let doc = null, found = null;
    const ok1 = await dataAdminUpdate(`weekly/sessions/${id}.json`, (cur) => { if (cur && cur.tour && !cur.deleted) { found = cur; return null; } doc = tourNewDoc(id, date, meta, st, cur ? cur.rev : 0, now); if (att) doc.attendance = att; return doc; }, `대회 ${id} 만들기: ${meta.name}`); // 그사이 다른 기기가 같은 자리에 만들었으면 덮어쓰지 않는다
    if (found) return { ok: false, code: 'BUSY' }; if (!ok1 || !doc) return { ok: false, code: 'GITHUB' };
    let index = null; const ok2 = await dataAdminUpdate('weekly/index.json', (c) => { index = tourIndexPut(c, tourIndexEntry(doc), null, now); return index; }, `대회 ${id} 목록 추가`);
    if (!ok2 && index) return { ok: false, code: 'GITHUB', detail: 'INDEX', doc };
    await wkProxyRefresh(id); return { ok: true, rev: doc.rev, doc, index, copied: att ? Object.keys(att).length : 0 };
  }
  const LIVE_ID = 'live';
  async function tournamentRefresh() {
    const [idx, widx] = await Promise.all([archRead('archive/index.json'), dataRead('weekly/index.json')]); if (widx && typeof widx === 'object') wkSetIndex(widx); // 대회 목록은 weekly/index.json 의 tours (다른 기기의 만들기·수정·보관·삭제를 반영)
    if (idx && typeof idx === 'object') T.index = { v: 1, events: (Array.isArray(idx.events) ? idx.events : []).filter((e) => e && ARCH_RE.test(String(e.id || ''))).map((e) => ({ id: String(e.id), name: String(e.name || '').slice(0, 60), date: /^\d{4}-\d{2}-\d{2}$/.test(String(e.date || '')) ? e.date : '', mode: String(e.mode || '').slice(0, 10), players: e.players | 0, matches: e.matches | 0 })).sort((a, b) => (a.date < b.date ? 1 : -1)) };
    else { T.index = { v: 1, events: [] }; T.indexErr = ''; }
    renderTournament(); renderHeader(); if (!$('#cover')?.hidden) updateCover(); else updateCoverTour();
  }
  async function openArchive(id) {
    if (id === LIVE_ID) { const d = buildArchive(LIVE_ID); if (!d) return; try { T.doc = assertArchive(d); } catch { return; } renderTournament(); window.scrollTo(0, 0); return; } // 진행 중인 대회: 게시본 그대로
    if (!ARCH_RE.test(id)) return; const raw = await archRead(`archive/${id}.json`); if (!raw) { toast('보관본을 찾지 못했습니다'); return; }
    try { T.doc = assertArchive(raw); } catch (e) { toast('보관본을 읽을 수 없습니다: ' + e.message); return; }
    renderTournament(); window.scrollTo(0, 0);
  }
  async function archiveCurrent() {
    if (!state.schedule) { alert('보관할 일정표가 없습니다.'); return; }
    const s = state.settings; const def = s.date ? `${s.date.slice(0, 4)}-q${Math.ceil((parseInt(s.date.slice(5, 7), 10) || 1) / 3)}` : '';
    const id = prompt('보관 이름 (영문·숫자·하이픈, 예: 2026-q3)\n대진·참가자·경기 기록이 저장됩니다. 순위표와 NTRP 는 저장되지 않습니다.', def); if (id == null) return;
    if (!ARCH_RE.test(id.trim())) { alert('영문·숫자·하이픈만, 30자 이내로 입력하세요.'); return; }
    const doc = buildArchive(id.trim()); if (!doc) return;
    const btn = $('#tour-archive'); if (btn) { btn.disabled = true; btn.textContent = '보관 중…'; }
    try {
      let stop = false;
      const ok1 = await repoAdminUpdate(`data/archive/${doc.id}.json`, (cur) => { if (cur && !confirm(`이미 '${doc.id}' 보관본이 있습니다. 덮어쓸까요?`)) { stop = true; return null; } return doc; }, `대회 보관: ${doc.name || doc.id}`);
      if (stop || !ok1) return;
      const ok2 = await repoAdminUpdate('data/archive/index.json', (cur) => { const idx = cur && typeof cur === 'object' ? cur : { v: 1, events: [] }; idx.v = 1; idx.events = (idx.events || []).filter((x) => x && x.id !== doc.id); idx.events.unshift({ id: doc.id, name: doc.name, date: doc.date, mode: MODE_KO[doc.settings.mode] || '', players: doc.players.length, matches: doc.schedule.matches.length }); idx.events.sort((a, b) => ((a.date || '') < (b.date || '') ? 1 : -1)); idx.updatedAt = new Date().toISOString(); return idx; }, `대회 보관 목록: ${doc.id}`);
      if (ok2) { toast(`'${doc.name || doc.id}' 을(를) 지난 대회로 보관했습니다`, 5000); T.doc = null; await tournamentRefresh(); }
    } finally { if (btn) { btn.disabled = false; btn.textContent = '📦 지난 대회로 보관'; } }
  }
  $('#tab-tournament')?.addEventListener('submit', async (e) => { if (e.target.id !== 'tour-form') return; e.preventDefault(); await tourFormSubmit(e.target); });
  $('#tab-tournament')?.addEventListener('change', (e) => { const f = e.target.closest?.('#tour-form'); if (!f) return; const nm = e.target.name;
    if (nm === 'mode') f.classList.toggle('team', f.querySelector('[name=mode]:checked')?.value === 'team');
    if (nm === 'startTime' || nm === 'endTime') wkRenderCourtInputs(f, $('#tour-court-hours'));
    if (nm === 'date') { wkFillFromCourts({ form: f, box: $('#tour-court-hours') }); tourFormSameDay(f); } }); // 날짜를 고르면 그 날 코트 예약으로 시간·코트를 채우고, 그날 이미 있는 대회를 알린다
  $('#tab-tournament')?.addEventListener('click', async (e) => {
    if (e.target.closest('#tour-new')) { tourOpenForm('new'); renderTournament(); return; }
    if (e.target.closest('#tour-form-cancel')) { tourCloseForm(); renderTournament(); return; }
    if (e.target.closest('#tour-fill-courts')) { wkFillFromCourts({ form: $('#tour-form'), box: $('#tour-court-hours') }); return; }
    const op = e.target.closest('[data-tour-open]'); if (op) { tourOpen(op.dataset.tourOpen); return; }
    if (e.target.closest('#tour-back')) { tourClose(); return; }
    const go = e.target.closest('[data-go-tab]'); if (go) { showTab(go.dataset.goTab); history.replaceState(null, '', '#' + go.dataset.goTab); return; }
    if (e.target.closest('#tour-archive')) { await archiveCurrent(); return; }
    if (e.target.closest('#arch-back')) { T.doc = null; renderTournament(); return; }
    const it = e.target.closest('[data-arch]'); if (it) await openArchive(it.dataset.arch);
  });

  window.tennisweet = { weekly: { W, applyOp: applyWeeklyOp, refresh: weeklyRefresh, mock: wkMock, send: wkSend, generate: generateWeeklySchedule, history: wkHistory }, archive: { T, build: buildArchive, refresh: tournamentRefresh }, _genOnce: (seed) => generateRotationOnce(state.settings, seed), _score: scheduleScore, syncTokenFromPublished, hasToken: () => !!localStorage.getItem(TOKEN_KEY), getState: () => JSON.parse(JSON.stringify(state)), setState: async (d) => { state = normalize(d); await decryptAll(); commit(); }, isAdmin: () => !!adminKey };

  // ================= 시작 =================
  (async () => {
    $$('.tab').forEach((t) => t.classList.remove('active')); // 초기 활성 탭은 모드 결정 후 지정
    if (await tryLoadShared()) { enterViewOnly(`공유 링크 보기 (읽기 전용) · ${sharedAt ? new Date(sharedAt).toLocaleString('ko-KR') : ''} 기준`); render(); showTab('schedule'); return; }
    const published = await loadPublished();
    const pw = sessionStorage.getItem(PW_KEY);
    const isAdminPage = document.body.dataset.page === 'admin';
    const editor = isAdminPage && pw && (await verifierHex(pw)) === ADMIN_HASH;
    if (isAdminPage && !editor) { location.replace('admin.html?t=' + Date.now()); return; }
    if (!editor) { // 일반 페이지는 항상 보기 전용
      if (published) state = normalize(published);
      enterViewOnly(published ? '' : '게시본(data/tournament.json)이 아직 없습니다. 관리자 페이지에서 만들어 게시하세요.');
      render();
      const want = (location.hash || '').replace('#', '');
      const tm = /^tournament\/(\d{4}-\d{2}-\d{2}t[2-9]?)$/.exec(want); if (tm) { T.open = tm[1]; showTab('tournament'); } else if (['weekly', 'courts', 'tournament', 'schedule', 'standings', 'players', 'units', 'setup', 'venue'].includes(want)) showTab(want); else { showTab('weekly'); showCover(true); } // 첫 화면 = 포스터 커버
      weeklyBoot(); tournamentRefresh();
      // 방문자: 게시본이 바뀌면 자동 갱신 (현장에서 관리자가 게시하면 곧 반영)
      let lastPub = published?.publishedAt || null;
      setInterval(async () => {
        if (document.hidden) return;
        const p = await loadPublished(); if (!p || !p.publishedAt || (lastPub && Date.parse(p.publishedAt) <= Date.parse(lastPub))) return; // 더 새로운 게시본만 (CDN 지연으로 옛 사본이 오면 무시)
        const mf = state.meFilter; lastPub = p.publishedAt; state = normalize(p);
        if (mf && (state.schedule?.matches || []).some((m) => matchPeople(m).includes(mf))) state.meFilter = mf; // 방문자의 '내 경기' 필터 유지
        render();
        toast('일정이 갱신되었습니다');
      }, 45000);
      return;
    }
    document.body.classList.add('editor');
    let saved = storage.load();
    // 게시본이 작업본보다 새로우면(다른 기기·Claude 에서 게시) 작업본을 게시본으로 교체할지 확인
    // 작업본의 기준 버전(basePublishedAt)과 서버 게시본이 다르면 = 다른 기기에서 게시됨
    if (saved && published?.publishedAt && saved.basePublishedAt !== published.publishedAt) {
      if (confirm(`저장소의 게시본(${new Date(published.publishedAt).toLocaleString('ko-KR')})이 이 브라우저의 작업본보다 새롭습니다.\n게시본을 불러올까요? (취소하면 기존 작업본을 계속 편집)`)) saved = null;
    }
    state = saved ? normalize(saved) : published ? fromPublished(published) : emptyState();
    if (!saved) save(); // 게시본을 작업본으로 복사
    $('#view-banner').hidden = false; $('#view-banner').classList.add('editor-banner');
    bannerAdmin(`이 브라우저의 작업본을 편집 중${published?.publishedAt ? ` · 현재 게시본 ${new Date(published.publishedAt).toLocaleString('ko-KR')}` : ''} · 바꾼 내용은 🚀 게시하기를 눌러야 모두에게 반영됩니다`);
    adminKey = await deriveKey(pw); await decryptAll();
    if (await syncTokenFromPublished(published)) toast('게시 토큰을 게시본에서 가져왔습니다 · 바로 게시할 수 있습니다');
    render(); { const want = (location.hash || '').replace('#', ''); const tm = /^tournament\/(\d{4}-\d{2}-\d{2}t[2-9]?)$/.exec(want); if (tm) { T.open = tm[1]; showTab('tournament'); } else if (['weekly', 'courts', 'tournament', 'schedule', 'standings', 'players', 'units', 'setup', 'venue'].includes(want)) showTab(want); else { showTab('weekly'); showCover(true); } } weeklyBoot(); tournamentRefresh();
  })().finally(() => { document.getElementById('boot-hide')?.remove(); document.getElementById('boot')?.remove(); });
})();
/* 화면 모드: 자동(시스템 설정) · 라이트 · 다크 — 이 기기에만 저장. 첫 화면이 가려진 동안(boot-hide) 적용되므로 깜빡임이 없다 */
(() => {
  const KEY = 'tennisweet.theme';
  const get = () => { try { const v = localStorage.getItem(KEY); return v === 'light' || v === 'dark' ? v : 'auto'; } catch { return 'auto'; } };
  const apply = (v) => {
    const r = document.documentElement; if (v === 'auto') delete r.dataset.theme; else r.dataset.theme = v;
    document.querySelectorAll('[data-theme-set]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.themeSet === v)));
  };
  apply(get());
  document.addEventListener('click', (e) => {
    const b = e.target.closest?.('[data-theme-set]'); if (!b) return;
    const v = b.dataset.themeSet; try { if (v === 'auto') localStorage.removeItem(KEY); else localStorage.setItem(KEY, v); } catch {}
    apply(v);
  });
})();
