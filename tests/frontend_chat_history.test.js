// Frontend test for the chat-history sidebar, run in jsdom (no real browser needed).
//   npm i jsdom          (once, in any folder)
//   curl http://127.0.0.1:5000/ -o page.html   (while the app is running)   ->   node tests/frontend_chat_history.test.js page.html
const { JSDOM, VirtualConsole } = require('jsdom');
const fs = require('fs');
const html = fs.readFileSync(process.argv[2] || 'page.html', 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let pass = 0, fail = 0;
function check(name, ok, detail) { (ok ? pass++ : fail++); console.log((ok ? 'PASS  ' : 'FAIL  ') + name + (detail ? '   [' + detail + ']' : '')); }

const CONVS = [
  { id: 3, title: 'Newest chat about Flask', updated_at: new Date().toISOString() },
  { id: 2, title: '<img src=x onerror="window.__xss=1">evil title', updated_at: new Date(Date.now() - 86400000).toISOString() },
  { id: 1, title: 'Very old chat', updated_at: new Date(Date.now() - 40 * 86400000).toISOString() },
];
const MSGS = {
  3: [{ id: 1, role: 'user', content: 'hi there', meta: null }, { id: 2, role: 'assistant', content: 'hello **friend**', meta: null }],
  2: [{ id: 3, role: 'user', content: 'research phones', meta: null },
      { id: 4, role: 'assistant', content: 'long\nreport\nhere', meta: { panel: true, agent: true } }],
  1: [{ id: 5, role: 'user', content: 'chart me', meta: null },
      { id: 6, role: 'assistant', content: 'chart report text', meta: { panel: true, chart_url: '/static/outputs/chart_0123456789abcdef.png?t=1' } }],
};

async function page({ loggedIn = true, listStatus = 200, confirmAnswer = true, delays = {}, missing = [], wait = 300 } = {}) {
  const calls = [];
  let convs = CONVS.map((c) => ({ ...c }));
  const errors = [];
  const vc = new VirtualConsole(); vc.on('jsdomError', (e) => errors.push(String(e.message || e).slice(0, 160)));
  const fetchMock = (url, opts = {}) => {
    const method = (opts.method || 'GET').toUpperCase();
    calls.push({ url, method, body: opts.body ? JSON.parse(opts.body) : null });
    const reply = (status, data, ms = 0) => new Promise((res) => setTimeout(() => res({ ok: status < 400, status, json: async () => data }), ms));
    let m;
    if (url === '/api/conversations' && method === 'GET') return listStatus === 200 ? reply(200, { conversations: convs }) : reply(listStatus, { error: 'Login required' });
    if ((m = url.match(/^\/api\/conversations\/(\d+)\/messages$/))) return (MSGS[m[1]] && !missing.includes(Number(m[1]))) ? reply(200, { messages: MSGS[m[1]] }, delays[m[1]] || 0) : reply(404, { error: 'nf' }, delays[m[1]] || 0);
    if ((m = url.match(/^\/api\/conversations\/(\d+)$/)) && method === 'PATCH') { const c = convs.find((x) => x.id == m[1]); c.title = JSON.parse(opts.body).title; return reply(200, { success: true, title: c.title }); }
    if ((m = url.match(/^\/api\/conversations\/(\d+)$/)) && method === 'DELETE') { convs = convs.filter((x) => x.id != m[1]); return reply(200, { success: true }); }
    if (url === '/api/chat') {
      const b = JSON.parse(opts.body);
      return reply(200, { action: 'speak', response: 'echo: ' + b.message, conversation_id: b.conversation_id || 99, conversation_title: 'brand new title', conversation_new: !b.conversation_id });
    }
    return reply(200, {});
  };
  const dom = new JSDOM(html, {
    url: 'http://localhost/', runScripts: 'dangerously', pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(w) {
      w.fetch = fetchMock; w.alert = () => {}; w.confirm = () => confirmAnswer;
      w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = () => {}; w.Element.prototype.scrollTo = () => {};
      w.matchMedia = w.matchMedia || (() => ({ matches: false, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {} }));
      if (loggedIn) w.localStorage.setItem('sisca_user', JSON.stringify({ first_name: 'T', last_name: 'U', email: 't@x.com' }));
    },
  });
  await sleep(wait);
  const $ = (id) => dom.window.document.getElementById(id);
  return { dom, w: dom.window, $, calls, errors, sleep };
}

(async () => {
  // ---- guest
  let p = await page({ loggedIn: false });
  check('F1  guest: history section stays hidden', p.$('chatHistorySection').hidden === true);
  check('F2  guest: no /api/conversations request is made', !p.calls.some((c) => c.url.startsWith('/api/conversations')));
  check('F2b page scripts loaded without errors', p.errors.length === 0, p.errors.join(' | '));

  // ---- 401 (stale localStorage)
  p = await page({ listStatus: 401 });
  check('F3  expired session: section hidden instead of broken', p.$('chatHistorySection').hidden === true);

  // ---- logged in list
  p = await page();
  const { $, w } = p;
  check('F4  logged in: section visible with New chat button', $('chatHistorySection').hidden === false && !!$('newChatBtn'));
  const items = [...w.document.querySelectorAll('.chat-history-item')];
  check('F5  all 3 chats rendered', items.length === 3);
  const groups = [...w.document.querySelectorAll('.chat-history-group')].map((g) => g.textContent);
  check('F6  grouped by date', JSON.stringify(groups) === JSON.stringify(['Today', 'Yesterday', 'Older']), groups.join(','));
  check('F7  hostile title is shown as plain text, never executed', !w.__xss && !w.document.querySelector('.chat-history-list img') && items[1].querySelector('.chat-history-title').textContent.includes('<img'));

  // ---- open an old chat
  items[0].querySelector('.chat-history-title').click(); await p.sleep(150);
  let msgs = [...w.document.querySelectorAll('#chatMessages .message')];
  check('F8  clicking a chat loads its messages', msgs.length === 2 && msgs[0].classList.contains('user-message') && msgs[1].classList.contains('assistant-message'), msgs.map((m) => m.className).join(','));
  check('F9  assistant markdown is rendered (bold)', !!msgs[1].querySelector('strong'));
  check('F10 opened chat is highlighted and brand/logo hidden', w.document.querySelector('.chat-history-item.active').dataset.id === '3' && $('brandWrapper').style.display === 'none');

  // ---- panel / chart chats
  w.document.querySelectorAll('.chat-history-item')[1].querySelector('.chat-history-title').click(); await p.sleep(150);
  let btn = w.document.querySelector('#chatMessages .chat-view-report-btn');
  check('F11 research chat shows a "View report" button instead of dumping the report', !!btn && /report/i.test(btn.textContent) && w.document.querySelectorAll('#chatMessages .message').length === 2);
  btn.click(); await p.sleep(400);
  check('F12 View report opens the side panel with the saved text', $('rightPanelContent').classList.contains('show') && $('rightPanelText').textContent.includes('report'));
  w.document.querySelectorAll('.chat-history-item')[2].querySelector('.chat-history-title').click(); await p.sleep(150);
  check('F13 switching chats closes the previous side panel', !$('rightPanelContent').classList.contains('show'));
  btn = w.document.querySelector('#chatMessages .chat-view-report-btn'); btn.click(); await p.sleep(200);
  check('F14 chart chat restores the chart image', $('rightPanelChart').getAttribute('src').includes('chart_0123456789abcdef.png') && $('rightPanelChart').style.display === 'block');

  // ---- sending a message inside an opened chat
  w.document.querySelectorAll('.chat-history-item')[0].querySelector('.chat-history-title').click(); await p.sleep(150);
  $('messageInput').value = 'continue please';
  $('chatForm').dispatchEvent(new w.Event('submit', { cancelable: true, bubbles: true })); await p.sleep(900);
  let chatCall = p.calls.filter((c) => c.url === '/api/chat').pop();
  check('F15 message is sent with the open chat\'s id', chatCall && chatCall.body.conversation_id === 3, chatCall && String(chatCall.body.conversation_id));
  check('F16 that chat moves to the top (already was) and stays active', w.document.querySelector('.chat-history-item.active').dataset.id === '3');

  // ---- New chat: animation hygiene (state must be final in ONE synchronous step, no flash of the old fade-out state)
  {
    const b = $('brandWrapper');
    b.style.display = 'none'; b.classList.remove('show-tech'); b.classList.add('hide-tech');   // state after a chat was opened
    const log = [];
    const mo = new w.MutationObserver((recs) => recs.forEach((r) => log.push(r.attributeName)));
    mo.observe(b, { attributes: true });
    let timers = 0; const st = w.setTimeout; w.setTimeout = (...a) => { timers++; return st(...a); };
    $('newChatBtn').click();
    w.setTimeout = st;
    check('F16b New chat: logo is in its final visible state synchronously (no delayed class swap)', b.style.display === 'flex' && b.classList.contains('show-tech') && !b.classList.contains('hide-tech'), b.className + ' / ' + b.style.display);
    check('F16c New chat: no setTimeout is used to start the logo animation', timers === 0, 'timers=' + timers);
    mo.disconnect();
    // clicking New chat again on an already-visible logo must not restart the animation
    const mo2 = new w.MutationObserver((recs) => recs.forEach((r) => log.push('again:' + r.attributeName)));
    mo2.observe(b, { attributes: true });
    $('newChatBtn').click(); await p.sleep(50);
    check('F16d New chat twice: logo is left alone (no animation restart)', !log.some((x) => x.startsWith('again:')), log.join(','));
    mo2.disconnect();
    const css = fs.readFileSync(require('path').join(__dirname, '..', 'static', 'styles.css'), 'utf8');
    check('F16e CSS: fade-in ends with filter:none (no permanent blur layer under the float animation)', /@keyframes techFadeIn[\s\S]*?100%\s*\{[^}]*filter:\s*none/.test(css));
    check('F16f CSS: blur strength is a single variable', /--brand-blur:\s*10px/.test(css) && /blur\(var\(--brand-blur/.test(css));
    check('F16g CSS: reduced-motion does not make the float animation run at 0.01s', !/animation-duration:\s*0\.01s/.test(css));
    // put the chat back to the opened state for the rest of the flow
    w.document.querySelectorAll('.chat-history-item')[0].querySelector('.chat-history-title').click(); await p.sleep(150);
  }

  // ---- New chat
  $('newChatBtn').click(); await p.sleep(150);
  check('F17 New chat clears the conversation and shows the logo again', w.document.querySelectorAll('#chatMessages .message').length === 0 && !w.document.querySelector('.chat-history-item.active') && $('brandWrapper').style.display === 'flex');
  $('messageInput').value = 'brand new topic';
  $('chatForm').dispatchEvent(new w.Event('submit', { cancelable: true, bubbles: true })); await p.sleep(900);
  chatCall = p.calls.filter((c) => c.url === '/api/chat').pop();
  check('F18 first message of a new chat is sent without a conversation id', chatCall && !chatCall.body.conversation_id);
  const first = w.document.querySelector('.chat-history-item');
  check('F19 the new chat appears at the top of the list with the server title and becomes active', first.dataset.id === '99' && first.querySelector('.chat-history-title').textContent === 'brand new title' && first.classList.contains('active'));

  // ---- rename
  first.querySelector('.ch-rename').click();
  const input = w.document.querySelector('.chat-history-rename-input');
  check('F20 rename shows an inline input prefilled with the title', !!input && input.value === 'brand new title');
  input.value = 'Renamed chat'; input.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); await p.sleep(100);
  const ren = p.calls.find((c) => c.method === 'PATCH');
  check('F21 Enter saves via PATCH and the list shows the new title', ren && ren.url === '/api/conversations/99' && ren.body.title === 'Renamed chat' && w.document.querySelector('.chat-history-item .chat-history-title').textContent === 'Renamed chat');
  w.document.querySelector('.chat-history-item .ch-rename').click();
  const i2 = w.document.querySelector('.chat-history-rename-input'); i2.value = 'discard me';
  i2.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); await p.sleep(50);
  check('F22 Escape cancels the rename', w.document.querySelector('.chat-history-item .chat-history-title').textContent === 'Renamed chat' && p.calls.filter((c) => c.method === 'PATCH').length === 1);

  // ---- delete current chat
  w.document.querySelector('.chat-history-item.active .ch-delete').click(); await p.sleep(150);
  const del = p.calls.find((c) => c.method === 'DELETE');
  check('F23 delete asks for confirmation then calls DELETE', del && del.url === '/api/conversations/99');
  check('F24 deleting the open chat resets to a new chat and removes it from the list', !w.document.querySelector('.chat-history-item[data-id="99"]') && w.document.querySelectorAll('#chatMessages .message').length === 0 && $('brandWrapper').style.display === 'flex');

  // ---- cancel delete
  const before = p.calls.filter((c) => c.method === 'DELETE').length;
  const p2 = await page({ confirmAnswer: false });
  p2.w.document.querySelector('.chat-history-item .ch-delete').click(); await p2.sleep(100);
  check('F25 cancelling the confirm deletes nothing', !p2.calls.some((c) => c.method === 'DELETE') && p2.w.document.querySelectorAll('.chat-history-item').length === 3);

  // ---- busy guard
  const p3 = await page();
  await p3.sleep(900);   // prefetch of the top chats is done
  const beforeCalls = p3.calls.length;
  p3.w.eval('currentAbortController = new AbortController()');
  p3.w.document.querySelectorAll('.chat-history-item')[1].querySelector('.chat-history-title').click(); await p3.sleep(100);
  check('F26 cannot switch chats while Sisca is still answering', p3.calls.length === beforeCalls && p3.w.document.querySelector('.chat-history-item.active') === null, 'new calls: ' + (p3.calls.length - beforeCalls));

  // ---- SPEED: cache, prefetch, instant open, no stale overwrite
  {
    const msgCalls = (pp, id) => pp.calls.filter((c) => new RegExp('/api/conversations/' + id + '/messages$').test(c.url)).length;
    const items = (pp) => [...pp.w.document.querySelectorAll('.chat-history-item')];

    // S1/S2: top chats are warmed in the background, a click then renders SYNCHRONOUSLY from cache with no request
    let q = await page(); await q.sleep(1200);
    check('S1  the 3 newest chats were prefetched in the background (one request each)', [3, 2, 1].every((id) => msgCalls(q, id) === 1), [3, 2, 1].map((id) => msgCalls(q, id)).join(','));
    const before = q.calls.length;
    items(q)[0].querySelector('.chat-history-title').click();
    const n = q.w.document.querySelectorAll('#chatMessages .message').length;     // NOTE: no await between click and this read
    check('S2  clicking a warmed chat paints its messages in the same tick (no waiting)', n === 2 && !q.w.document.querySelector('.chat-skeleton'), 'messages=' + n);
    check('S2b ...and makes no network request while the cache is fresh', q.calls.length === before);
    check('S2c the clicked chat is highlighted immediately', items(q)[0].classList.contains('active'));

    // S3: hover starts the download before the click; a second hover doesn't duplicate it
    q = await page({ wait: 100 });
    items(q)[1].dispatchEvent(new q.w.MouseEvent('mouseover', { bubbles: true })); await q.sleep(20);
    items(q)[1].dispatchEvent(new q.w.MouseEvent('mouseover', { bubbles: true })); await q.sleep(20);
    check('S3  hovering a chat prefetches it exactly once', msgCalls(q, 2) === 1, 'requests=' + msgCalls(q, 2));
    items(q)[1].querySelector('.chat-history-title').click(); await q.sleep(60);
    check('S3b clicking after the hover reuses that download (still one request)', msgCalls(q, 2) === 1 && q.w.document.querySelectorAll('#chatMessages .message').length === 2);

    // S4: slow server -> skeleton only after 120 ms; fast server -> never a flash of skeleton
    q = await page({ wait: 100, delays: { 3: 500 } });
    items(q)[0].querySelector('.chat-history-title').click(); await q.sleep(60);
    check('S4  within 120 ms there is no skeleton flash', !q.w.document.querySelector('.chat-skeleton'));
    await q.sleep(150);
    check('S4b a slow load shows a loading skeleton after 120 ms and the chat is already selected', !!q.w.document.querySelector('.chat-skeleton') && items(q)[0].classList.contains('active'));
    await q.sleep(500);
    check('S4c skeleton is replaced by the real messages', !q.w.document.querySelector('.chat-skeleton') && q.w.document.querySelectorAll('#chatMessages .message').length === 2);

    // S5: click A (slow) then B (fast): A's late answer must not overwrite B
    q = await page({ wait: 100, delays: { 3: 600 } });
    items(q)[0].querySelector('.chat-history-title').click(); await q.sleep(30);
    items(q)[1].querySelector('.chat-history-title').click(); await q.sleep(900);
    const texts = [...q.w.document.querySelectorAll('#chatMessages .text-container')].map((x) => x.textContent).join('|');
    check('S5  fast switching: the last clicked chat wins, a late older response is ignored', texts.includes('research phones') && !texts.includes('hi there') && items(q)[1].classList.contains('active'), texts.slice(0, 60));

    // S6: stale cache is shown instantly, then silently updated if the server has newer messages
    q = await page(); await q.sleep(1200);
    const entry = q.w.siscaChat._cache.get(3); entry.messages = entry.messages.slice(); entry.ts -= 60000;   // copy: cache must not alias the mock's array
    const orig = MSGS[3].slice(); MSGS[3].push({ id: 99, role: 'assistant', content: 'newer message from another device', meta: null });
    items(q)[0].querySelector('.chat-history-title').click();
    const instant = q.w.document.querySelectorAll('#chatMessages .message').length;
    await q.sleep(150);
    const later = q.w.document.querySelectorAll('#chatMessages .message').length;
    MSGS[3].length = 0; orig.forEach((x) => MSGS[3].push(x));
    check('S6  stale cache: old copy appears instantly, newer server messages are merged in afterwards', instant === 2 && later === 3, instant + ' -> ' + later);

    // S7: after sending a message the cached copy is dropped (it lacks the new reply) and quietly re-fetched
    q = await page(); await q.sleep(1200);
    items(q)[0].querySelector('.chat-history-title').click(); await q.sleep(50);
    q.$('messageInput').value = 'one more'; q.$('chatForm').dispatchEvent(new q.w.Event('submit', { cancelable: true, bubbles: true })); await q.sleep(500);
    check('S7  after a reply the stale cache entry is dropped', !q.w.siscaChat._cache.has(3));
    await q.sleep(1500);
    check('S7b ...and re-fetched in the background so coming back is instant again', q.w.siscaChat._cache.has(3));

    // S8: chat deleted elsewhere -> friendly recovery, selection goes back
    q = await page({ wait: 100, missing: [2] });
    items(q)[0].querySelector('.chat-history-title').click(); await q.sleep(100);
    items(q)[1].querySelector('.chat-history-title').click(); await q.sleep(400);
    check('S8  opening a chat that no longer exists recovers (no stuck skeleton, selection restored)', !q.w.document.querySelector('.chat-skeleton') && items(q)[0].classList.contains('active') && !items(q)[1].classList.contains('active'));

    // S9: deleting a chat drops its cache; logout clears all
    q = await page(); await q.sleep(1200);
    items(q)[2].querySelector('.ch-delete').click(); await q.sleep(150);
    check('S9  deleting a chat removes it from the cache', !q.w.siscaChat._cache.has(1));
    await q.w.handleLogout(); await q.sleep(100);
    check('S9b logout clears the cache (no chat content left in memory)', q.w.siscaChat._cache.size === 0);
  }

  // ---- logout
  const p4 = await page();
  await p4.w.handleLogout(); await p4.sleep(100);
  check('F27 logout hides and empties the history', p4.$('chatHistorySection').hidden === true && p4.w.document.querySelectorAll('.chat-history-item').length === 0);
  check('F28 no page errors during the whole flow', p.errors.length === 0, p.errors.join(' | '));

  console.log(`\nSUMMARY: ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
