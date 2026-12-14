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

async function page({ loggedIn = true, listStatus = 200, confirmAnswer = true } = {}) {
  const calls = [];
  let convs = CONVS.map((c) => ({ ...c }));
  const errors = [];
  const vc = new VirtualConsole(); vc.on('jsdomError', (e) => errors.push(String(e.message || e).slice(0, 160)));
  const fetchMock = (url, opts = {}) => {
    const method = (opts.method || 'GET').toUpperCase();
    calls.push({ url, method, body: opts.body ? JSON.parse(opts.body) : null });
    const reply = (status, data) => Promise.resolve({ ok: status < 400, status, json: async () => data });
    let m;
    if (url === '/api/conversations' && method === 'GET') return listStatus === 200 ? reply(200, { conversations: convs }) : reply(listStatus, { error: 'Login required' });
    if ((m = url.match(/^\/api\/conversations\/(\d+)\/messages$/))) return MSGS[m[1]] ? reply(200, { messages: MSGS[m[1]] }) : reply(404, { error: 'nf' });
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
  await sleep(300);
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
  p3.w.eval('currentAbortController = new AbortController()');
  p3.w.document.querySelector('.chat-history-item .chat-history-title').click(); await p3.sleep(100);
  check('F26 cannot switch chats while Sisca is still answering', !p3.calls.some((c) => /\/messages$/.test(c.url)));

  // ---- logout
  const p4 = await page();
  await p4.w.handleLogout(); await p4.sleep(100);
  check('F27 logout hides and empties the history', p4.$('chatHistorySection').hidden === true && p4.w.document.querySelectorAll('.chat-history-item').length === 0);
  check('F28 no page errors during the whole flow', p.errors.length === 0, p.errors.join(' | '));

  console.log(`\nSUMMARY: ${pass}/${pass + fail} passed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
