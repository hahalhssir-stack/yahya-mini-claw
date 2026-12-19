import os, json, time, re, html, socket, ipaddress, urllib.request, urllib.parse, urllib.error
from html.parser import HTMLParser

TG = os.environ['TELEGRAM_TOKEN'].strip().removeprefix('bot')
MAX_BYTES = 512 * 1024
MAX_TEXT = 8000
UA = {'User-Agent': 'Mozilla/5.0 (compatible; YahyaAgent/1.0)', 'Accept': 'text/html,application/xhtml+xml,text/plain;q=0.9'}

def post(url, data, headers=None, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json', **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)

def tg(m, d=None):
    return post(f'https://api.telegram.org/bot{TG}/{m}', d or {})

# ---------- browsing tool (own browser: fetch + search, no logged-in sessions) ----------
def _check_public(host):
    """Block SSRF: refuse hostnames resolving to private/internal IPs."""
    if not host or host.lower() in ('localhost',) or host.lower().endswith(('.local', '.internal')):
        raise ValueError('blocked host')
    infos = socket.getaddrinfo(host, None)
    if not infos:
        raise ValueError('no dns')
    blocked = [ipaddress.ip_network(n) for n in (
        '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
        '172.16.0.0/12','192.0.0.0/29','192.168.0.0/16','240.0.0.0/4',
        '::/128','::1/128','64:ff9b:1::/48','100::/64','fc00::/7','fe80::/10','ff00::/8')]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in blocked):
            raise ValueError('blocked ip')

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

_opener = urllib.request.build_opener(_NoRedirect)

def fetch_url(url, timeout=15):
    """Fetch a public page safely: re-validates every redirect hop."""
    for _ in range(4):
        p = urllib.parse.urlparse(url)
        if p.scheme not in ('http', 'https'):
            raise ValueError('bad scheme')
        _check_public(p.hostname)
        req = urllib.request.Request(url, headers=UA)
        try:
            with _opener.open(req, timeout=timeout) as r:
                ctype = (r.headers.get('Content-Type') or '').lower()
                if ctype and not any(k in ctype for k in ('text/', 'json', 'xml')):
                    raise ValueError('not text: ' + ctype)
                raw = r.read(MAX_BYTES + 1)[:MAX_BYTES]
                charset = r.headers.get_content_charset() or 'utf-8'
                return url, raw.decode(charset, 'ignore')
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get('Location'):
                url = urllib.parse.urljoin(url, e.headers['Location'])
                continue
            raise
    raise ValueError('too many redirects')

class _Text(HTMLParser):
    SKIP = {'script', 'style', 'noscript', 'nav', 'footer', 'header', 'aside', 'form', 'svg', 'iframe'}
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.title, self._skip, self._in_title = [], '', 0, False
    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP: self._skip += 1
        if tag == 'title': self._in_title = True
        if tag in ('p', 'br', 'li', 'h1', 'h2', 'h3', 'tr'): self.parts.append('\n')
    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip: self._skip -= 1
        if tag == 'title': self._in_title = False
    def handle_data(self, d):
        if self._in_title: self.title += d
        elif not self._skip and d.strip(): self.parts.append(d.strip())

def read_page(url):
    """Open a link and return (final_url, title, readable_text capped)."""
    final, body = fetch_url(url)
    if '<html' in body[:2000].lower() or '<!doctype' in body[:2000].lower():
        t = _Text(); t.feed(body)
        text = re.sub(r'\n{3,}', '\n\n', '\n'.join(t.parts)).strip()
        return final, t.title.strip(), text[:MAX_TEXT]
    return final, '', body.strip()[:MAX_TEXT]

def search_web(query, n=5):
    """Free web search via DuckDuckGo HTML (no API key). Returns list of (title, url, snippet)."""
    q = urllib.parse.quote(query)
    try:
        _, body = fetch_url(f'https://www.bing.com/search?format=rss&q={q}')
        items = re.findall(r'<item><title>(.*?)</title><link>(.*?)</link><description>(.*?)</description>', body, re.S)
        if items:
            return [(html.unescape(re.sub('<[^>]+>','',t)).strip(), html.unescape(u).strip(), html.unescape(re.sub('<[^>]+>','',d)).strip()) for t,u,d in items[:n]]
    except Exception:
        pass
    for endpoint in (f'https://html.duckduckgo.com/html/?q={q}', f'https://lite.duckduckgo.com/lite/?q={q}'):
        try:
            _, body = fetch_url(endpoint)
        except Exception:
            continue
        results = []
        for m in re.finditer(r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', body, re.S):
            href = html.unescape(m.group(1))
            mm = re.search(r'uddg=([^&]+)', href)
            if mm: href = urllib.parse.unquote(mm.group(1))
            title = re.sub('<[^>]+>', '', html.unescape(m.group(2))).strip()
            results.append([title, href, ''])
        snips = [re.sub('<[^>]+>', '', html.unescape(s)).strip()
                 for s in re.findall(r'class="result__snippet"[^>]*>(.*?)</a>', body, re.S)]
        if not snips:
            snips = [re.sub('<[^>]+>', '', html.unescape(s)).strip()
                     for s in re.findall(r"class='result-snippet'[^>]*>(.*?)</td>", body, re.S)]
        if not results:  # lite endpoint format
            for m in re.finditer(r"""<a[^>]+href=["']([^"']+)["'][^>]*class=['"]result-link['"]>(.*?)</a>""", body, re.S):
                href = html.unescape(m.group(1))
                mm = re.search(r'uddg=([^&]+)', href)
                if mm: href = urllib.parse.unquote(mm.group(1))
                results.append([re.sub('<[^>]+>', '', html.unescape(m.group(2))).strip(), href, ''])
        for i, s in enumerate(snips[:len(results)]):
            results[i][2] = s
        if results:
            return [tuple(r) for r in results[:n]]
    return []

URL_RE = re.compile(r'https?://[^\s<>"\']+')
SEARCH_PREFIXES = ('/search ', '/browse ', 'قلب على ', 'قلّب على ', 'ابحث عن ', 'ابحث ', 'بحث على ', 'search ')

def browse_context(text):
    """Decide browsing: URL in message -> read it; search command/trigger -> web search.
    Returns (context_for_model, source_note) or (None, None)."""
    urls = URL_RE.findall(text)
    if urls:
        final, title, page = read_page(urls[0].rstrip(').,'))
        if not page:
            raise ValueError('empty page')
        return (f'محتوى الصفحة من الرابط ({title}):\n{page}', final)
    low = text.strip()
    for pre in SEARCH_PREFIXES:
        if low.lower().startswith(pre):
            query = low[len(pre):].strip()
            if URL_RE.match(query):
                return browse_context(query)
            hits = search_web(query)
            if not hits:
                raise ValueError('no search results')
            lines = [f'{i+1}. {t}\n{u}\n{s}' for i, (t, u, s) in enumerate(hits)]
            return ('نتائج بحث في الويب على: ' + query + '\n' + '\n\n'.join(lines), hits[0][1])
    return None, None


# ---------- real headless browser (Playwright/Chromium): click, type, submit, screenshot ----------
# Safety: fresh profile per session (no stored passwords/cookies), password fields refused,
# submit + irreversible-looking clicks need /confirm first, private IPs blocked, idle auto-close.
_sessions = {}
IRREVERSIBLE = ('pay', 'buy', 'purchase', 'delete', 'remove', 'send', 'submit', 'confirm order',
                'شراء', 'اشتري', 'دفع', 'ادفع', 'حذف', 'احذف', 'إرسال', 'ارسل', 'أرسل', 'تأكيد الطلب')

def _browser_available():
    try:
        import playwright  # noqa
        return True
    except Exception:
        return False

def _utc_now():
    return time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())

def _proof_caption(page):
    """Visible-proof caption generated by code (never by the model): URL | title | UTC time."""
    try:
        title = page.title().strip()
    except Exception:
        title = ''
    return f"🌐 المتصفح: {page.url} | {title or '(بلا عنوان)'} | {_utc_now()}"

def _with_proof(page, msg):
    """Attach a real screenshot + proof caption to a browser-action reply.
    If the screenshot fails, say so honestly instead of pretending proof exists."""
    caption = _proof_caption(page)
    try:
        photo = page.screenshot(type='jpeg', quality=70)
    except Exception as e:
        return (caption + '\n' + msg +
                f"\n⚠️ ما قدرتش نصاوب سكرين شوت كدليل ({type(e).__name__})، فهاد الجواب بلا دليل مرئي.", None)
    return (caption + '\n' + msg, photo)

def _launch_browser():
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    kw = {'headless': True, 'args': ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
                                     '--disable-extensions', '--mute-audio']}
    exe = os.environ.get('CHROMIUM_PATH')
    if exe:
        kw['executable_path'] = exe
    proxy = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy')
    if proxy:
        p = urllib.parse.urlparse(proxy)
        kw['proxy'] = {'server': f'{p.scheme}://{p.hostname}:{p.port}', 'bypass': 'localhost,127.0.0.1'}
        if p.username: kw['proxy']['username'] = urllib.parse.unquote(p.username)
        if p.password: kw['proxy']['password'] = urllib.parse.unquote(p.password)
    return pw, pw.chromium.launch(**kw)

def _new_page(browser):
    ctx = browser.new_context(viewport={'width': 900, 'height': 650},
                              user_agent='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36')
    page = ctx.new_page()
    page.set_default_timeout(20000)
    return page

def _session(chat_id):
    now = time.time()
    for cid in [c for c, s in _sessions.items() if now - s['used'] > 600]:
        _close_session(cid)
    s = _sessions.get(chat_id)
    if s:
        s['used'] = now
        return s
    if len(_sessions) >= MAX_SESSIONS:
        raise ValueError('max browser sessions')
    pw, browser = _launch_browser()
    s = {'pw': pw, 'browser': browser, 'page': _new_page(browser),
         'used': now, 'created': now, 'actions': 0, 'pending': None}
    _sessions[chat_id] = s
    return s

def _ephemeral_screenshot(url):
    """Screenshot a source page in a throwaway browser (search/read proof).
    Returns (proof_caption, photo_bytes); raises on any failure so callers can be honest."""
    p = urllib.parse.urlparse(url)
    if p.scheme not in ('http', 'https'):
        raise ValueError('bad scheme')
    _check_public(p.hostname)
    pw, browser = _launch_browser()
    try:
        page = _new_page(browser)
        page.goto(url, wait_until='domcontentloaded', timeout=30000)
        page.wait_for_timeout(800)
        return _proof_caption(page), page.screenshot(type='jpeg', quality=70)
    finally:
        try: browser.close()
        except Exception: pass
        try: pw.stop()
        except Exception: pass

def browser_status(chat_id):
    """/browser: is the browser open? Fresh screenshot proof if yes, clear 'closed' if no.
    Never creates a session just to report status."""
    s = _sessions.get(chat_id)
    if s and time.time() - s['used'] > 600:
        _close_session(chat_id)
        s = None
    if not s:
        return ('🌐 المتصفح مسدود دابا، ما كاينة حتى جلسة مفتوحة.\n'
                'صيفط /open رابط باش نفتحو، وغادي توصلك سكرين شوت بالرابط والوقت كدليل.', None)
    s['used'] = time.time()
    page = s['page']
    age = int(time.time() - s.get('created', s['used']))
    today = sum(1 for t in _guard['actions'] if time.time() - t < 86400)
    try:
        title = page.title().strip()
    except Exception:
        title = ''
    msg = (f"🌐 المتصفح مفتوح ✅\nالرابط: {page.url}\nالعنوان: {title or '(بلا عنوان)'}\n"
           f"عمر الجلسة: {age // 60} دقيقة و{age % 60} ثانية\n"
           f"إجراءات هاد الجلسة: {s.get('actions', 0)} | إجراءات اليوم: {today}")
    return _with_proof(page, msg)

def _close_session(chat_id):
    s = _sessions.pop(chat_id, None)
    if s:
        try: s['browser'].close()
        except Exception: pass
        try: s['pw'].stop()
        except Exception: pass

def _page_summary(page):
    try:
        text = page.inner_text('body')[:3000]
    except Exception:
        text = ''
    text = re.sub(r'\n{3,}', '\n\n', text).strip()
    return f"{page.title()}\n{page.url}\n\n{text}"

def _find(page, target):
    """Find by visible text first, then CSS selector."""
    for loc in (page.get_by_text(target, exact=False).first,
                page.get_by_role('button', name=target).first,
                page.get_by_role('link', name=target).first):
        try:
            if loc.count() and loc.is_visible():
                return loc
        except Exception:
            pass
    loc = page.locator(target).first
    if loc.count():
        return loc
    return None

_ELEMENTS_JS = r"""() => {
  const els = [...document.querySelectorAll('a,button,input,textarea,select,[role=button],[onclick]')];
  const out = [];
  for (const el of els) {
    const r = el.getBoundingClientRect(), st = getComputedStyle(el);
    if (r.width < 2 || r.height < 2 || st.visibility === 'hidden' || st.display === 'none') continue;
    const text = (el.innerText || el.value || el.placeholder || el.getAttribute('aria-label') || el.title || '').trim().replace(/\s+/g, ' ').slice(0, 80);
    const idx = out.length;
    el.setAttribute('data-yahya-idx', idx);
    out.push({i: idx, tag: el.tagName.toLowerCase(), type: el.getAttribute('type') || '',
              text: text, href: el.href || ''});
    if (out.length >= 60) break;
  }
  return out;
}"""

def _elements(page):
    """Fast DOM read: clickable elements with index+text, no screenshot needed to decide.
    Tags each element data-yahya-idx so /click <index> hits exactly that element."""
    try:
        return page.evaluate(_ELEMENTS_JS)
    except Exception:
        return []

def _elements_text(page):
    els = _elements(page)
    if not els:
        return '⚡ العناصر القابلة للضغط: حتى واحد ما بان في DOM'
    lines = []
    for e in els:
        label = e['text'] or '(بلا نص)'
        kind = e['tag'] + ('/' + e['type'] if e['type'] else '')
        lines.append(f"[{e['i']}] {kind} {label}")
    return '⚡ عناصر الصفحة (اضغط بالرقم: /click 3):\n' + '\n'.join(lines)

def browser_command(chat_id, text):
    """Returns (reply_text, photo_bytes_or_None) or None if not a browser command."""
    t = text.strip()
    low = t.lower()
    aliases = {'افتح ': '/open ', 'اضغط ': '/click ', 'اكتب ': '/type ', 'أكد': '/confirm',
               'تأكيد': '/confirm', 'إلغاء': '/cancel', 'سكرين': '/shot', 'صوّر': '/shot', 'سكر': '/close',
               'المتصفح': '/browser', 'حالة المتصفح': '/browser', 'العناصر': '/elements', 'عناصر': '/elements'}
    for a, c in aliases.items():
        if t == a.strip() or t.startswith(a):
            t = c + t[len(a):] if t.startswith(a) else c
            low = t.lower()
            break
    if not low.startswith(('/open', '/click', '/type', '/submit', '/confirm', '/cancel', '/shot', '/text', '/close', '/browser', '/elements')):
        return None
    if low.startswith('/browser'):
        if not _browser_available():
            return ('🌐 المتصفح مسدود وما مثبّتش في هاد النسخة (خاص Playwright/Chromium في Docker)، '
                    'فما كاين حتى دليل مرئي دابا.', None)
        return browser_status(chat_id)
    if not _browser_available():
        return ('المتصفح الحقيقي ما مثبّتش في هاد النسخة (خاص Playwright/Chromium في Docker). '
                'نقدر نقرا الروابط ونقلب في الويب دابا.', None)
    arg = t.split(' ', 1)[1].strip() if ' ' in t else ''
    try:
        if low.startswith('/close'):
            s0 = _sessions.get(chat_id)
            if not s0:
                return ('🌐 المتصفح كان مسدود أصلًا، ما كاينة حتى جلسة.', None)
            result = _with_proof(s0['page'], 'سديت المتصفح ✅ هادي آخر صفحة قبل ما نسد')
            _close_session(chat_id)
            return result
        s = _session(chat_id)
        s['actions'] = s.get('actions', 0) + 1
        page = s['page']
        if low.startswith('/open'):
            if not arg:
                return ('عطيني رابط: /open https://example.com', None)
            url = arg if arg.startswith('http') else 'https://' + arg
            p = urllib.parse.urlparse(url)
            if p.scheme not in ('http', 'https'):
                return ('غير روابط http/https', None)
            _check_public(p.hostname)
            page.goto(url, wait_until='domcontentloaded', timeout=30000)
            page.wait_for_timeout(800)
            return _with_proof(page, 'فتحت الصفحة ✅\n' + _page_summary(page)[:500] + '\n' + _elements_text(page)[:1800])
        if low.startswith('/elements'):
            return _with_proof(page, _elements_text(page)[:3200])
        if low.startswith('/text'):
            return _with_proof(page, _page_summary(page)[:3200])
        if low.startswith('/shot'):
            return _with_proof(page, 'سكرين شوت 📸 هادي الصفحة كيف ما هي دابا')
        if low.startswith('/cancel'):
            s['pending'] = None
            return _with_proof(page, 'تلغى الإجراء')
        if low.startswith('/confirm'):
            pend, s['pending'] = s['pending'], None
            if not pend:
                return _with_proof(page, 'ما كاين حتى إجراء كيتسنى التأكيد')
            kind, target = pend
            loc = _find(page, target) if target else page.locator('button[type=submit],input[type=submit]').first
            if loc is None or not loc.count():
                return _with_proof(page, 'ما لقيتش العنصر باش نكمل، شوف الصفحة في السكرين شوت')
            loc.click()
            page.wait_for_timeout(1200)
            return _with_proof(page, 'تم ✅\n' + _elements_text(page)[:1800])
        if low.startswith('/click'):
            if not arg:
                return ('عطيني رقم العنصر ولا نص الزر: /click 3 ولا /click تسجيل', None)
            if arg.isdigit():  # fast path: click by DOM element index, no screenshot reading
                els = _elements(page)
                idx = int(arg)
                el = next((e for e in els if e['i'] == idx), None)
                if el is None:
                    return _with_proof(page, f'ما كاينش عنصر برقم {idx}، هاهي العناصر:\n' + _elements_text(page)[:1800])
                if any(w in el['text'].lower() for w in IRREVERSIBLE):
                    s['pending'] = ('click', el['text'])
                    return _with_proof(page, f"هاد الضغطة يمكن تكون ما كترجعش: «{el['text']}». صيفط /confirm باش نكمل ولا /cancel")
                page.locator(f'[data-yahya-idx="{idx}"]').first.click()
                page.wait_for_timeout(1200)
                return _with_proof(page, f"ضغطت على [{idx}] {el['text']} ✅\n" + _elements_text(page)[:1800])
            if any(w in arg.lower() for w in IRREVERSIBLE):
                s['pending'] = ('click', arg)
                return _with_proof(page, f'هاد الضغطة يمكن تكون ما كترجعش: «{arg}». صيفط /confirm باش نكمل ولا /cancel')
            loc = _find(page, arg)
            if loc is None:
                return _with_proof(page, f'ما لقيتش «{arg}» في الصفحة، هاهي العناصر:\n' + _elements_text(page)[:1800])
            loc.click()
            page.wait_for_timeout(1200)
            return _with_proof(page, 'ضغطت ✅\n' + _elements_text(page)[:1800])
        if low.startswith('/type'):
            # /type selector | text   OR   /type text (first visible input)
            if '|' in arg:
                sel, value = [x.strip() for x in arg.split('|', 1)]
                loc = _find(page, sel)
            else:
                value = arg
                loc = page.locator('input:not([type=hidden]):not([type=password]), textarea').first
            if not value:
                return ('شنو نكتب؟ /type النص ولا /type selector | النص', None)
            if loc is None or not loc.count():
                return _with_proof(page, 'ما لقيتش خانة الكتابة، شوف الصفحة في السكرين شوت')
            if (loc.get_attribute('type') or '').lower() == 'password':
                return _with_proof(page, 'ما كنکتبش في خانات كلمة السر 🔒 دخلها نتا براسك في حسابك')
            loc.click()
            loc.fill(value)
            return _with_proof(page, f'كتبت «{value}» ✍️ شوفها في السكرين شوت، وصيفط /submit باش نرسل (غادي نطلب التأكيد)')
        if low.startswith('/submit'):
            s['pending'] = ('submit', arg)
            return _with_proof(page, 'غادي نرسل هاد النموذج اللي في السكرين شوت. صيفط /confirm باش نكمل ولا /cancel باش نلغي')
    except Exception as e:
        msg = f'وقع مشكل في المتصفح: {type(e).__name__}، عاود ولا جرّب /open من جديد'
        s0 = _sessions.get(chat_id)
        if s0 and s0['page'].url not in ('about:blank', ''):
            return _with_proof(s0['page'], msg)
        return (msg, None)
    return None


# ---------- supervision guardrails (Muse the father watches: no hallucination, no runaway) ----------
OWNER_ID = int(os.environ['OWNER_ID']) if os.environ.get('OWNER_ID','').strip().isdigit() else None
RATE_PER_MIN = int(os.environ.get('RATE_PER_MIN', '10'))
RATE_PER_HOUR = int(os.environ.get('RATE_PER_HOUR', '60'))
DAILY_ACTION_CAP = int(os.environ.get('DAILY_ACTION_CAP', '200'))
MAX_SESSIONS = int(os.environ.get('MAX_SESSIONS', '2'))
_guard = {'stopped': False, 'actions': [], 'log': []}  # actions: timestamps; log: (ts, user, kind, detail, result)

def _log(user_id, kind, detail, result):
    ts = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())
    entry = (ts, user_id, kind, str(detail)[:120], result)
    _guard['log'].append(entry)
    del _guard['log'][:-200]
    try:
        with open('agent-actions.log', 'a', encoding='utf-8') as f:
            f.write(' | '.join(str(x) for x in entry) + '\n')
    except Exception:
        pass

def _is_owner(user_id):
    return OWNER_ID is None or user_id == OWNER_ID

def check_action(user_id, kind, detail=''):
    """Gate every browser/search action. Returns refusal text or None if allowed (and logs it)."""
    if not _is_owner(user_id):
        _log(user_id, kind, detail, 'blocked:not-owner')
        return 'هاد الوكيل خاص بيحيى بوحدو، ما نقدرش ننفد أوامرك 🔒'
    if _guard['stopped']:
        _log(user_id, kind, detail, 'blocked:stopped')
        return 'الوكيل موقّف بأمر يحيى ⛔ صيفط /resume باش نرجع نخدم'
    now = time.time()
    _guard['actions'] = [t for t in _guard['actions'] if now - t < 86400]
    if len(_guard['actions']) >= DAILY_ACTION_CAP:
        _log(user_id, kind, detail, 'blocked:daily-cap')
        return f'وصلت للحد اليومي ({DAILY_ACTION_CAP} إجراء) ⛔ غادي نرجع غدا'
    if sum(1 for t in _guard['actions'] if now - t < 3600) >= RATE_PER_HOUR:
        _log(user_id, kind, detail, 'blocked:hour-rate')
        return 'بزاف ديال الإجراءات في ساعة وحدة، تسنى شوية ⏳'
    if sum(1 for t in _guard['actions'] if now - t < 60) >= RATE_PER_MIN:
        _log(user_id, kind, detail, 'blocked:min-rate')
        return 'بشوية عليا 😅 بزاف ديال الأوامر في دقيقة، تسنى شوية'
    _guard['actions'].append(now)
    _log(user_id, kind, detail, 'ok')
    return None

# ---------- model: free-tier fallback chain (Gemini -> Groq -> OpenRouter free) ----------
# Keys only from env vars; providers with a missing key are skipped. On 429/quota/5xx/
# timeout/auth failure the next provider is tried automatically. If all fail, Yahya gets
# an honest message instead of an invented answer.
OPENROUTER_MODEL = 'openrouter/free'
_last_provider = {'name': None}

class AllProvidersFailed(Exception):
    pass

def _call_gemini(prompt, key):
    out = post('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent',
               {'contents': [{'parts': [{'text': prompt}]}]}, {'x-goog-api-key': key}, timeout=30)
    return out['candidates'][0]['content']['parts'][0]['text']

def _call_openai_compat(url, model, prompt, key):
    out = post(url, {'model': model, 'messages': [{'role': 'user', 'content': prompt}]},
               {'Authorization': 'Bearer ' + key}, timeout=30)
    return out['choices'][0]['message']['content']

# (name, label, env var, caller) in strength order
PROVIDERS = [
    ('gemini', 'Gemini Flash (Google)', 'GEMINI_API_KEY', _call_gemini),
    ('groq', 'Groq gpt-oss-120b', 'GROQ_API_KEY',
     lambda prompt, key: _call_openai_compat('https://api.groq.com/openai/v1/chat/completions',
                                             'openai/gpt-oss-120b', prompt, key)),
    ('openrouter', 'OpenRouter free', 'OPENROUTER_API_KEY',
     lambda prompt, key: _call_openai_compat('https://openrouter.ai/api/v1/chat/completions',
                                             OPENROUTER_MODEL, prompt, key)),
]

def _retryable(e):
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (401, 403, 408, 409, 425, 429) or e.code >= 500
    return isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError,
                          KeyError, IndexError, TypeError, ValueError))

def ask_model(prompt, user_id=None):
    tried = 0
    for name, _label, env, caller in PROVIDERS:
        key = (os.environ.get(env) or '').strip()
        if not key:
            continue  # provider not configured: skip
        tried += 1
        try:
            ans = caller(prompt, key)
            if not ans or not str(ans).strip():
                raise ValueError('empty answer')
        except Exception as e:
            code = getattr(e, 'code', type(e).__name__)
            _log(user_id, 'model', name, f'failed:{code}')
            if _retryable(e):
                continue
            raise
        _last_provider['name'] = name
        _log(user_id, 'model', name, 'ok')
        return ans
    raise AllProvidersFailed(f'no free provider answered (tried {tried})')

def models_report():
    lines = ['النماذج المجانية (بالترتيب):']
    for i, (name, label, env, _c) in enumerate(PROVIDERS, 1):
        configured = 'مضبوط ✅' if (os.environ.get(env) or '').strip() else f'ناقص ❌ (زيد {env} في Railway)'
        lines.append(f'{i}. {label}: {configured}')
    lines.append('آخر نموذج جاوب: ' + (_last_provider['name'] or 'حتى واحد باقي'))
    return '\n'.join(lines)

_BROWSE_VERBS = ('دخل', 'ادخل', 'أدخل', 'تصفح', 'افتح', 'فتح', 'قلب في', 'قلّب في')
_CLAIM_RE = re.compile(r'(?:دخلت|تصفحت|فتحت|زرت|شفت|لقيت)[^\n]{0,25}?(?:يوتيوب|youtube|المتصفح|الموقع|الصفحة)', re.I)

def natural_browse_url(text):
    """«دخل ليوتيوب» in plain Darija -> a real URL to open with proof, instead of the
    model hallucinating that it browsed. Returns None if no concrete site is named."""
    t = text.strip()
    low = t.lower()
    if not any(v in t for v in _BROWSE_VERBS):
        return None
    if 'يوتيوب' in t or 'youtube' in low:
        m = re.search(r'(?:على|عن)\s+(.+)$', t)
        if m and any(v in t for v in ('قلب', 'قلّب', 'ابحث', 'بحث')):
            q = m.group(1).strip(' ؟?')
            if q:
                return 'https://www.youtube.com/results?search_query=' + urllib.parse.quote(q)
        return 'https://www.youtube.com'
    m = re.search(r'\b([a-z0-9-]+\.(?:com|net|org|ma|io|co)(?:/[^\s]*)?)', low)
    if m:
        return 'https://' + m.group(1)
    return None

SYSTEM = ('أنت وكيل يحيى الثاني، وMuse هو الأب المشرف عليك. جاوب بالدارجة المغربية قصير ومفيد بلا مبالغة. '
          'قواعد صارمة ضد الهلوسة: عمرك تخترع معلومة ولا رابط ولا ثمن ولا نتيجة. '
          'فرّق بين المؤكد والتخمين: إلا ما كنتيش متأكد قول «ما عرفتش» بصراحة. '
          'إلا عطيتك محتوى صفحة ولا نتائج بحث، جاوب غير من داك المحتوى وذكر رابط المصدر في الآخر، '
          'وإلا ما كانش كافي قولها بصراحة بلا ما تكمل من راسك. '
          'عمرك تقول بلي درتي شي إجراء ولا نجح إلا إلا أكداتو الأداة فعلًا. '
          'إلا سولك يحيى على خبر ولا ثمن ولا معلومة جديدة وما عندكش مصدر من الويب، قول ما قدرتش نتحقق دابا. '
          'عمرك تقول «دخلت» ولا «تصفحت» ولا «فتحت يوتيوب/المتصفح» ولا «شفت في الموقع» إلا إلا كان عندك في هاد الرسالة '
          'محتوى ويب فعلي جابتو أداة التصفح مع رابط مصدر 🌐؛ إلا ما عندكش قول بصراحة «ما تصفحتش» وطلب /open رابط ولا /search كلمة. '
          'الدليل المرئي (سكرين شوت 🌐 بالرابط والعنوان والوقت) كيتصاوب من الكود ماشي من عندك، فعمرك تدعي بلي صيفطتي سكرين شوت.')

def handle(text, chat_id=0, user_id=None):
    if text.strip() in ('/start', '/help'):
        return (('أنا وكيل يحيى، وعندي متصفح حقيقي خاص بيا 🌐\n'
                '• /open رابط = كنفتح الصفحة\n'
                '• /click رقم ولا نص الزر = كنضغط (⚡ بالرقم من لائحة العناصر)\n'
                '• /elements = لائحة عناصر الصفحة القابلة للضغط بلا سكرين شوت\n'
                '• /type النص = كنکتب في الخانة\n'
                '• /submit ثم /confirm = كنرسل بعد تأكيدك\n'
                '• /shot = سكرين شوت، /text = نص الصفحة، /close = نسد\n'
                '• /browser = حالة المتصفح (مفتوح/مسدود) مع سكرين شوت دليل\n'
                'كل إجراء في المتصفح كتوصلك معاه سكرين شوت 🌐 بالرابط والعنوان والوقت، باش تتأكد بعينيك ما كنهلوسش\n'
                '• /search كلمة = كنقلب في الويب، ولا صيفط رابط ونجاوبك عليه\n'
                '• /stop = توقيف فوري، /resume = رجوع، /log = سجل الإجراءات، /whoami = رقمك\n'
                '• /models = النماذج المجانية المضبوطة وآخر واحد جاوب\n'
                '• /phone = حالة الهاتف، /ptree = عناصر شاشة الهاتف ⚡، /ptaptext النص = اضغط بالاسم، /ptap x y، /pshot 📱'), None)
    cmd = text.strip().lower()
    if cmd in ('/whoami', 'شكون أنا'):
        return (f'رقمك في تيليغرام: {user_id}\nحطو في Railway كمتغير OWNER_ID باش غير نتا تقدر تأمرني.', None)
    if cmd in ('/stop', 'وقف'):
        if not _is_owner(user_id):
            return ('غير يحيى يقدر يوقفني 🔒', None)
        _guard['stopped'] = True
        for cid in list(_sessions): _close_session(cid)
        _phone['queue'] = [c for c in _phone['queue'] if c['status'] not in ('pending','sent')]
        _phone_log('stop: queue cleared', 'ok')
        _log(user_id, 'stop', '', 'ok')
        return ('توقفت ⛔ المتصفح تسد والتحكم في الهاتف تحبس والإجراءات محبوسة حتى تصيفط /resume', None)
    if cmd in ('/resume', 'كمل الخدمة'):
        if not _is_owner(user_id):
            return ('غير يحيى يقدر يرجعني 🔒', None)
        _guard['stopped'] = False
        _log(user_id, 'resume', '', 'ok')
        return ('رجعت نخدم ✅', None)
    if cmd == '/models':
        if not _is_owner(user_id):
            return ('غير يحيى يقدر يشوف النماذج 🔒', None)
        return (models_report(), None)
    if cmd == '/log':
        if not _is_owner(user_id):
            return ('غير يحيى يقدر يشوف السجل 🔒', None)
        if not _guard['log']:
            return ('السجل خاوي، ما درت حتى إجراء باقي', None)
        lines = [f"{ts} | {kind} | {detail} | {result}" for ts, _u, kind, detail, result in _guard['log'][-20:]]
        return ('آخر الإجراءات (UTC):\n' + '\n'.join(lines), None)
    if cmd in ('/browser', 'المتصفح', 'حالة المتصفح'):
        if not _is_owner(user_id):
            return ('غير يحيى يقدر يشوف حالة المتصفح 🔒', None)
        _log(user_id, 'browser-status', '', 'ok')
        return browser_command(chat_id, '/browser')
    pc = phone_command(text, user_id)
    if pc is not None:
        return pc
    if _guard['stopped'] and cmd.startswith(('/open','/click','/type','/submit','/confirm','/search','/browse','/elements')):
        return ('الوكيل موقّف بأمر يحيى ⛔ صيفط /resume باش نرجع نخدم', None)
    if cmd.startswith(('/open','/click','/type','/submit','/confirm','/shot','/text','/elements')):
        refusal = check_action(user_id, 'browser', text.strip()[:80])
        if refusal:
            return (refusal, None)
    bc = browser_command(chat_id, text)
    if bc is not None:
        return bc
    nb = natural_browse_url(text)
    if nb:
        refusal = check_action(user_id, 'browser', '/open ' + nb)
        if refusal:
            return (refusal, None)
        return browser_command(chat_id, '/open ' + nb)
    if (any(v in text for v in _BROWSE_VERBS)
            and any(w in text for w in ('المتصفح', 'الويب', 'موقع'))
            and not URL_RE.search(text)):
        return ('ما تصفحت والو باقي 🌐 عطيني رابط محدد: /open https://example.com ولا /search كلمة، '
                'وملي نتصفح فعلًا غادي توصلك سكرين شوت بالرابط والعنوان والوقت كدليل.', None)
    needs_web = any(k in text for k in ('أخبار','اخبار','آخر المستجدات','ثمن','سعر','شحال كيسوى')) or 'news' in text.lower() or 'price' in text.lower()
    browse_text = text
    if needs_web and not URL_RE.search(text) and not any(text.strip().lower().startswith(p) for p in SEARCH_PREFIXES):
        browse_text = '/search ' + text.strip()
    if URL_RE.search(browse_text) or any(browse_text.strip().lower().startswith(p) for p in SEARCH_PREFIXES):
        refusal = check_action(user_id, 'search/read', browse_text.strip()[:80])
        if refusal:
            return (refusal, None)
    try:
        ctx, source = browse_context(browse_text)
    except Exception:
        _log(user_id, 'search/read', browse_text.strip()[:80], 'failed')
        return ('ما قدرتش نفتح الرابط ولا نقلب دابا، وما غاديش نخترع جواب. عاود بعد شوية ولا تأكد من الرابط', None)
    if needs_web and not ctx:
        return ('ما قدرتش نتحقق من الويب دابا، وما غاديش نخترع معلومة. عاود بعد شوية', None)
    if ctx:
        prompt = SYSTEM + '\n\n' + ctx + '\n\nسؤال يحيى: ' + text
    else:
        prompt = SYSTEM + '\n\nسؤال: ' + text
    try:
        ans = ask_model(prompt, user_id).strip()
    except AllProvidersFailed:
        return ('سالاو الحدود المجانية ديال النماذج كاملين دابا، عاود من بعد', None)
    except Exception:
        return ('وقع مشكل مؤقت، عاود بعد شوية', None)
    photo = None
    if ctx and source:
        if source not in ans:
            ans += '\n\nالمصدر: ' + source
        ans = f'🌐 دليل التصفح: {source} | {_utc_now()}\n' + ans
        if _browser_available():
            try:
                caption, photo = _ephemeral_screenshot(source)
                ans = caption + '\n' + ans
            except Exception as e:
                ans += (f"\n⚠️ ما قدرتش نصاوب سكرين شوت لصفحة المصدر ({type(e).__name__})، "
                        'الدليل هنا هو رابط المصدر لفوق.')
        else:
            ans += '\n⚠️ المتصفح المرئي ما مثبّتش في هاد النسخة، الدليل هنا هو رابط المصدر لفوق بلا سكرين شوت.'
    elif _CLAIM_RE.search(ans):
        _log(user_id, 'hallucination-claim', ans[:80], 'blocked')
        ans = ('⚠️ تنبيه: ما تصفحتش فعلًا في هاد الرسالة وما كاين حتى دليل 🌐، فما تتيقش أي ادعاء تصفح '
               'في الجواب لتحت. صيفط /open رابط ولا /search كلمة وغادي يوصلك الدليل المرئي.\n\n' + ans)
    return (ans[:4000], photo)

# ---------- phone control (Muse the father/admin supervises; Yahya confirms sensitive) ----------
# Yahya's Android app (وكيل الهاتف) polls this server over HTTPS with a secret token he
# sets himself (PHONE_TOKEN in Railway + same token typed in the app; never hardcoded).
# Owner-only Telegram commands queue phone actions; every executed action must return a
# screenshot proof to Telegram (📱 caption) — no screenshot, no claim it happened.
# Muse-as-admin: append JSON lines {"action":"tap","x":..,"y":..} to ADMIN_QUEUE_FILE
# (default admin-commands.jsonl); they are ingested into the same queue + log.
import threading, base64, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PHONE_TOKEN = os.environ.get('PHONE_TOKEN', '').strip()
ADMIN_TOKEN = os.environ.get('ADMIN_TOKEN', '').strip()
ADMIN_QUEUE_FILE = os.environ.get('ADMIN_QUEUE_FILE', 'admin-commands.jsonl')
PHONE_ACTIONS = {'tap', 'swipe', 'type', 'screenshot', 'open_app', 'back', 'home', 'recents', 'tree', 'tap_text'}
SENSITIVE_ACTIONS = {'send_message', 'install_app', 'payment', 'delete', 'settings_change'}
_phone = {'queue': [], 'results': {}, 'last_seen': 0, 'device': ''}  # queue: dicts id/action/params/sensitive/status/ts/source

def _phone_log(detail, result):
    _log(OWNER_ID, 'phone', detail, result)
    try:
        with open('phone-actions.log', 'a', encoding='utf-8') as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} | {detail} | {result}\n")
    except Exception:
        pass

def queue_phone(action, params=None, source='telegram', sensitive=False):
    """Validate + enqueue one phone action. Returns (cmd_id, error_text)."""
    if action not in PHONE_ACTIONS and action not in SENSITIVE_ACTIONS:
        return None, f'إجراء هاتف غير مسموح: {action} ⛔'
    if _guard['stopped']:
        return None, 'الوكيل موقّف ⛔ التحكم في الهاتف محبوس حتى /resume'
    if len([c for c in _phone['queue'] if c['status'] in ('pending', 'sent')]) >= 20:
        return None, 'طابور الهاتف عامر (20) ⛔ تسنى التنفيذ'
    cmd = {'id': uuid.uuid4().hex[:12], 'action': action, 'params': params or {},
           'sensitive': bool(sensitive or action in SENSITIVE_ACTIONS),
           'status': 'pending', 'ts': time.time(), 'source': source}
    _phone['queue'].append(cmd)
    _phone_log(f"{source} queue {action} {cmd['id']}" + (' SENSITIVE' if cmd['sensitive'] else ''), 'queued')
    return cmd['id'], None

def _ingest_admin_file():
    try:
        if not os.path.exists(ADMIN_QUEUE_FILE):
            return
        with open(ADMIN_QUEUE_FILE, encoding='utf-8') as f:
            lines = [l.strip() for l in f if l.strip()]
        if not lines:
            return
        open(ADMIN_QUEUE_FILE, 'w').close()
        for line in lines:
            try:
                d = json.loads(line)
                queue_phone(d.get('action', ''), d.get('params') or {}, source='claude-admin',
                            sensitive=bool(d.get('sensitive')))
            except Exception as e:
                _phone_log('admin-file bad line', type(e).__name__)
    except Exception:
        pass

def phone_status():
    seen = _phone['last_seen']
    ago = f"{int(time.time() - seen)} ثانية" if seen else 'عمرو ما اتصل'
    pend = len([c for c in _phone['queue'] if c['status'] in ('pending', 'sent')])
    return (f"📱 الهاتف: {'متصل' if seen and time.time() - seen < 30 else 'غير متصل'} "
            f"(آخر اتصال قبل {ago}) | الجهاز: {_phone['device'] or '؟'} | في الطابور: {pend} | "
            f"PHONE_TOKEN {'مضبوط ✅' if PHONE_TOKEN else 'ناقص ❌ زيدو في Railway'}")

def send_photo(chat_id, caption, photo):
    boundary = '----yahya' + str(int(time.time()))
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{chat_id}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="caption"\r\n\r\n{caption[:900]}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="shot.jpg"\r\n'
            'Content-Type: image/jpeg\r\n\r\n').encode() + photo + f'\r\n--{boundary}--\r\n'.encode()
    req = urllib.request.Request(f'https://api.telegram.org/bot{TG}/sendPhoto', data=body,
                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
    with urllib.request.urlopen(req, timeout=60) as r:
        r.read()

class _PhoneHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _body(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or b'{}')
        except Exception:
            return {}
    def _authed(self):
        return bool(PHONE_TOKEN) and self.headers.get('X-Phone-Token', '') == PHONE_TOKEN
    def do_GET(self):
        if self.path == '/health':
            return self._json(200, {'ok': True, 'phone': bool(PHONE_TOKEN)})
        if self.path == '/admin/log' and ADMIN_TOKEN and self.headers.get('X-Admin-Token', '') == ADMIN_TOKEN:
            return self._json(200, {'status': phone_status(),
                                    'queue': _phone['queue'][-20:], 'results': list(_phone['results'].values())[-20:]})
        return self._json(404, {'error': 'not found'})
    def do_POST(self):
        if not self._authed():
            return self._json(401, {'error': 'bad token'})
        d = self._body()
        if self.path == '/phone/poll':
            _phone['last_seen'] = time.time()
            _phone['device'] = str(d.get('device', ''))[:60]
            _ingest_admin_file()
            if _guard['stopped']:
                return self._json(200, {'stopped': True, 'commands': []})
            cmds = [c for c in _phone['queue'] if c['status'] == 'pending']
            for c in cmds:
                c['status'] = 'sent'
            return self._json(200, {'stopped': False, 'commands': cmds})
        if self.path == '/phone/result':
            _phone['last_seen'] = time.time()
            cid, ok, detail = str(d.get('id', '')), bool(d.get('ok')), str(d.get('detail', ''))[:200]
            cmd = next((c for c in _phone['queue'] if c['id'] == cid), None)
            if cmd:
                cmd['status'] = 'done' if ok else 'failed'
            _phone['results'][cid] = {'id': cid, 'ok': ok, 'detail': detail, 'ts': time.time()}
            _phone_log(f"result {cmd['action'] if cmd else '?'} {cid} {detail}", 'ok' if ok else 'failed')
            # visible proof to Yahya: screenshot with 📱 caption, or honest no-proof warning
            if OWNER_ID:
                cap = (f"📱 الهاتف: {cmd['action'] if cmd else cid} | {'نجح ✅' if ok else 'فشل ❌'} {detail} | {_utc_now()}")
                shot = d.get('screenshot_b64') or ''
                try:
                    if shot:
                        send_photo(OWNER_ID, cap[:900], base64.b64decode(shot))
                        if len(cap) > 900:  # element list etc.: full text too, photo is the proof
                            tg('sendMessage', {'chat_id': OWNER_ID, 'text': cap[:4000]})
                    else:
                        tg('sendMessage', {'chat_id': OWNER_ID,
                                           'text': cap + '\n⚠️ بلا سكرين شوت دليل، ما نأكدش التنفيذ بعينيك.'})
                except Exception:
                    pass
            return self._json(200, {'ok': True})
        return self._json(404, {'error': 'not found'})

def start_phone_server():
    port = int(os.environ.get('PORT', '0') or 0)
    if not port:
        return None
    srv = ThreadingHTTPServer(('0.0.0.0', port), _PhoneHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

def phone_command(text, user_id):
    """Owner-only /phone /ptap /pswipe /ptype /pshot /popen /pback /phome. None if not a phone command."""
    t = text.strip()
    low = t.lower()
    if not low.startswith(('/phone', '/ptaptext', '/ptree', '/ptap', '/pswipe', '/ptype', '/pshot', '/popen', '/pback', '/phome')):
        return None
    if not _is_owner(user_id):
        _log(user_id, 'phone', t[:80], 'blocked:not-owner')
        return ('غير يحيى يقدر يتحكم في الهاتف 🔒', None)
    parts = t.split(maxsplit=1)
    cmd, arg = parts[0].lower(), (parts[1] if len(parts) > 1 else '')
    if cmd == '/phone':
        return (phone_status() + '\n• /ptree عناصر الشاشة ⚡ • /ptaptext النص اضغط بالاسم • /ptap x y • /pswipe x1 y1 x2 y2 • /ptype النص • /pshot • /popen اسم الحزمة • /pback • /phome\n'
                'كل إجراء كيوصلك معاه سكرين شوت 📱 كدليل، والحساس كيطلب تأكيدك في الهاتف.', None)
    refusal = check_action(user_id, 'phone', t[:80])
    if refusal:
        return (refusal, None)
    try:
        if cmd == '/ptree':
            action, params = 'tree', {}
        elif cmd == '/ptaptext':
            if not arg.strip():
                return ('عطيني نص العنصر: /ptaptext الإعدادات', None)
            action, params = 'tap_text', {'text': arg.strip()}
        elif cmd == '/ptap':
            x, y = arg.split(); action, params = 'tap', {'x': int(x), 'y': int(y)}
        elif cmd == '/pswipe':
            x1, y1, x2, y2 = arg.split()
            action, params = 'swipe', {'x1': int(x1), 'y1': int(y1), 'x2': int(x2), 'y2': int(y2)}
        elif cmd == '/ptype':
            action, params = 'type', {'text': arg}
        elif cmd == '/pshot':
            action, params = 'screenshot', {}
        elif cmd == '/popen':
            action, params = 'open_app', {'package': arg.strip()}
        elif cmd == '/pback':
            action, params = 'back', {}
        else:
            action, params = 'home', {}
    except Exception:
        return ('صيغة غلاطة. مثال: /ptree ولا /ptaptext الإعدادات ولا /ptap 540 1200', None)
    cid, err = queue_phone(action, params, source='telegram')
    if err:
        return (err, None)
    online = _phone['last_seen'] and time.time() - _phone['last_seen'] < 30
    return (f'📱 تسجل {action} في الطابور ({cid})' +
            ('، الهاتف متصل وغادي ينفد ويصيفط السكرين شوت دليل.' if online
             else '، ولكن الهاتف غير متصل دابا — غادي يتنفد ملي يتصل التطبيق.'), None)


def _set_commands():
    cmds = [('start', '🌐 البداية والمساعدة'), ('browser', '🌐 حالة المتصفح + سكرين شوت دليل'),
            ('open', '🌐 افتح رابط في المتصفح'), ('click', '🌐 اضغط برقم العنصر ولا بالنص'), ('elements', '⚡ عناصر الصفحة القابلة للضغط'),
            ('type', '🌐 اكتب في خانة'), ('submit', '🌐 أرسل النموذج (بتأكيد)'),
            ('confirm', '🌐 أكد الإجراء'), ('shot', '🌐 سكرين شوت الصفحة'),
            ('search', '🌐 قلب في الويب'), ('text', '🌐 نص الصفحة'),
            ('close', '🌐 سد المتصفح'), ('stop', '⛔ توقيف فوري'),
            ('resume', '✅ رجوع للخدمة'), ('log', 'سجل الإجراءات'),
            ('models', 'النماذج المجانية'), ('whoami', 'رقمك في تيليغرام'),
            ('phone', '📱 حالة الهاتف'), ('ptree', '⚡ عناصر شاشة الهاتف'), ('ptaptext', '📱 اضغط عنصر الهاتف بالاسم'), ('ptap', '📱 اضغط في الهاتف x y'),
            ('pshot', '📱 سكرين شوت الهاتف'), ('ptype', '📱 اكتب في الهاتف')]
    try:
        tg('setMyCommands', {'commands': [{'command': c, 'description': d} for c, d in cmds]})
    except Exception:
        pass
    try:
        tg('setChatMenuButton', {'menu_button': {'type': 'commands'}})
    except Exception:
        pass

def main():
    start_phone_server()
    _set_commands()
    offset = 0
    while True:
        try:
            for u in tg('getUpdates', {'offset': offset, 'timeout': 25}).get('result', []):
                offset = u['update_id'] + 1
                m = u.get('message') or {}
                t, c = m.get('text'), (m.get('chat') or {}).get('id')
                if not t or not c:
                    continue
                try: tg('sendChatAction', {'chat_id': c, 'action': 'typing'})
                except Exception: pass
                reply, photo = handle(t, c, (m.get('from') or {}).get('id'))
                if photo:
                    boundary = '----yahya' + str(int(time.time()))
                    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{c}\r\n'
                            f'--{boundary}\r\nContent-Disposition: form-data; name="caption"\r\n\r\n{reply[:900]}\r\n'
                            f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="shot.jpg"\r\n'
                            'Content-Type: image/jpeg\r\n\r\n').encode() + photo + f'\r\n--{boundary}--\r\n'.encode()
                    req = urllib.request.Request(f'https://api.telegram.org/bot{TG}/sendPhoto', data=body,
                                                 headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
                    with urllib.request.urlopen(req, timeout=60) as r:
                        r.read()
                    if len(reply) > 900:  # caption was truncated: send full text too
                        tg('sendMessage', {'chat_id': c, 'text': reply[:4000]})
                else:
                    tg('sendMessage', {'chat_id': c, 'text': reply})
        except Exception as e:
            print(type(e).__name__, getattr(e, 'code', ''), flush=True)
            time.sleep(5)

if __name__ == '__main__':
    main()
