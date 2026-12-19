import os,json,time,urllib.request
TG=os.environ['TELEGRAM_TOKEN'].strip().removeprefix('bot');GK=os.environ['GEMINI_API_KEY']
def post(url,data,headers=None):
 req=urllib.request.Request(url,data=json.dumps(data).encode(),headers={'Content-Type':'application/json',**(headers or {})})
 with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)
def browse(q):
 import urllib.parse,re
 url=q if q.startswith('http') else 'https://html.duckduckgo.com/html/?q='+urllib.parse.quote(q)
 req=urllib.request.Request(url,headers={'User-Agent':'Mozilla/5.0'})
 with urllib.request.urlopen(req,timeout=30) as r:html=r.read().decode('utf-8','ignore')
 text=re.sub('<[^>]+>',' ',html);return re.sub(r'\s+',' ',text)[:6000]
def tg(m,d=None):return post(f'https://api.telegram.org/bot{TG}/{m}',d or {})
offset=0
while True:
 try:
  for u in tg('getUpdates',{'offset':offset,'timeout':25}).get('result',[]):
   offset=u['update_id']+1;m=u.get('message') or {};t=m.get('text');c=(m.get('chat') or {}).get('id')
   if not t or not c:continue
   if t.startswith('/browse '):
    try:ans=browse(t[8:])[:3500]
    except Exception:ans='ما قدرتش نفتح الرابط'
    tg('sendMessage',{'chat_id':c,'text':ans});continue
   try:
    out=post('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent',{'contents':[{'parts':[{'text':'أنت وكيل يحيى الثاني. جاوب بالدارجة المغربية قصير ومفيد. سؤال: '+t}]}]},{'x-goog-api-key':GK})
    ans=out['candidates'][0]['content']['parts'][0]['text']
   except Exception:ans='وقع مشكل مؤقت، عاود بعد شوية'
   tg('sendMessage',{'chat_id':c,'text':ans[:4000]})
 except Exception as e:print(type(e).__name__,getattr(e,'code',''),flush=True);time.sleep(5)
