import os,json,time,urllib.request
TG=os.environ['TELEGRAM_TOKEN'].strip().removeprefix('bot');GK=os.environ['GEMINI_API_KEY']
def post(url,data,headers=None):
 req=urllib.request.Request(url,data=json.dumps(data).encode(),headers={'Content-Type':'application/json',**(headers or {})})
 with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)
def tg(m,d=None):return post(f'https://api.telegram.org/bot{TG}/{m}',d or {})
offset=0
while True:
 try:
  for u in tg('getUpdates',{'offset':offset,'timeout':25}).get('result',[]):
   offset=u['update_id']+1;m=u.get('message') or {};t=m.get('text');c=(m.get('chat') or {}).get('id')
   if not t or not c:continue
   try:
    out=post('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent',{'contents':[{'parts':[{'text':'أنت وكيل يحيى الثاني. جاوب بالدارجة المغربية قصير ومفيد. سؤال: '+t}]}]},{'x-goog-api-key':GK})
    ans=out['candidates'][0]['content']['parts'][0]['text']
   except Exception:ans='وقع مشكل مؤقت، عاود بعد شوية'
   tg('sendMessage',{'chat_id':c,'text':ans[:4000]})
 except Exception as e:print(type(e).__name__,getattr(e,'code',''),flush=True);time.sleep(5)
