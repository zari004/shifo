import os, secrets, sqlite3, time, hmac, io, base64
from datetime import date
from flask import Flask, request, render_template, abort, send_file
from cryptography.fernet import Fernet
import qrcode
from reportlab.pdfgen.canvas import Canvas
from reportlab.pdfbase import pdfmetrics as fonts
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.utils import ImageReader

app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=32768
base=os.getenv('BASE_URL','http://localhost:8000').rstrip('/')
password=os.environ['STAFF_PASSWORD'].encode()
if len(password)<12: raise ValueError("Kamida 12 belgi kerak")
os.umask(0o077)
os.makedirs('private',exist_ok=True)
if not os.path.exists('private/key'):
    with open('private/key','xb') as f: f.write(Fernet.generate_key())
key=open('private/key','rb').read()
cipher=Fernet(key)
def digest(s): return hmac.digest(key,s.encode(),'sha256')
def db(): return sqlite3.connect('private/data.db')
with db() as c:
    c.execute('CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY,pin BLOB,pdf BLOB,expires REAL,tries INTEGER,unlock REAL)')
fonts.registerFont(TTFont('D',os.getenv('FONT','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')))
def document(data,qr,number):
    buf=io.BytesIO()
    p=Canvas(buf,pagesize=(595,842))
    def line(x,y,s,size=12,color='#193750'):
        p.setFillColor(color)
        p.setFont('D',size)
        p.drawString(x,y,s)
    line(44,780,'TIBBIY MA’LUMOTNOMA',23)
    line(44,748,'№ '+number+'    /    '+date.today().strftime('%d.%m.%Y'),12,'#00796d')
    p.drawImage(ImageReader(qr),421,680,135,135)
    y=644
    for label,value in zip(['Tibbiyot muassasasi','Bemor','Tug‘ilgan sana','Shifokor','Tibbiy xulosa'],data):
        line(44,y,label,10,'#00796d')
        y-=21
        row=''
        for ch in value+'\n':
            if ch=='\n' or fonts.stringWidth(row+ch,'D',12)>505:
                line(44,y,row)
                y-=17
                row=''
            if ch!='\n': row+=ch
        y-=15
    line(44,70,'QR-kodni skanerlang va alohida berilgan 6 xonali kodni kiriting.',10)
    line(44,49,'Sinov nusxasi • Elektron imzo bilan tasdiqlanmagan',10,'#00796d')
    p.save()
    return cipher.encrypt(buf.getvalue())

@app.after_request
def protect(r):
    r.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff'})
    return r

@app.route('/',methods=['GET','POST'])
def staff():
    a=request.authorization
    if not a or a.username!='admin' or not hmac.compare_digest((a.password or '').encode(),password):
        return '',401,{'WWW-Authenticate':'Basic realm="Klinika"'}
    if request.method=='GET': return render_template('index.html')
    if request.headers.get('Origin')!=base: abort(403)
    data=[' '.join(request.form[k].split()) for k in ['clinic','patient','birth','doctor','note']]
    try:
        born=date.fromisoformat(data[2])
        if born>date.today(): raise ValueError
        data[2]=born.strftime('%d.%m.%Y')
    except ValueError: return 'Tug‘ilgan sanani tekshiring',400
    if any(not v or len(v)>n for v,n in zip(data,[80,80,10,80,600])): abort(400)
    token=secrets.token_urlsafe(24)
    pin=f'{secrets.randbelow(1000000):06d}'
    url=base+'/d/'+token
    qr=io.BytesIO()
    qrcode.make(url).save(qr,format='PNG')
    pdf=document(data,qr,token[:10])
    with db() as c:
        c.execute('DELETE FROM docs WHERE expires<?',(time.time(),))
        c.execute('INSERT INTO docs VALUES(?,?,?,?,0,0)',(token,digest(token+pin),pdf,time.time()+30*86400))
    return render_template('index.html',pin=pin,url=url,qr=base64.b64encode(qr.getvalue()).decode())

@app.route('/d/<token>',methods=['GET','POST'])
def download(token):
    def page(error=''): return render_template('index.html',patient=True,error=error)
    if request.method=='GET': return page()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        now=time.time()
        row=c.execute('SELECT pin,tries,unlock FROM docs WHERE id=? AND expires>?',(token,now)).fetchone()
        if not row: return page('Havola yaroqsiz yoki muddati tugagan.'),404
        pin,n,unlock=row
        if unlock>now: return page('Urinishlar ko‘p. 15 daqiqadan keyin qayta urinib ko‘ring.'),429
        if not hmac.compare_digest(pin,digest(token+request.form.get('pin',''))):
            n+=1
            c.execute('UPDATE docs SET tries=?,unlock=? WHERE id=?',(n%5,now+900 if n>=5 else 0,token))
            return page('Kod noto‘g‘ri.' if n<5 else '15 daqiqaga bloklandi.'),403
        pdf=c.execute('SELECT pdf FROM docs WHERE id=?',(token,)).fetchone()[0]
        c.execute('UPDATE docs SET tries=0 WHERE id=?',(token,))
    return send_file(io.BytesIO(cipher.decrypt(pdf)),mimetype='application/pdf',as_attachment=True,download_name='malumotnoma.pdf')

if __name__=='__main__': app.run(port=8000)
