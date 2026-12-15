import os,secrets,base64,re,subprocess,io
os.environ.update(STAFF_PASSWORD=secrets.token_hex(16),BASE_URL='http://localhost:8000')
from app import app,base
from PIL import Image
import zxingcpp
c=app.test_client()
assert c.get('/').status_code==401
r=c.post('/',auth=('admin',os.environ['STAFF_PASSWORD']),headers={'Origin':base},data=dict(patient='Sinov Bemor',clinic='Sinov',doctor='Sinov',birth='2000-03-22',note='Ko‘rik natijasi'))
s=r.get_data(as_text=True)
pin=re.search('<strong>(.*?)</strong>',s)[1]
def scan(b): return zxingcpp.read_barcode(Image.open(io.BytesIO(b))).text
url=scan(base64.b64decode(re.search('base64,([^"]+)',s)[1]))
assert c.get(url).status_code==200
assert c.post(url,data=dict(pin='bad')).status_code==403
pdf=c.post(url,data=dict(pin=pin)).data
assert pdf.startswith(b'%PDF')
assert scan(subprocess.check_output(['pdftoppm','-singlefile','-png','-'],input=pdf))==url
for _ in range(5): assert c.post(url,data=dict(pin='bad')).status_code==403
assert c.post(url,data=dict(pin=pin)).status_code==429
print('OK')
