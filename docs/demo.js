function showRules(uid){
 if(!/^[a-zA-Z0-9_-]{1,128}$/.test(uid))throw Error();
 const rules="rules_version = '2';\nservice cloud.firestore {\n match /databases/{database}/documents {\n  match /shifoV1/{id} {\n   allow create: if request.auth != null\n    && request.auth.uid == 'STAFF_UID'\n    && id.matches('[A-Za-z0-9_-]{43}')\n    && request.resource.data.keys().hasOnly(['box','expires'])\n    && request.resource.data.box is bytes\n    && request.resource.data.box.size() < 16384\n    && request.resource.data.expires is timestamp\n    && request.resource.data.expires > request.time\n    && request.resource.data.expires <= request.time + duration.value(721,'h');\n   allow get: if resource.data.expires > request.time;\n  }\n }\n}\n".replace('STAFF_UID',uid);
 main.innerHTML=`<section style="max-width:690px;margin:auto">
 <h1>Firestore qoidalari</h1>
 <p>Bu qoidalar faqat hozir kirgan hisobga sinov hujjatlarini yaratish huquqini beradi. Hisobni Firebase Console → Authentication → Users orqali tekshiring.</p>
 <p>1. Qoidalarni nusxalang. 2. Firebase’da Rules bo‘limini oching. 3. Faqat boshlang‘ich yopiq qoidalar bo‘lsa, ularni almashtiring va <b>Publish</b> tugmasini bosing. Boshqa ilova qoidalari bo‘lsa, ularni o‘chirmang.</p>
 <textarea readonly aria-label="Firestore qoidalari" rows="12" style="font:13px monospace;white-space:pre"></textarea>
 <button type="button">Qoidalarni nusxalash</button>
 <a href="https://console.firebase.google.com/project/dmed-6645b/firestore/databases/-default-/rules" target="_blank" rel="noopener noreferrer">Firebase Rules ↗</a>
 <a href="?firebase">Shifokor kabinetiga kirish</a>
 <p>Sinovda faqat uydirma ma’lumotlardan foydalaning. Havola 30 kun amal qiladi. PIN urinishlari cheklanmagan.</p></section>`;
 const box=main.querySelector('textarea'),button=main.querySelector('button');
 box.value=rules;
 button.onclick=async()=>{
  try{await navigator.clipboard.writeText(rules);button.textContent='Nusxalandi ✓'}
  catch{box.select();button.textContent='Ctrl+C orqali nusxalang'}
 };
}
const config = location.hash.startsWith('#/') || (!location.hash && ['?firebase','?setup'].includes(location.search)) ? window.shifoConfig : null;
const encode64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
function newPin(){
 let n;
 do{n=crypto.getRandomValues(new Uint32Array(1))[0]}while(n>=4294960000);
 return String(n%10000).padStart(4,'0');
}
async function api({data,id,pin},token){
 if(data){
  id=encode64(random(16));
  pin=newPin();
 }
 if(!/^[A-Za-z0-9_-]{22}$/.test(id)||!/^(?:\d{4}|\d{6})$/.test(pin))throw Error('404');
 const salt=enc.encode(id);
 const key=await derive(pin,salt);
 const path=pin.length===4 ? encode64(new Uint8Array(await subtle.deriveBits({name:"PBKDF2",salt:enc.encode("shifo/lookup/"+id),iterations:600000,hash:"SHA-256"},await subtle.importKey("raw",enc.encode(pin),"PBKDF2",false,["deriveBits"]),256))) : encode64(new Uint8Array(await subtle.digest('SHA-256',enc.encode('shifo/v1/'+id+'/'+pin))));
 const base='https://firestore.googleapis.com/v1/projects/'+config.projectId+'/databases/(default)/documents/shifoV1';
 if(data){
  if(!token)throw Error('403');
  const iv=random(12);
  const encrypted=await subtle.encrypt({name:'AES-GCM',iv,additionalData:salt},key,enc.encode(JSON.stringify(data)));
  const fields={box:{bytesValue:btoa(String.fromCharCode(...iv,...new Uint8Array(encrypted)))},expires:{timestampValue:new Date(Date.now()+30*86400000).toISOString()}};
  const r=await fetch(base+'?documentId='+path,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({fields})});
  if(!r.ok)throw Error(String(r.status));
  return {id,pin};
 }
 const r=await fetch(base+'/'+path,{cache:'no-store'});
 if(!r.ok)throw Error('404');
 const fields=(await r.json()).fields;
 if(Date.parse(fields.expires.timestampValue)<=Date.now())throw Error('404');
 const box=Uint8Array.from(atob(fields.box.bytesValue),c=>c.charCodeAt(0));
 const plain=await subtle.decrypt({name:'AES-GCM',iv:box.slice(0,12),additionalData:salt},key,box.slice(12));
 return {data:JSON.parse(new TextDecoder().decode(plain))};
}
const main=document.querySelector('main'), enc=new TextEncoder(), subtle=crypto.subtle;
const random=n=>crypto.getRandomValues(new Uint8Array(n));
async function derive(pin,salt){
 const key=await subtle.importKey('raw',enc.encode(pin),'PBKDF2',false,['deriveKey']);
 return subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},key,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
function qr(url){
 const q=qrcode(0,url.length<=72?'Q':'M'); q.addData(url); q.make();
 return renderCode(q);
}
window.onhashchange=()=>location.reload();
if(location.hash){
 main.innerHTML='<section class="center"><h1>Sinov ma’lumotnomasi</h1><p>4 xonali kodni kiriting. Eski hujjatlar uchun 6 xonali kod ham ishlaydi.</p><form><input required type="password" aria-label="Kod" inputmode="numeric" pattern="[0-9]{4}([0-9]{2})?" maxlength="6" placeholder="••••"><em></em><button>PDF yuklab olish ↓</button></form></section>';
 document.querySelector('form').onsubmit=async e=>{
  e.preventDefault();
  const error=document.querySelector('em');
  error.textContent='';
  try{
   if(location.hash.startsWith('#/')){
    const {data}=await api({id:location.hash.slice(2),pin:document.querySelector('input').value});
    return await download(data);
   }
   const bytes=Uint8Array.from(atob(location.hash.slice(1).replaceAll('-','+').replaceAll('_','/')),ch=>ch.charCodeAt(0));
   const iv=bytes.slice(0,12);
   const key=await derive(document.querySelector('input').value,iv);
   const plain=await subtle.decrypt({name:'AES-GCM',iv},key,bytes.slice(12));
   await download(JSON.parse(new TextDecoder().decode(plain)));
  }catch(err){error.textContent=({'429':'15 daqiqaga bloklandi.','403':'Kod noto‘g‘ri.','404':'Kod yoki havola xato, muddati tugagan yoki baza ulanmagan.'})[err.message] || (err.name==='OperationError'?'Kod noto‘g‘ri yoki havola buzilgan.':'PDF yaratilmadi. Havolani tekshiring.')}
 }
}else{
 let token;
 if(!config)main.querySelector('aside').insertAdjacentHTML('beforeend','<a href="?firebase">Firebase orqali kirish</a>');
 if(config){
  const form=main.querySelector('form');
  form.hidden=true;
  main.querySelector('h1+p').textContent='Sinov uchun faqat uydirma ma’lumot kiriting.';
  main.querySelector('aside p:last-of-type').textContent='Havola 30 kun amal qiladi.';
  const login=document.createElement('form');
  login.innerHTML='<h2>Shifokor kabineti</h2><p>Firebase · Faqat sinov ma’lumotlari</p><label>Email<input type="email" required autocomplete="username"></label><label>Parol<input type="password" required autocomplete="current-password"></label><em></em><button>Kirish</button>';
  const setup=location.search==='?setup';
  if(setup){
   main.querySelector('h1').textContent='Firebase sozlamalari';
   login.querySelector('p').textContent='Firebase Authentication → Users bo‘limida yaratgan shifokor hisobi bilan kiring. Sayt shu hisob uchun qoidalarni tayyorlaydi.';
  }else login.insertAdjacentHTML('beforeend','<a href="?setup">Firestore qoidalarini tayyorlash</a>');
  form.after(login);
  login.onsubmit=async e=>{
   e.preventDefault();
   try{
    const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(config.apiKey),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:login.elements[0].value,password:login.elements[1].value,returnSecureToken:true})});
    if(!response.ok)throw Error();
    const account=await response.json();
    if(setup)return showRules(account.localId);
    token=account.idToken;
    login.remove();form.hidden=false;
   }catch{login.querySelector('em').textContent='Email, parol va Firebase Authentication sozlamalarini tekshiring.'}
  };
 }
 document.querySelector('input[type=date]').max=new Date().toISOString().slice(0,10);
 document.querySelector('form').onsubmit=async e=>{
  e.preventDefault();
  const data=[...new FormData(e.target).values()].map(v=>v.trim().replace(/\s+/g,' '));
  if(data.slice(0,5).some(v=>!v))return alert('Barcha maydonlarni to‘ldiring.');
  data.push(new Date().toLocaleDateString("ru-RU"),Array.from(random(4),n=>n.toString(16).padStart(2,"0")).join("").toUpperCase());
  let pin,url;
  if(config){
   const button=e.target.querySelector('button');
   button.disabled=true;
   try{
    const result=await api({data},token);
    pin=result.pin;url=location.origin+location.pathname+'#/'+result.id;
   }catch{button.disabled=false;return alert('Saqlanmadi. Hisob huquqini va ulanishni tekshiring.')}
  }else{
  const iv=random(12);
  pin=newPin();
  const key=await derive(pin,iv);
  const cipher=await subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(data)));
  url=location.href.split('#')[0]+'#'+btoa(String.fromCharCode(...iv,...new Uint8Array(cipher))).replaceAll('+','-').replaceAll('/','_');
  if(url.length>2100)return alert('QR-kodga sig‘madi. Qo‘shimcha maydonlar yoki xulosani qisqartiring.');
  }
  main.innerHTML='<section class="center"><h1>QR-kod tayyor</h1><img style="width:100%;image-rendering:pixelated" alt="QR-kod"><p>Kodni alohida bering. Sahifa yopilgach kodni qayta ko‘rib bo‘lmaydi.</p><strong></strong><a target="_blank" rel="noopener">Hujjatni ochish ↗</a><a href="./">Yangi ma’lumotnoma</a></section>';
  main.querySelector('img').src=qr(url);
  main.querySelector('strong').textContent=pin;
  main.querySelector('a').href=url;
  if(config)main.querySelector('a:last-child').href='?firebase';
 }
}
const labels=['Jinsi','JShShIR (faqat sinov)','Qarindoshligi','Bemor bola haqidagi ma’lumotlar','Yashash manzili','Ish yoki o‘qish joyi','Biriktirilgan muassasa','Layoqatsizlik sababi','Bo‘lim boshlig‘i','Yakuniy tashxis','VMK raisi','Yuqumli bemor bilan muloqot','TIEK ma’lumotlari','Tartib','Tartib buzilishi','Ishdan ozod etilgan kunlar','Boshqa ishga o‘tkazish','Boshqa shahar uchun ruxsat','Muassasa turi','Muassasa nomi'];
const extra=document.querySelector('#extra');
if(extra) labels.forEach((name,i)=>{
 const label=document.createElement('label');
 label.textContent=name;
 const input=document.createElement('input');
 input.name='field'+i;input.maxLength=80;
 label.append(input);extra.append(label);
});
function renderCode(q){
 const n=q.getModuleCount(),c=document.createElement('canvas');
 c.width=c.height=(n+8)*8;
 const g=c.getContext('2d');
 function rect(x,y,w,h,r,color='black'){
  g.fillStyle=color;
  g.beginPath();g.roundRect(x,y,w,h,r);g.fill();
 }
 rect(0,0,c.width,c.height,0,'white');
 for(let y=0;y<n;y++)for(let x=0;x<n;x++){
  if(!q.isDark(y,x)||(x<7&&y<7)||(x>=n-7&&y<7)||(x<7&&y>=n-7))continue;
  const a=32+x*8,b=32+y*8;
  rect(a,b,8,8,n>65?2:4);
  if(x+1<n&&q.isDark(y,x+1))rect(a+4,b,8,8,0);
  if(y+1<n&&q.isDark(y+1,x))rect(a,b+4,8,8,0);
 }
 for(const [x,y] of [[32,32],[32+(n-7)*8,32],[32,32+(n-7)*8]]){
  rect(x,y,56,56,18);
  rect(x+8,y+8,40,40,11,'white');
  rect(x+16,y+16,24,24,7);
 }
 const m=c.width/2,d=n>=37&&n<=45?36:20;
 rect(m-d,m-d,d*2,d*2,6,'white');
 const s=d===36?28:16;
 rect(m-s,m-s/4,s*2,s/2,3,'#0964b9');
 rect(m-s/4,m-s,s/2,s*2,3,'#009eae');
 return c.toDataURL();
}
async function download(values){
 const [patient,birth,clinic,doctor,note]=values;
 const date=values.length===6?values[5]:values.at(-2),id=values.length===6?'DEMO':values.at(-1);
 const f=i=>values.length===6?'–':values[i+5]||'–';
 const now=new Date(),born=new Date(birth+'T00:00:00');
 const age=now.getFullYear()-born.getFullYear()-Number(now.toISOString().slice(5,10)<birth.slice(5));
 const c=document.createElement('canvas');c.width=2320;c.height=3280;
 const g=c.getContext('2d');g.scale(4,4);g.fillStyle='white';g.fillRect(0,0,580,820);
 function text(s,x,y,size=10,bold=false,center=false,width=526,color='#101010'){
  g.font=(bold?'bold ':'')+size+'px Arial';g.textAlign=center?'center':'left';g.fillStyle=color;
  g.fillText(s,x,y,width);
 }
 const teal='#007c72';
 text('Tibbiyot muassasasi',116,56,9,true,true);
 text(clinic,116,69,9,false,true,188);
 g.fillStyle=teal;g.beginPath();g.arc(290,73,22,0,Math.PI*2);g.fill();
 g.fillStyle='white';g.fillRect(277,69,26,8);g.fillRect(286,60,8,26);
 text('SINOV NUSXASI',468,65,10,true,true,150,teal);
 text('Ta’lim olayotgan shaxslar uchun mehnatga layoqatsizlik ma’lumotnomasi',290,127,13,true,true);
 text('Ro‘yxatga olingan sana: '+date,290,142,13,true,true);
 text('№ DEMO-'+id,290,157,13,true,true);
 text('Tibbiy muassasa nomi:  '+clinic,290,185,10,true,true,495);
 text('(qaysi muassasa tomonidan berilgan)',290,197,10,false,true);
 const rows=[
 [105,['Vaqtincha mehnatga layoqatsiz fuqaro','haqidagi ma’lumotlar:',['F.I.Sh.',patient],['Jinsi',f(0)],['JShShIR',f(1)],['Yoshi',age+' yosh'],['Bemorga qarindoshligi',f(2)]],
 ['Bemor bola haqidagi ma’lumotlar:',[null,f(3)]]],
 [34,[['Yashash manzili',f(4)]],[['Ish/o‘qish joyi',f(5)]]],
 [34,[['Biriktirilgan tibbiy muassasa',f(6)==='–'?clinic:f(6)]],[['Mehnatga layoqatsizlik sababi',f(7)]]],
 [44,[['Tashxis (KXT-10 kodi va nomi)',note]],[['Davolovchi shifokor F.I.Sh.',doctor],['Bo‘lim boshlig‘i',f(8)]]],
 [46,[['Yakuniy tashxis (KXT-10 kodi)',f(9)]],[['VMK raisining F.I.Sh.',f(10)]]],
 [57,['Yuqumli kasallikka chalingan bemor bilan','kontaktda bo‘lganligi haqidagi ma’lumotlar:',[null,f(11)]],['TIEK ma’lumotlari:',[null,f(12)]]],
 [34,[['Tartib',f(13)],['Tartib buzilganligi haqida qaydlar',f(14)]],[['Ishdan ozod etilgan kunlar',f(15)]]],
 [45,[['Vaqtincha boshqa ishga o‘tkazilsin',f(16)]],['Boshqa shahardan kelgan bemorga','mehnatga layoqatsizlik varaqasini berish','uchun ruxsat etiladi:',[null,f(17)]]],
 [33,[['Ushbu ma’lumotnoma berilgan muassasa',f(18)]],[['Muassasa nomi',f(19)]]]
 ];
 function cell(parts,x,y,h,size){
  let dy=0;
  for(const item of parts){
   let dx=0;
   for(const [s,b] of typeof item==='string'?[[item,true]]:[[item[0]?item[0]+':  ':'',true],[item[1],false]]){
    g.font=(b?'bold ':'')+size+'px Arial';
    for(const word of s.split(/(?<=\s)/)){
     if(dx&&dx+g.measureText(word).width>224){dy+=size*1.1;dx=0}
     for(const ch of word){
      const w=g.measureText(ch).width;
      if(dx+w>224){dy+=size*1.1;dx=0}
      if(x)text(ch,x+dx,y+dy+size,size,b);
      dx+=w;
     }
    }
   }
   dy+=size*1.1;
  }
  return dy;
 }
 let y=215;
 g.lineWidth=.85;
 rows.forEach(([height,...cells],r)=>{
  for(const x of [27,54,289,316,551]){g.beginPath();g.moveTo(x,y);g.lineTo(x,y+height);g.stroke()}
  g.strokeRect(27,y,524,height);
  cells.forEach((parts,j)=>{
   text(r===0?['1','1a'][j]:String(r*2+j),40+j*262,y+height/2+3,10,false,true);
   let size=10.2;
   while(size>3&&cell(parts,0,0,height,size)>height-5)size-=.2;
   cell(parts,59+j*262,y+2,height,size);
  });y+=height;
 });
 const img=new Image();img.src=qr(location.href);await img.decode();
 const side=Math.min(156,Math.max(112,img.width/8*1.5));
 g.imageSmoothingEnabled=false;g.drawImage(img,555-side,653,side,side);
 text('✚ SHIFO',28,700,16,true,false,120,teal);
 text('Sinov nusxasi. Rasmiy hujjat sifatida amal qilmaydi.',28,717,9,true);
 text('PDF olish uchun QR-kodni skanerlang va alohida berilgan kodni kiriting.',28,730,9);
 text('Hujjat ID: DEMO-'+id,28,751,8);
 text('Yaratilgan sana: '+date,28,762,8);
 text('ID oxiri',518-side,697,8,false,true);
 text(id.slice(-4),518-side,724,21,true,true,55);
 const pdf=new jspdf.jsPDF();
 pdf.addImage(c.toDataURL(),'PNG',0,0,210,297,undefined,'FAST');
 pdf.save('Shifo-sinov.pdf');
}
