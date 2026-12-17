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
 document.body.classList.add('reader');
 document.querySelector('header').innerHTML=`<nav><div class="wordmark"><i>+</i><div>SHIFO<small>Documents</small></div></div><button id="lang" type="button"></button></nav>`;
 main.innerHTML=`<section class="access"><h1></h1><form>
 <div class="digits"><div aria-hidden="true"></div><input type="text" inputmode="numeric" autocomplete="one-time-code" aria-label="PIN" required maxlength="4"></div>
 <em role="alert"></em><button class="open" disabled></button></form>
 <button class="legacy" type="button"></button>
 <div class="explain"><svg viewBox="0 0 320 155" aria-hidden="true">
 <rect x="9" y="-8" width="143" height="154" rx="5" fill="white"/>
 <path stroke="#ccc" stroke-width="4" d="M20 2h103M20 16h121M20 22h121M20 28h121M20 34h44M20 40h121M20 46h121M20 52h121M20 58h105"/>
 <path stroke="#ccc" stroke-width="2" d="M20 119h68M20 124h75M20 129h65M20 134h75"/>
 <rect x="104" y="117" width="40" height="19" rx="3" fill="#eee"/>
 <text x="124" y="130" text-anchor="middle" font-size="11">ID</text>
 <path d="M111 118l26 17m0-17l-26 17" stroke="#ca4954" stroke-width="1.6"/>
 <rect x="191" y="96" width="104" height="39" rx="6" fill="#c1e3ff"/>
 <text x="243" y="122" text-anchor="middle" font-size="21" font-weight="bold">PIN ••••</text>
 </svg><p></p></div></section>`;
 const form=main.querySelector('form'),input=form.querySelector('input'),slots=input.previousElementSibling;
 const error=form.querySelector('em'),open=form.querySelector('button'),mode=main.querySelector('.legacy'),lang=document.querySelector('#lang');
 let ru=navigator.language.startsWith('ru'),busy=false;
 function refresh(){
  const length=input.maxLength;
  input.value=input.value.replace(/[^0-9]/g,'').slice(0,length);
  slots.innerHTML=Array.from({length},(_,i)=>'<span class="'+(i===Math.min(input.value.length,length-1)?'active':'')+'">'+(input.value[i]||'')+'</span>').join('');
  open.disabled=busy||input.value.length!==length;
  open.textContent=busy?'…':ru?'Открыть':'Ochish';
  input.readOnly=busy;mode.disabled=busy;
 }
 function translate(){
  document.documentElement.lang=ru?'ru':'uz';
  lang.textContent=ru?'🇷🇺':'🇺🇿';lang.setAttribute('aria-label',ru?'O‘zbekcha':'Русский');
  main.querySelector('h1').textContent=ru?'Введите PIN-код для просмотра документа':'Hujjatni ko‘rish uchun PIN-kodni kiriting';
  mode.textContent=input.maxLength===4?(ru?'Старый код из 6 цифр':'Eski 6 xonali kod'):(ru?'Код из 4 цифр':'4 xonali kod');
  main.querySelector('.explain p').textContent=ru?'Введите PIN от врача. Номер ID рядом с QR-кодом не подходит.':'Shifokor bergan PIN-kodni kiriting. QR yonidagi ID bilan hujjat ochilmaydi.';
  error.textContent='';refresh();
 }
 lang.onclick=()=>{ru=!ru;translate()};
 mode.onclick=()=>{input.maxLength=input.maxLength===4?6:4;input.value='';translate();input.focus()};
 input.oninput=()=>{error.textContent='';refresh()};
 input.onclick=()=>input.setSelectionRange(input.value.length,input.value.length);
 translate();
 form.onsubmit=async e=>{
  e.preventDefault();
  if(open.disabled)return;
  busy=true;refresh();error.textContent='';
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
  }catch(err){
   const invalid=err.name==='OperationError'||['403','404'].includes(err.message);
   error.textContent=invalid?(ru?'Неверный код или ссылка недействительна.':'Kod xato yoki havola yaroqsiz.'):(ru?'Ошибка загрузки. Повторите попытку.':'Hujjat ochilmadi. Qayta urinib ko‘ring.');
   busy=false;refresh();input.focus();input.select();
  }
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
 const issued=date.split('.').reverse().join('-');
 const age=Number(issued.slice(0,4))-Number(birth.slice(0,4))-Number(issued.slice(5)<birth.slice(5));
 const c=document.createElement('canvas');c.width=2382;c.height=3368;
 const g=c.getContext('2d');g.scale(4,4);g.fillStyle='white';g.fillRect(0,0,595.5,842);
 const font=(size,bold)=>(bold?'bold ':'')+size+'px Arial, "Liberation Sans", sans-serif';
 function text(s,x,y,size=10.5,bold=false,center=false,width=537,color='#000'){
  g.font=font(size,bold);g.textAlign=center?'center':'left';g.fillStyle=color;
  g.fillText(s,x,y,width);
 }
 const teal='#007c72';
 text('Tibbiyot muassasasi',117,58,9,true,true);
 text(clinic,117,78,9,false,true,178);
 g.fillStyle=teal;g.beginPath();g.arc(289.8,76.2,24,0,Math.PI*2);g.fill();
 g.fillStyle='white';g.fillRect(275.8,72.2,28,8);g.fillRect(285.8,62.2,8,28);
 text('SINOV NUSXASI',478,65,10,true,true,150,teal);
 text('Ta’lim olayotgan shaxslar uchun mehnatga layoqatsizlik ma’lumotnomasi',297.75,131.2,13.5,true,true);
 text('Ro‘yxatga olingan sana: '+date,297.75,146.7,13.5,true,true);
 text('№ DEMO-'+id,297.75,162.2,13.5,true,true);
 const label='Tibbiy muassasa nomi:  ';
 g.font=font(10.5,false);const lw=g.measureText(label).width;
 g.font=font(10.5,true);const cw=Math.min(530-lw,g.measureText(clinic).width);
 text(label,297.75-(lw+cw)/2,190.9);
 text(clinic,297.75+(lw-cw)/2,190.9,10.5,true,false,cw);
 text('(qaysi muassasa tomonidan berilgan)',297.75,203,10.5,false,true);
 const rows=[
 [108,['Vaqtincha mehnatga layoqatsiz fuqaro','haqidagi ma’lumotlar:',['F.I.Sh.',patient],['Jinsi',f(0)],['JShShIR',f(1)],['Yoshi',age+' yosh'],['Bemorga qarindoshligi',f(2)]],
 ['Bemor bola haqidagi ma’lumotlar:',...(f(3)==='–'?[['F.I.Sh.','–'],['Jinsi','–'],['JShShIR','–'],['Yoshi','– yosh']]:[[null,f(3)]])]],
 [34,[['Yashash manzili',f(4)]],[['Ish/o‘qish joyi',f(5)]]],
 [35,[['Biriktirilgan tibbiy muassasa',f(6)==='–'?clinic:f(6)]],[['Mehnatga layoqatsizlik sababi',f(7)]]],
 [46,[['Tashxis (KXT-10 kodi va nomi)',note]],[['Davolovchi shifokor F.I.Sh.',doctor],['Bo‘lim boshlig‘i',f(8)]]],
 [47,[['Yakuniy tashxis (KXT-10 kodi)',f(9)]],[['VMK raisining F.I.Sh.',f(10)]]],
 [58,['Yuqumli kasallikka chalingan bemor bilan','kontaktda bo‘lganligi haqidagi ma’lumotlar:',[null,f(11)]],['TIEK ma’lumotlari:',...(f(12)==='–'?['Ko‘rikdan o‘tgan sanasi:','Xulosa:','TIEK raisi F.I.Sh.:']:[[null,f(12)]])]],
 [35,[['Tartib',f(13)],['Tartib buzilganligi haqida qaydlar',f(14)]],[['Ishdan ozod etilgan kunlar',f(15)]]],
 [46,[['Vaqtincha boshqa ishga o‘tkazilsin',f(16)]],['Boshqa shahardan kelgan bemorga','mehnatga layoqatsizlik varaqasini berish',['uchun ruxsat etiladi',f(17)]]],
 [34,[['Ushbu ma’lumotnoma berilgan muassasa',f(18)]],[['Muassasa nomi',f(19)]]]
 ];
 function compose(parts,size){
  const lines=[];
  for(const part of parts){
   let line=[],width=0;
   const flush=()=>{if(line.length)lines.push(line);line=[];width=0};
   const spans=typeof part==='string'?[[part,true]]:[[part[0]?part[0]+':  ':'',true],[part[1],false]];
   for(const [value,bold] of spans){
    g.font=font(size,bold);
    for(const word of value.match(/\S+\s*/gu)||[]){
     const add=t=>{
      const w=g.measureText(t).width;
      if(width+w>229)flush();
      line.push([t,width,bold]);width+=w;
     };
     if(g.measureText(word).width>229){flush();for(const ch of word)add(ch)}
     else add(word);
    }
   }
   flush();
  }
  return lines;
 }
 let y=221.5;
 g.strokeStyle='#000';g.lineWidth=1;
 g.beginPath();
 for(const x of [28.5,55.5,296.5,323.5,565.5]){g.moveTo(x,221);g.lineTo(x,665)}
 for(const top of [221.5,329.5,363.5,398.5,444.5,491.5,549.5,584.5,630.5,664.5]){g.moveTo(28,top);g.lineTo(566,top)}
 g.stroke();
 rows.forEach(([height,...cells],r)=>{
  cells.forEach((parts,j)=>{
   text(r===0?['1','1a'][j]:String(r*2+j),34.4+j*268.5,y+height/2+4,10.5);
   let size=r===1?9:10.5, lines=compose(parts,size);
   while(size>3 && lines.length*size*1.15>height-8){size-=.25;lines=compose(parts,size)}
   lines.forEach((line,i)=>line.forEach(([t,dx,bold])=>text(t,61.4+j*268.5+dx,y+5+size+i*size*1.15,size,bold)));
  });y+=height;
 });
 const img=new Image();img.src=qr(location.href);await img.decode();
 const side=img.width<520?116:Math.min(150,Math.max(116,img.width/8*1.5));
 const left=Math.min(515.5-side/2,575-side);
 g.imageSmoothingEnabled=false;g.drawImage(img,left,739-side/2,side,side);
 g.fillStyle=teal;g.fillRect(30,709,14,4);g.fillRect(35,704,4,14);
 text('SHIFO',47,717,16,true,false,55,teal);
 text('Sinov nusxasi. Rasmiy hujjat sifatida amal qilmaydi.',30,730,8,true);
 text('PDF olish uchun QR-kodni skanerlang va alohida berilgan kodni kiriting.',30,739,8);
 text('Hujjat ID: DEMO-'+id,30,767,8);
 text('Yaratilgan sana: '+date,30,776,8);
 text('ID oxiri',left-34,724,8,false,true);
 text(id.slice(-4),left-34,747,24,true,true,56);
 const pdf=new jspdf.jsPDF();
 pdf.addImage(c.toDataURL(),'PNG',0,0,210,297,undefined,'FAST');
 const ru=document.documentElement.lang==='ru';
 main.innerHTML='<section class="viewer"><div><button type="button"></button><a download="Shifo.pdf"></a></div></section>';
 const view=main.querySelector('.viewer'),link=view.querySelector('a'),close=view.querySelector('button');
 link.textContent=ru?'Скачать PDF':'PDF yuklab olish';link.href=URL.createObjectURL(pdf.output('blob'));
 close.textContent=ru?'Закрыть':'Yopish';
 close.onclick=()=>{URL.revokeObjectURL(link.href);location.replace(location.href.split('#')[0]+location.hash);location.reload()};
 document.querySelector('#lang').hidden=true;
 c.setAttribute('aria-label',ru?'Документ':'Elektron hujjat');view.append(c);window.scrollTo(0,0);
}
