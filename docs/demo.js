const main=document.querySelector('main'), enc=new TextEncoder(), subtle=crypto.subtle;
const random=n=>crypto.getRandomValues(new Uint8Array(n));
async function derive(pin,salt){
 const key=await subtle.importKey('raw',enc.encode(pin),'PBKDF2',false,['deriveKey']);
 return subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},key,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
function qr(url){
 const q=qrcode(0,'M'); q.addData(url); q.make();
 return q.createDataURL(6,24);
}
window.onhashchange=()=>location.reload();
if(location.hash){
 main.innerHTML='<section class="center"><h1>Sinov ma’lumotnomasi</h1><p>6 xonali maxfiy kodni kiriting.</p><form><input required type="password" aria-label="Kod" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="••••••"><em></em><button>PDF yuklab olish ↓</button></form></section>';
 document.querySelector('form').onsubmit=async e=>{
  e.preventDefault();
  const error=document.querySelector('em');
  error.textContent='';
  try{
   const bytes=Uint8Array.from(atob(location.hash.slice(1).replaceAll('-','+').replaceAll('_','/')),ch=>ch.charCodeAt(0));
   const iv=bytes.slice(0,12);
   const key=await derive(document.querySelector('input').value,iv);
   const plain=await subtle.decrypt({name:'AES-GCM',iv},key,bytes.slice(12));
   await download(JSON.parse(new TextDecoder().decode(plain)));
  }catch(err){error.textContent=err.name==='OperationError'?'Kod noto‘g‘ri yoki havola buzilgan.':'PDF yaratilmadi. Havolani tekshiring.'}
 }
}else{
 document.querySelector('input[type=date]').max=new Date().toISOString().slice(0,10);
 document.querySelector('form').onsubmit=async e=>{
  e.preventDefault();
  const data=[...new FormData(e.target).values()].map(v=>v.trim().replace(/\s+/g,' '));
  if(data.some(v=>!v))return alert('Barcha maydonlarni to‘ldiring.');
  data.push(new Date().toLocaleDateString('uz-UZ'));
  const pin=Array.from(random(6),n=>n%10).join(''), iv=random(12);
  const key=await derive(pin,iv);
  const cipher=await subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(data)));
  const url=location.href.split('#')[0]+'#'+btoa(String.fromCharCode(...iv,...new Uint8Array(cipher))).replaceAll('+','-').replaceAll('/','_');
  if(url.length>2100)return alert('Xulosani qisqartiring.');
  main.innerHTML='<section class="center"><h1>QR-kod tayyor</h1><img style="width:100%;image-rendering:pixelated" alt="QR-kod"><p>Kodni alohida bering. Sahifa yopilgach kodni qayta ko‘rib bo‘lmaydi.</p><strong></strong><a target="_blank" rel="noopener">Hujjatni ochish ↗</a><a href="./">Yangi ma’lumotnoma</a></section>';
  main.querySelector('img').src=qr(url);
  main.querySelector('strong').textContent=pin;
  main.querySelector('a').href=url;
 }
}
async function download(values){
 const canvas=document.createElement('canvas');
 canvas.width=1654;canvas.height=2339;
 const ctx=canvas.getContext('2d');
 ctx.fillStyle='white';ctx.fillRect(0,0,1654,2339);
 ctx.fillStyle='#007c72';ctx.font='bold 48px Arial';
 ctx.fillText('SHIFO  /  SINOV NUSXASI',100,125);
 ctx.font='bold 55px Arial';ctx.fillStyle='#17334b';
 ctx.fillText('Tibbiy ma’lumotnoma',100,230);
 const img=new Image();img.src=qr(location.href);await img.decode();
 ctx.imageSmoothingEnabled=false;ctx.drawImage(img,955,40,660,660);
 ctx.font='35px Arial';ctx.fillText('Berilgan sana  '+values[5],100,335);
 let y=760;
 ['Bemor','Tug‘ilgan sana','Muassasa','Shifokor','Tibbiy xulosa'].forEach((label,i)=>{
  ctx.fillStyle='#007c72';ctx.fillText(label,100,y);y+=49;
  ctx.fillStyle='#17334b';let row='';
  for(const ch of values[i]){
   if(ctx.measureText(row+ch).width>1440){ctx.fillText(row,100,y);row='';y+=46}
   row+=ch;
  }
  ctx.fillText(row,100,y);y+=85;
 });
 ctx.fillText('Sinov uchun • Rasmiy hujjat sifatida amal qilmaydi',100,2240);
 const pdf=new jspdf.jsPDF();
 pdf.addImage(canvas.toDataURL('image/jpeg',0.97),'JPEG',0,0,210,297);
 pdf.save('Shifo-sinov.pdf');
}
