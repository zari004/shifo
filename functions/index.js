const {onRequest}=require('firebase-functions/v2/https');
const {defineString}=require('firebase-functions/params');
const {initializeApp}=require('firebase-admin/app');
const {getFirestore}=require('firebase-admin/firestore');
const {getAuth}=require('firebase-admin/auth');
const {randomBytes,randomInt,scryptSync,timingSafeEqual}=require('node:crypto');
initializeApp();
const db=getFirestore(), staff=defineString('STAFF_UID');
exports.shifo=onRequest({region:'europe-west1',cors:['https://zari004.github.io'],maxInstances:2},async(req,res)=>{
 res.set('Cache-Control','no-store');
 if(req.method!=='POST'||!req.is('application/json'))return res.sendStatus(400);
 const {data,id,pin}=req.body||{};
 const docs=db.collection('certificates');
 if(data){
  const user=await getAuth().verifyIdToken((req.get('Authorization')||'').replace(/^Bearer /,''),true).catch(()=>null);
  if(!user||user.uid!==staff.value())return res.sendStatus(403);
  if(!Array.isArray(data)||data.length!==27||data.some((s,i)=>typeof s!=='string'||s.length>(i===4?300:80)||(i<5&&!s.trim())))return res.sendStatus(400);
  const token=randomBytes(16).toString('base64url'), code=String(randomInt(1e6)).padStart(6,'0');
  data[25]=new Date().toLocaleDateString('ru-RU',{timeZone:'Asia/Tashkent'});
  data[26]=token.slice(0,8);
  await docs.doc(token).create({data,hash:scryptSync(code,token,32).toString('hex'),expires:new Date(Date.now()+2592000000),tries:0,unlock:0});
  return res.json({id:token,pin:code});
 }
 if(typeof id!=='string'||!/^[\w-]{22}$/.test(id)||typeof pin!=='string'||!/^\d{6}$/.test(pin))return res.sendStatus(400);
 const ref=docs.doc(id);
 const result=await db.runTransaction(async tx=>{
  const item=(await tx.get(ref)).data();
  if(!item||item.expires.toMillis()<=Date.now())return 404;
  if(item.unlock>Date.now())return 429;
  if(!timingSafeEqual(scryptSync(pin,id,32),Buffer.from(item.hash,'hex'))){
   const tries=item.tries+1;
   tx.update(ref,{tries:tries%5,unlock:tries>=5?Date.now()+900000:0});
   return tries>=5?429:403;
  }
  tx.update(ref,{tries:0,unlock:0});
  return item.data;
 });
 return Array.isArray(result)?res.json({data:result}):res.sendStatus(result);
});
