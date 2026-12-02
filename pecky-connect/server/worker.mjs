const CLIENT='227317382253-j17oak8drm1k486puo0u9snmfkgptvru.apps.googleusercontent.com';
const uuid=/^[a-f0-9-]{36}$/;
const json=(value,status=200,headers={})=>Response.json(value,{status,headers:{'cache-control':'no-store',...headers}});
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const cookie=(name,value,age)=>name+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age;
const val=(req,name)=>(req.headers.get('Cookie')||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(name+'='))?.slice(name.length+1)||'';
const get=async(b,k)=>(await b.get(k))?.json();
const put=(b,k,v)=>b.put(k,JSON.stringify(v));
async function keys(b,prefix){const all=[];let cursor;do{const r=await b.list({prefix,cursor});all.push(...r.objects);cursor=r.truncated?r.cursor:null}while(cursor);return all}
const binary=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
let keyCache;
async function googleKeys(){
 if(keyCache&&keyCache.until>Date.now())return keyCache.keys;
 try{
  const res=await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if(!res.ok)throw Error();
  const {keys}=await res.json();
  if(!Array.isArray(keys)||!keys.length)throw Error();
  const ttl=Number(/max-age=(\d+)/.exec(res.headers.get('cache-control')||'')?.[1]||60);
  keyCache={keys,until:Date.now()+Math.min(ttl,3600)*1000};return keys;
 }catch{fail(503,'Google’s signing keys are temporarily unavailable. Try again shortly.')}
}
async function verify(token,nonce){
 let header,c,signature,input;
 try{const [h,p,s]=token.split('.');const parse=x=>JSON.parse(new TextDecoder().decode(binary(x)));header=parse(h);c=parse(p);signature=binary(s);input=new TextEncoder().encode(h+'.'+p)}catch{fail(401,'Google returned an unreadable credential. Choose your account again.')}
 if(!nonce||c.nonce!==nonce)fail(401,'This sign-in attempt expired. Start a fresh attempt.');
 if(c.aud!==CLIENT||!['accounts.google.com','https://accounts.google.com'].includes(c.iss)||header.alg!=='RS256'||typeof c.sub!=='string'||!c.sub.length||c.sub.length>255)fail(401,'The Google credential was not issued for Pecky Connect.');
 if(!Number.isFinite(c.exp)||c.exp<=Date.now()/1000)fail(401,'Your Google credential expired. Choose your account again.');
 let jwk=(await googleKeys()).find(k=>k.kid===header.kid);
 if(!jwk){keyCache=null;jwk=(await googleKeys()).find(k=>k.kid===header.kid)}
 if(!jwk)fail(401,'Google signing key not recognized. Try signing in again.');
 const k=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',k,signature,input))fail(401,'Google credential signature was invalid. Choose your account again.');
 const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('pecky-connect:'+c.sub));return 'u-'+Array.from(new Uint8Array(digest).slice(0,16),v=>v.toString(16).padStart(2,'0')).join('')
}
const peerID=/^u-[a-f0-9]{32}$/;
const upload=/^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/;
const pair=(a,b)=>[a,b].sort().join('/');
const denied=async(b,a,c)=>(await Promise.all([b.head('blocks/'+a+'/'+c),b.head('blocks/'+c+'/'+a)])).some(Boolean);
async function api(req,b,url,env){
 const path=url.pathname.slice(5),post=req.method==='POST';
 if(post&&req.headers.get('Origin')!==url.origin)fail(403,'Invalid origin.');
 if(req.method!=='GET'&&!post)fail(405,'Unsupported method.');
 if(!b)fail(503,'Shared storage unavailable.');
 let data={};if(post){if(Number(req.headers.get('content-length'))>1800000)fail(413,'Upload too large.');const raw=await req.text();if(raw.length>1800000)fail(413,'Upload too large.');try{data=JSON.parse(raw)}catch{fail(400,'Invalid request.')}}
 if(path==='challenge'&&post){
  await googleKeys();
  const nonce=crypto.randomUUID(),attempt=crypto.randomUUID();
  await put(b,'challenge/'+attempt,{nonce,until:Date.now()+600000});
  return json({nonce,attempt})
 }
 if(path==='login'&&post){
  const key='challenge/'+data.attempt,obj=uuid.test(data.attempt)?await b.get(key):null;
  const challenge=obj?await obj.json():null;
  if(!challenge?.nonce||challenge.until<Date.now())fail(401,'This sign-in attempt expired. Tap Try again.');
  const id=await verify(data.token,challenge.nonce);
  const ageKey='adult-confirmed/'+id;
  const confirmed=await b.head(ageKey);
  if(!confirmed){
   if(data.birthDate===undefined)return json({needsBirthDate:true});
  if(data.adult!==true)fail(400,'Confirm age and campus participation.');
  const birth=data.birthDate,now=new Date(),date=new Date(String(birth)+'T00:00:00Z');
  if(!/^\d{4}-\d{2}-\d{2}$/.test(birth)||!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==birth)fail(400,'Enter a valid date of birth.');
  const today=now.toISOString().slice(0,10),age=now.getUTCFullYear()-date.getUTCFullYear()-(today.slice(5)<birth.slice(5)?1:0);
  if(age<18||age>120)fail(403,'Pecky Connect is for adults aged 18 or older.');
  }
  const claimed=await b.put(key,JSON.stringify({until:0}),{onlyIf:{etagMatches:obj.etag}});
  if(!claimed)fail(401,'This sign-in attempt has already been used. Tap Try again.');
  if(!confirmed)await put(b,ageKey,true);
  await b.delete(key);
  const sid=crypto.randomUUID();await put(b,'session/'+sid,{id,adultChecked:true,until:Date.now()+604800000});
  return json({id,session:sid},200,{'set-cookie':cookie('__Host-pecsession',sid,604800)})
 }
 const bearer=req.headers.get('Authorization')||'';
 const sid=bearer.startsWith('Bearer ')?bearer.slice(7):val(req,'__Host-pecsession'),session=uuid.test(sid)?await get(b,'session/'+sid):null;
 if(!session?.adultChecked||session.until<Date.now())fail(401,'Log in to continue.');const me=session.id;
 if(path==='presence'&&post){await put(b,'presence/'+me,Date.now());return json({})}
 if(path==='logout'&&post){await b.delete('session/'+sid);return json({},200,{'set-cookie':cookie('__Host-pecsession','',0)})}
 if(path==='delete-account'&&post){
 const contacts=await keys(b,'inbox/'+me+'/');
 for(const o of contacts){const peer=o.key.split('/').pop();for(const msg of await keys(b,'dm/'+pair(me,peer)+'/'))await b.delete(msg.key);for(const prefix of ['delivered/'+me+'/'+peer+'/','delivered/'+peer+'/'+me+'/','send-key/'+me+'/'+peer+'/','send-key/'+peer+'/'+me+'/','receipt/'+me+'/'+peer+'/','receipt/'+peer+'/'+me+'/','unread/'+me+'/'+peer+'/','unread/'+peer+'/'+me+'/'])for(const marker of await keys(b,prefix))await b.delete(marker.key);await b.delete('inbox/'+peer+'/'+me);await b.delete(o.key)}
 for(const prefix of ['photo/'+me+'/','likes/'+me+'/','blocks/'+me+'/'])for(const o of await keys(b,prefix))await b.delete(o.key);
 for(const prefix of ['likes/','blocks/'])for(const o of await keys(b,prefix))if(o.key.endsWith('/'+me))await b.delete(o.key);
 await b.delete('adult-confirmed/'+me);await b.delete('dp/'+me);await b.delete('presence/'+me);await b.delete('profile/'+me);for(const o of await keys(b,'session/'))if((await get(b,o.key))?.id===me)await b.delete(o.key);
 return json({},200,{'set-cookie':cookie('__Host-pecsession','',0)})}
 if(path==='state'&&!post){
 const [profiles,likes,blocks,inbox,dps]=await Promise.all(['profile/','likes/'+me+'/','blocks/'+me+'/','inbox/'+me+'/','dp/'].map(p=>keys(b,p)));
 const users={},ownBlocks=blocks.map(o=>o.key.split('/').pop()),contacts=inbox.map(o=>o.key.split('/').pop());
 await Promise.all(profiles.map(async o=>{const id=o.key.slice(8);if(id!==me&&ownBlocks.includes(id))return;const [hidden,u]=await Promise.all([id===me?false:b.head('blocks/'+id+'/'+me),get(b,o.key)]);if(hidden||!u)return;if(u.profile.sharePhone!==true||(id!==me&&!contacts.includes(id)))delete u.profile.phone;users[id]=u}));
 const liked=likes.map(o=>o.key.split('/').pop()),matches=(await Promise.all(liked.map(async id=>users[id]&&await b.head('likes/'+id+'/'+me)?id:null))).filter(Boolean);
 const pending=await keys(b,'unread/'+me+'/');const unreadCounts={},incoming={};for(const marker of pending){const sender=marker.key.split('/')[2];if(users[sender]){unreadCounts[sender]=(unreadCounts[sender]||0)+1;incoming[sender]=marker.key.split('/').pop()}}const unread=Object.keys(unreadCounts);
 const activity=Object.fromEntries(inbox.map(o=>[o.key.split('/').pop(),new Date(o.uploaded).getTime()||0]).filter(([id])=>users[id]));
 const avatars={};for(const obj of dps){const id=obj.key.slice(3);if(id===me||users[id])avatars[id]='/api/avatar/'+id+'/'+obj.etag}const ring=await get(b,'ring/'+me);
 const call=ring&&ring.until>Date.now()&&users[ring.from]&&!await b.head('ended/'+ring.id)?ring:null;
 return json({call,me,users,avatars,activity,incoming,unread,unreadCounts,likes:liked,blocks:ownBlocks,matches,inbox:contacts.filter(id=>users[id])})}
 if(path==='avatar'&&post){
 let bytes;
 if(typeof data.photo==='string'&&data.photo.startsWith('/api/photo/')){
 const u=await get(b,'profile/'+me);if(!u?.profile.photos.includes(data.photo))fail(400,'Choose a photo from your gallery.');
 const photo=await b.get(data.photo.slice(5));if(!photo)fail(404,'Photo unavailable.');bytes=await photo.arrayBuffer();
 }else{const m=typeof data.photo==='string'&&data.photo.match(upload);if(!m||m[1].length>600000)fail(400,'Choose a smaller photo.');bytes=binary(m[1]);if(bytes[0]!==255||bytes[1]!==216||bytes[2]!==255)fail(400,'Invalid JPEG.')}
 const obj=await b.put('dp/'+me,bytes);return json({src:'/api/avatar/'+me+'/'+obj.etag})}
 if(path.startsWith('avatar/')&&!post){const [,owner,version]=path.split('/');if(!peerID.test(owner)||await denied(b,me,owner)||(me!==owner&&!await b.head('profile/'+owner)))fail(404,'Picture unavailable.');
 const obj=await b.get('dp/'+owner);if(!obj||version!==obj.etag)fail(404,'Picture unavailable.');
 return new Response(obj.body,{headers:{'content-type':'image/jpeg','cache-control':'private, no-store','x-content-type-options':'nosniff'}})}
 if(path==='profile'&&post){
 const p=data.profile||{},old=await get(b,'profile/'+me),profile={};
 for(const [k,max] of Object.entries({name:40,age:3,year:24,branch:60,gender:24,bio:300,prompt:180,phone:20})){profile[k]=String(p[k]??'').trim();if(profile[k].length>max)fail(400,'Profile field too long.')}
 profile.sharePhone=p.sharePhone===true;if(!profile.sharePhone)delete profile.phone;else if(profile.phone&&!/^[+0-9 ]{7,20}$/.test(profile.phone))fail(400,'Invalid phone number.');
 if(!profile.name||!profile.branch||!Number.isInteger(Number(profile.age))||Number(profile.age)<18||Number(profile.age)>120)fail(400,'Enter a name, branch and valid adult age.');
 if(!Array.isArray(p.photos)||p.photos.length>3)fail(400,'Choose up to three photos.');
 const images=p.photos.map(src=>{if(old?.profile.photos.includes(src))return {src};const m=typeof src==='string'&&src.match(upload);if(!m||m[1].length>600000)fail(400,'Invalid photo.');const bytes=binary(m[1]);if(bytes[0]!==255||bytes[1]!==216||bytes[2]!==255)fail(400,'Invalid JPEG.');return {bytes}});
 profile.photos=[];for(const image of images){if(image.src){profile.photos.push(image.src);continue}const path='photo/'+me+'/'+crypto.randomUUID();await b.put(path,image.bytes);profile.photos.push('/api/'+path)}
 const tags=Array.isArray(data.tags)?data.tags.filter(t=>typeof t==='string'&&t.length<=30).slice(0,12):[];
 const u={profile,tags};await put(b,'profile/'+me,u);for(const src of old?.profile.photos||[])if(!profile.photos.includes(src))await b.delete(src.slice(5));return json(u)}
 if(path.startsWith('photo/')&&!post){const [,owner,id]=path.split('/');if(!peerID.test(owner)||!uuid.test(id)||await denied(b,me,owner))fail(404,'Photo unavailable.');const u=await get(b,'profile/'+owner);if(!u?.profile.photos.includes('/api/'+path))fail(404,'Photo unavailable.');const obj=await b.get(path);if(!obj)fail(404,'Photo unavailable.');return new Response(obj.body,{headers:{'content-type':'image/jpeg','cache-control':'private, no-store','x-content-type-options':'nosniff'}})}
 const peer=post?data.peer:url.searchParams.get('peer');if(!peerID.test(peer)||peer===me)fail(400,'Invalid profile.');
 if(path==='block'&&post){if(data.enabled===false)await b.delete('blocks/'+me+'/'+peer);else{await put(b,'blocks/'+me+'/'+peer,true);await Promise.all([b.delete('likes/'+me+'/'+peer),b.delete('likes/'+peer+'/'+me)])}return json({})}
 if(await denied(b,me,peer)||!await b.head('profile/'+peer))fail(403,'Profile unavailable.');
 async function invitePeer(){
  const current=await get(b,'ring/'+peer);
  if(current?.from===me&&current.until>Date.now()&&!await b.head('ended/'+current.id))return current.id;
  const id=Date.now()+'-'+crypto.randomUUID(),until=Date.now()+90000;
  const row={id,from:me,text:'Voice call invitation',call:true};
  await put(b,'dm/'+pair(me,peer)+'/'+id,row);
  await Promise.all([put(b,'inbox/'+me+'/'+peer,true),put(b,'inbox/'+peer+'/'+me,true),put(b,'unread/'+peer+'/'+me+'/'+id,true)]);
  await put(b,'ring/'+peer,{id,from:me,until});return id;
 }
 if(path==='invite'&&post)return json({id:await invitePeer()});
 if(path==='end-invite'&&post){
  const ring=await get(b,'ring/'+peer);
  if(ring?.id===data.id&&ring.from===me)await put(b,'ended/'+ring.id,true);
  return json({});
 }
 if(path==='voice'&&post){
  if(data.invite){
   const ring=await get(b,'ring/'+me);
   if(ring?.id!==data.invite||ring.from!==peer||ring.until<=Date.now()||await b.head('ended/'+ring.id))fail(410,'This call invitation has ended.');
  }
  const {LIVEKIT_URL:url,LIVEKIT_API_KEY:iss,LIVEKIT_API_SECRET:secret}=env;
  if(!url||!iss||!secret)fail(503,'Voice settings are incomplete.');
  if(!await b.head('profile/'+me))fail(403,'Save your profile first.');
  const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
  const utf=new TextEncoder();
  const part=value=>encode(utf.encode(JSON.stringify(value)));
  const now=Math.floor(Date.now()/1000);
  const claims={iss,sub:me,nbf:now-10,exp:now+300,video:{roomJoin:true,room:pair(me,peer).replace('/','_'),canPublish:true,canPublishSources:['microphone'],canSubscribe:true,canPublishData:false}};
  const input=part({alg:'HS256',typ:'JWT'})+'.'+part(claims);
  const key=await crypto.subtle.importKey('raw',utf.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const signature=await crypto.subtle.sign('HMAC',key,utf.encode(input));
  return json({url,inviteId:data.invite?null:await invitePeer(),token:input+'.'+encode(new Uint8Array(signature))});
 }
 if(path==='like'&&post){await put(b,'likes/'+me+'/'+peer,true);return json({})}
 const prefix='dm/'+pair(me,peer)+'/';
 if(path==='delivered'&&post){
 const id=data.through;if(typeof id!=='string'||!/^\d{13}-[a-f0-9-]{36}$/.test(id))fail(400,'Invalid message.');
 const row=await get(b,prefix+id);if(row?.from!==peer)fail(404,'Message unavailable.');
 await put(b,'delivered/'+me+'/'+peer+'/'+id,true);return json({})}
 if(path==='seen'&&post){
 const through=data.through;
 if(typeof through!=='string'||!/^\d{13}-[a-f0-9-]{36}$/.test(through)||!await b.head(prefix+through))fail(400,'Invalid message.');
 const pending=await keys(b,'unread/'+me+'/'+peer+'/');
 await Promise.all(pending.filter(o=>o.key.split('/').pop()<=through).map(async o=>{const id=o.key.split('/').pop();await put(b,'receipt/'+me+'/'+peer+'/'+id,true);await b.delete(o.key)}));
 return json({})}
 if(path==='messages'&&!post){
 const sync=url.searchParams.has('sync'),after=url.searchParams.get('after')||'';
 const [records,receipts,presence,delivered]=await Promise.all([keys(b,prefix),sync?keys(b,'receipt/'+peer+'/'+me+'/'):[],sync?get(b,'presence/'+peer):null,sync?keys(b,'delivered/'+peer+'/'+me+'/'):[]]);
 const latest=records.slice(-100).filter(o=>o.key.slice(prefix.length)>after);
 const rows=(await Promise.all(latest.map(async o=>{const row=await get(b,o.key);return row?{...row,id:o.key.slice(prefix.length)}:null}))).filter(Boolean);
 return json(sync?{rows,deliveredThrough:delivered.at(-1)?.key.split('/').pop()||'',seenThrough:receipts.at(-1)?.key.split('/').pop()||'',lastSeen:presence||0}:rows)}
 if(path==='messages'&&post){if(!await b.head('profile/'+me))fail(409,'Save your profile before sending messages.');const text=String(data.text||'').trim();if(!text||text.length>800)fail(400,'Enter a shorter message.');
 let id=Date.now()+'-'+crypto.randomUUID();
 const clientId=data.clientId;
 if(clientId!==undefined){
  if(typeof clientId!=='string'||!uuid.test(clientId))fail(400,'Invalid message identifier.');
  const reservation='send-key/'+me+'/'+peer+'/'+clientId;
  if(!await b.put(reservation,JSON.stringify(id),{onlyIf:{etagDoesNotMatch:'*'}}))id=await get(b,reservation);
 }
 const row={from:me,text,id,...(clientId?{clientId}:{})};
 const existing=await get(b,prefix+id);
 if(existing&&existing.text!==text)fail(409,'Message identifier already used.');
 if(!existing){await put(b,'unread/'+peer+'/'+me+'/'+id,true);await put(b,prefix+id,row)}
 await Promise.all([put(b,'inbox/'+me+'/'+peer,true),put(b,'inbox/'+peer+'/'+me,true)]);return json(row)}
 fail(404,'Not found.')
}
async function respond(req,env){
 const url=new URL(req.url);
 if(url.pathname.startsWith('/api/'))return api(req,env.BUCKET,url,env);
 const path=['/pecky-connect','/index.html'].includes(url.pathname)?'/':url.pathname,data=ASSETS[path];
 if(typeof data!=='string')return new Response('Not found',{status:404});
 const type=path==='/'||path.endsWith('.html')?'text/html; charset=utf-8':path.endsWith('.js')?'text/javascript':path.endsWith('.svg')?'image/svg+xml':path.endsWith('.png')?'image/png':'image/webp';
 const immutable=/[.][a-f0-9]{16}[.](js|html)$/.test(path);
 return new Response(binary(data),{headers:{'content-type':type,'cache-control':immutable?'public, max-age=31536000, immutable':'public, max-age=60, must-revalidate'}})
}
export default {async fetch(req,env){
 let res;try{res=await respond(req,env)}catch(e){res=json({error:e.status?e.message:'Unable to complete the request.'},e.status||500)}
 res.headers.set('Content-Security-Policy',SITE_CSP);
 res.headers.set('Strict-Transport-Security','max-age=31536000; includeSubDomains');
 res.headers.set('X-Content-Type-Options','nosniff');
 res.headers.set('Referrer-Policy','strict-origin-when-cross-origin');
 return res
}};
