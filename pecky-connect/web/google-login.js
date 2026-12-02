const googleClientId = '227317382253-j17oak8drm1k486puo0u9snmfkgptvru.apps.googleusercontent.com';
let attempt, pendingGoogle, sdkReady, preparing=false;
function loadGoogle(){
 if(!sdkReady)sdkReady=new Promise((resolve,reject)=>{
  const script=document.createElement('script');script.src='https://accounts.google.com/gsi/client';
  script.onload=resolve;script.onerror=()=>{sdkReady=null;script.remove();reject(Error('Google sign-in could not load.'))};document.head.append(script)
 });
 return sdkReady
}
function retryGoogle(message){
 $('googleStatus').textContent=message+' ';
 const button=document.createElement('button');button.type='button';button.textContent='Try again';button.onclick=prepareGoogle;$('googleStatus').append(button)
}
async function prepareGoogle(){
 if(preparing)return;preparing=true;$('googleButton').replaceChildren();$('googleStatus').textContent='Loading Google sign-in…';
 try{const [challenge]=await Promise.all([request('challenge',{}),loadGoogle()]);attempt=challenge.attempt;
 google.accounts.id.initialize({client_id:googleClientId,nonce:challenge.nonce,callback:acceptGoogle});
 google.accounts.id.renderButton($('googleButton'),{type:'standard',theme:'outline',size:'large',text:'continue_with',width:Math.min(320,$('googleButton').clientWidth||260)});$('googleStatus').textContent='';
 }catch(e){retryGoogle(e.message)}finally{preparing=false}
}
function acceptGoogle(result){
 if(!$('auth').open)return;
 pendingGoogle=result.credential;
 finishGoogle(false);
}
async function finishGoogle(confirmAge){
 if(!pendingGoogle)return;
 const dob=$('birthDate');if(confirmAge&&!dob.reportValidity())return;
 const token=pendingGoogle;
 $('confirmGoogle').disabled=true;
 try {
   const signed=await request('login',{token,attempt,...(confirmAge?{adult:true,birthDate:dob.value}:{})});
   if(signed.needsBirthDate){
    dob.value='';$('ageStatus').textContent='';$('joinGoogle').showModal();return
   }
   pendingGoogle=null;
   sessionStorage.removeItem('pec-tab-session');
   try{await refreshShared()}catch(e){if(e.status!==401)throw e;sessionStorage.setItem('pec-tab-session',signed.session);await refreshShared()}
   loadState();
   const claims=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))));
   legacyDraft=read('pec-user:g-'+claims.sub,null);
   $('joinGoogle').close();$('auth').close();afterLogin();
 }catch(e){if(confirmAge&&[400,403].includes(e.status)){$('ageStatus').textContent=e.message;return}pendingGoogle=null;$('joinGoogle').close();$('googleButton').replaceChildren();retryGoogle(e.message)}
 finally{$('confirmGoogle').disabled=false}
}
$('confirmGoogle').onclick=()=>finishGoogle(true);
$('cancelGoogle').onclick=()=>$('joinGoogle').close();
$('joinGoogle').onclose=()=>{pendingGoogle=null};
refreshShared().then(()=>{loadState();show()}).catch(e=>{if(e.status!==401)problem(e)});
