const form=document.getElementById('loginForm'),button=document.getElementById('submitLogin'),errorBox=document.getElementById('loginError'),password=document.getElementById('password');
form.addEventListener('submit',async e=>{
 e.preventDefault();button.disabled=true;errorBox.textContent='';
 try{
  const r=await fetch('api/login',{method:'POST',headers:{'Content-Type':'application/json','X-GeoWard-Request':'1'},credentials:'same-origin',body:JSON.stringify({username:document.getElementById('username').value,password:password.value})});
  if(!r.ok)throw Error((await r.text()).trim()||'登录未成功');
  password.value='';location.replace(location.pathname);
 }catch(e){errorBox.textContent=e.message;password.value='';password.focus()}
 finally{button.disabled=false}
});
