
"use strict";
var $=function(id){return document.getElementById(id)};
var VAULT_KEY="p131-vault";
var entries=null; // decrypted, memory only
var masterKey=null;
var editingId=null;
function utf8enc(s){return new TextEncoder().encode(s);}
function utf8dec(b){return new TextDecoder().decode(b);}
function b64(buf){var bytes=new Uint8Array(buf),s="";
 for(var i=0;i<bytes.length;i+=8192)s+=String.fromCharCode.apply(null,bytes.subarray(i,i+8192));
 return btoa(s);}
function unb64(s){var bin=atob(s),bytes=new Uint8Array(bin.length);
 for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return bytes;}
function deriveKey(password,salt){
 return crypto.subtle.importKey("raw",utf8enc(password),"PBKDF2",false,["deriveKey"]).then(function(base){
  return crypto.subtle.deriveKey({name:"PBKDF2",salt:salt,iterations:150000,hash:"SHA-256"},
   base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);});
}
// Vault format: {v:1, salt:b64, iv:b64, data:b64} ; data = AES-GCM(JSON entries)
var vaultSalt=null;
function saveVault(){
 var iv=crypto.getRandomValues(new Uint8Array(12));
 return crypto.subtle.encrypt({name:"AES-GCM",iv:iv},masterKey,utf8enc(JSON.stringify(entries)))
 .then(function(ct){
  try{localStorage.setItem(VAULT_KEY,JSON.stringify({v:1,salt:b64(vaultSalt),iv:b64(iv),data:b64(ct)}))}catch(e){throw e}
 });
}
function tryUnlock(password){
 var raw=null;try{raw=localStorage.getItem(VAULT_KEY)}catch(e){return Promise.reject(new Error("Browser storage is unavailable."));}
 if(!raw)return Promise.reject(new Error("No vault found."));
 var blob;try{blob=JSON.parse(raw);}catch(e){return Promise.reject(new Error("Vault data is corrupted."));}
 vaultSalt=unb64(blob.salt);
 return deriveKey(password,vaultSalt).then(function(key){
  return crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(blob.iv)},key,unb64(blob.data))
  .then(function(pt){masterKey=key;entries=JSON.parse(utf8dec(pt));});
 });
}
function createVault(password){
 vaultSalt=crypto.getRandomValues(new Uint8Array(16));
 entries=[];
 return deriveKey(password,vaultSalt).then(function(key){masterKey=key;return saveVault();});
}
function lock(){entries=null;masterKey=null;editingId=null;render();}
function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/"/g,"&quot;");}
function strength(pw){
 var s=0;if(pw.length>=8)s++;if(pw.length>=14)s++;
 if(/[a-z]/.test(pw)&&/[A-Z]/.test(pw))s++;if(/\d/.test(pw))s++;if(/[^A-Za-z0-9]/.test(pw))s++;
 return s; // 0..5
}
function genPassword(len,symbols){
 var chars="abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"+(symbols?"!@#$%^&*()-_=+":"");
 var out="",buf=new Uint32Array(len);crypto.getRandomValues(buf);
 for(var i=0;i<len;i++)out+=chars[buf[i]%chars.length];
 return out;
}
function render(){
 var hasVault=false;try{hasVault=!!localStorage.getItem(VAULT_KEY)}catch(e){}
 if(entries===null){
  $("app").innerHTML='<section class="panel"><h2>'+(hasVault?"Unlock vault":"Create your vault")+"</h2>"+
  (hasVault?"":'<p>Choose a strong master password (8+ characters). It is never stored.</p>')+
  '<form id="authForm" novalidate><label>Master password <input id="master" type="password" autocomplete="current-password"></label>'+
  (hasVault?"":'<label>Confirm master password <input id="master2" type="password" autocomplete="new-password"></label>')+
  '<div class="err" id="aErr"></div><button type="submit">'+(hasVault?"Unlock":"Create vault")+"</button></form>"+
  importHtml()+"</section>";
  $("authForm").addEventListener("submit",function(e){e.preventDefault();
   var pw=$("master").value;
   if(pw.length<8){$("aErr").textContent="Master password must be at least 8 characters.";return;}
   if(!hasVault&&pw!==$("master2").value){$("aErr").textContent="Passwords do not match.";return;}
   var p=hasVault?tryUnlock(pw):createVault(pw);
   p.then(render).catch(function(){$("aErr").textContent="Wrong master password (or corrupted vault).";});
  });
  wireImport();
  return;
 }
 $("app").innerHTML=
 '<section class="panel"><div class="row" style="justify-content:space-between"><h2 style="margin:0">Vault ('+entries.length+' entries)</h2>'+
 '<button id="lockBtn" class="ghost">Lock vault</button></div>'+
 '<label>Search <input id="search" type="search" placeholder="Search title or username…"></label>'+
 '<div id="list"></div></section>'+
 '<section class="panel"><h2 id="formTitle">Add entry</h2><form id="entryForm" novalidate>'+
 '<label>Title <input id="eTitle" placeholder="e.g. Email account"></label>'+
 '<label>Username <input id="eUser"></label>'+
 '<label>Password <input id="ePass" type="text" autocomplete="off"></label>'+
 '<div class="meter"><i id="meterFill"></i></div><div id="meterTxt" style="font-size:13px"></div>'+
 '<div class="row" style="margin:10px 0"><label style="margin:0">Length <input id="gLen" type="number" min="8" max="64" value="18" style="width:80px"></label>'+
 '<label style="margin:0"><input id="gSym" type="checkbox" checked style="width:auto"> Symbols</label>'+
 '<button type="button" id="genBtn" class="ghost small">Generate password</button></div>'+
 '<label>Notes <textarea id="eNotes" rows="2"></textarea></label>'+
 '<div class="err" id="eErr"></div><div class="ok" id="eOk"></div>'+
 '<div class="row"><button type="submit" id="saveBtn">Save entry (encrypted)</button>'+
 '<button type="button" id="cancelEdit" class="ghost" style="display:none">Cancel edit</button></div></form></section>'+
 '<section class="panel"><h2>Encrypted backup</h2>'+
 '<p>Export copies the encrypted vault JSON (safe to store — useless without your master password).</p>'+
 '<div class="row"><button id="exportBtn" class="ghost">Show encrypted export</button>'+
 '<button id="downloadBtn" class="ghost">Download backup file</button></div>'+
 '<label>Export / import JSON <textarea id="ioBox" rows="4" placeholder="Encrypted vault JSON appears here"></textarea></label>'+
 importHtml(true)+"</section>";
 $("lockBtn").onclick=lock;
 $("search").addEventListener("input",renderList);
 renderList();
 $("ePass").addEventListener("input",function(){
  var s=strength(this.value),labels=["very weak","weak","fair","good","strong","excellent"];
  $("meterFill").style.width=(s*20)+"%";
  $("meterFill").style.background=s<2?"#e05252":s<4?"#e0a32e":"#35c4a0";
  $("meterTxt").textContent=this.value?("Strength: "+labels[s]):"";});
 $("genBtn").onclick=function(){
  var len=Math.min(64,Math.max(8,parseInt($("gLen").value,10)||18));
  $("ePass").value=genPassword(len,$("gSym").checked);
  $("ePass").dispatchEvent(new Event("input"));};
 $("cancelEdit").onclick=function(){editingId=null;render();};
 $("entryForm").addEventListener("submit",function(e){e.preventDefault();
  var title=$("eTitle").value.trim(),user=$("eUser").value.trim(),pass=$("ePass").value,notes=$("eNotes").value.trim();
  $("eErr").textContent="";$("eOk").textContent="";
  if(!title){$("eErr").textContent="Title is required.";return;}
  if(!pass){$("eErr").textContent="Password is required (or generate one).";return;}
  if(editingId){
   entries.forEach(function(en){if(en.id===editingId){en.title=title;en.user=user;en.pass=pass;en.notes=notes;}});
  }else{
   entries.push({id:Date.now().toString(36)+Math.floor(Math.random()*1e4),title:title,user:user,pass:pass,notes:notes});
  }
  editingId=null;
  saveVault().then(function(){render();}).catch(function(){$("eErr").textContent="Encryption failed in this browser.";});
 });
 $("exportBtn").onclick=function(){try{$("ioBox").value=localStorage.getItem(VAULT_KEY)||""}catch(e){$("ioBox").value=""}};
 $("downloadBtn").onclick=function(){
  var vaultJson="";try{vaultJson=localStorage.getItem(VAULT_KEY)||""}catch(e){}
  var blob=new Blob([vaultJson],{type:"application/json"});
  var a=document.createElement("a");a.href=URL.createObjectURL(blob);
  a.download="password-vault-backup.json";document.body.appendChild(a);a.click();a.remove();
  setTimeout(function(){URL.revokeObjectURL(a.href);},500);};
 wireImport();
}
function importHtml(inVault){
 return '<div style="margin-top:16px"><h3>Import encrypted backup</h3>'+
 (inVault?"":'<label>Backup JSON <textarea id="ioBox" rows="4"></textarea></label>')+
 '<div class="err" id="iErr"></div><div class="ok" id="iOk"></div>'+
 '<button type="button" id="importBtn" class="ghost">Import (replaces current vault)</button></div>';
}
function wireImport(){
 var btn=$("importBtn");if(!btn)return;
 btn.onclick=function(){
  var txt=($("ioBox")||{}).value||"";
  var blob;try{blob=JSON.parse(txt);}catch(e){$("iErr").textContent="That is not valid JSON.";return;}
  if(!blob||blob.v!==1||!blob.salt||!blob.iv||!blob.data){
   $("iErr").textContent="Not a valid encrypted vault backup.";return;}
  try{localStorage.setItem(VAULT_KEY,JSON.stringify(blob))}catch(e){$("iErr").textContent="Browser storage is unavailable, import failed.";return;}
  entries=null;masterKey=null;
  render();
 };
}
function renderList(){
 var q=($("search").value||"").trim().toLowerCase();
 var list=entries.filter(function(en){return!q||en.title.toLowerCase().indexOf(q)>-1||en.user.toLowerCase().indexOf(q)>-1;});
 $("list").innerHTML=list.length?list.map(function(en){
  return '<div class="entry"><b>'+esc(en.title)+"</b>"+
  (en.user?'<div>Username: <code>'+esc(en.user)+"</code></div>":"")+
  '<div>Password: <code data-pw="'+en.id+'">••••••••</code> '+
  '<button class="small ghost" data-show="'+en.id+'">Show</button> '+
  '<button class="small ghost" data-copy="'+en.id+'">Copy</button> '+
  '<button class="small ghost" data-edit="'+en.id+'">Edit</button> '+
  '<button class="small danger" data-del="'+en.id+'">Delete</button></div>'+
  (en.notes?"<div>"+esc(en.notes)+"</div>":"")+"</div>";}).join("")
  :"<p>"+(entries.length?"No entries match your search.":"Vault is empty. Add your first entry below.")+"</p>";
 function find(id){return entries.filter(function(en){return en.id===id})[0];}
 Array.prototype.forEach.call($("list").querySelectorAll("[data-show]"),function(b){
  b.onclick=function(){var en=find(b.dataset.show);
   var el=$("list").querySelector('[data-pw="'+en.id+'"]');
   var shown=el.textContent!=="••••••••";
   el.textContent=shown?"••••••••":en.pass;b.textContent=shown?"Show":"Hide";};});
 Array.prototype.forEach.call($("list").querySelectorAll("[data-copy]"),function(b){
  b.onclick=function(){var en=find(b.dataset.copy);
   if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(en.pass).catch(function(){});
   b.textContent="Copied";setTimeout(function(){b.textContent="Copy"},1200);};});
 Array.prototype.forEach.call($("list").querySelectorAll("[data-edit]"),function(b){
  b.onclick=function(){var en=find(b.dataset.edit);editingId=en.id;
   $("formTitle").textContent="Edit entry";$("saveBtn").textContent="Save changes (encrypted)";
   $("cancelEdit").style.display="";
   $("eTitle").value=en.title;$("eUser").value=en.user;$("ePass").value=en.pass;$("eNotes").value=en.notes||"";
   $("ePass").dispatchEvent(new Event("input"));};});
 Array.prototype.forEach.call($("list").querySelectorAll("[data-del]"),function(b){
  b.onclick=function(){entries=entries.filter(function(en){return en.id!==b.dataset.del});
   saveVault().then(render);};});
}
if(!(window.crypto&&crypto.subtle)){
 $("app").innerHTML='<section class="panel"><h2>WebCrypto unavailable</h2><p>This browser context does not provide crypto.subtle (it needs a secure context). Open the file in a modern browser to use the encrypted vault. Nothing was stored.</p></section>';
}else{
 render();
}
