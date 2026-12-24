// Cifra sorgente.html in index.html (AES-256-GCM, chiave PBKDF2). La password sta in .password, che non va mai su GitHub.
// Uso: node pubblica.mjs
import fs from 'fs'; import { webcrypto as w } from 'crypto';
const pass = fs.readFileSync('.password', 'utf8').trim(), salt = w.getRandomValues(new Uint8Array(16)), iv = w.getRandomValues(new Uint8Array(12)), N = 600000;
const k0 = await w.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']), key = await w.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: N }, k0, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const data = Buffer.from(await w.subtle.encrypt({ name: 'AES-GCM', iv }, key, fs.readFileSync('sorgente.html'))).toString('base64'), b = x => Buffer.from(x).toString('base64');
fs.writeFileSync('index.html', `<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Cordolo</title>
<style>body{margin:0;height:100vh;display:grid;place-items:center;background:#101017;color:#fff;font:18px system-ui,sans-serif}form{display:grid;gap:14px;width:min(320px,80vw)}input,button{font:inherit;padding:14px 20px;border-radius:99px;border:0}input{background:#2a2a33;color:#fff}button{background:#e10600;color:#fff;font-weight:700;cursor:pointer}p{margin:0;min-height:1.4em;color:#ff8a80;text-align:center}</style></head>
<body><form id="f"><label for="p">Password</label><input id="p" type="password" autocomplete="current-password" autofocus><button>Entra</button><p id="m" role="alert"></p></form>
<script>
const D=${JSON.stringify({ salt: b(salt), iv: b(iv), N, data })},B=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)),M=t=>document.getElementById('m').textContent=t;
async function go(p,quiet){try{const k0=await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveKey']),k=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:B(D.salt),iterations:D.N},k0,{name:'AES-GCM',length:256},false,['decrypt']);
const h=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:B(D.iv)},k,B(D.data)));try{localStorage.setItem('cordolo-pw',p)}catch{}document.open();document.write(h);document.close()}catch(e){if(!quiet)M(self.isSecureContext?'Password sbagliata':'Serve un indirizzo https')}}
document.getElementById('f').onsubmit=e=>{e.preventDefault();M('Apro…');go(document.getElementById('p').value.trim())};
let s=null;try{s=localStorage.getItem('cordolo-pw')}catch{}if(s)go(s,true);
</script></body></html>
`);
console.log('index.html cifrato');
