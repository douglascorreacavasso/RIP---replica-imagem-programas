
'use strict';
// Trusted main-only verifier. Detects a registered stale pin; never edits files, registrations or trust roots.
const crypto=require('node:crypto'),p=require('node:path');
const SHA=/^[a-f0-9]{64}$/,sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const denied=reason=>({state:'pin_unverified',reason,automaticUpdate:false,revalidationRequired:true,executionAuthorized:false});
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&p.resolve(a).toLowerCase()===p.resolve(b).toLowerCase();
function inspect({registration,receipt,relativePath,expectedPin,currentSha,manifestBytes,receiptBytes,backupSha,canonicalRoot}){
 try{
  // registration is a trusted main registry entry, not caller-provided UI input.
  if(!registration||!SHA.test(registration.manifestSha)||!SHA.test(registration.receiptSha)||!SHA.test(expectedPin)||!SHA.test(currentSha)||!SHA.test(backupSha)||sha(manifestBytes)!==registration.manifestSha||sha(receiptBytes)!==registration.receiptSha)return denied('manifest or receipt integrity');
  if(typeof relativePath!=='string'||!registration.allowedFiles?.includes(relativePath)||relativePath.includes('..')||p.isAbsolute(relativePath)||!same(registration.root,canonicalRoot))return denied('unregistered scope');
  const m=JSON.parse(manifestBytes),r=JSON.parse(receiptBytes);
  if(m.schema!=='rip.registered-integration/1'||m.id!==registration.integrationId||r.id!==receipt||r.id!==registration.receiptId||r.especial!=='registered-integration'||r.desfeito!==false||!same(r.raiz,canonicalRoot)||!Array.isArray(m.files)||!Array.isArray(r.arquivos))return denied('transaction not registered/current');
  const a=m.files.filter(x=>x.path===relativePath),b=r.arquivos.filter(x=>x.nome===relativePath);
  if(a.length!==1||b.length!==1||a[0].before!==expectedPin||b[0].antes!==expectedPin||backupSha!==expectedPin||a[0].after!==currentSha||b[0].depois!==currentSha||b[0].existia!==true)return denied('preimage, payload or receipt differs');
  if(currentSha===expectedPin)return {state:'pin_current',automaticUpdate:false,revalidationRequired:false,executionAuthorized:false};
  return {state:'pin_stale_registered_transition',relativePath,expectedPin,currentSha,registeredIntegration:m.id,receiptId:r.id,manifestSha:registration.manifestSha,receiptSha:registration.receiptSha,automaticUpdate:false,revalidationRequired:true,executionAuthorized:false};
 }catch{return denied('integrity or scope unavailable')}
}
module.exports={inspect};

