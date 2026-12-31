
'use strict';const fs=require('fs'),p=require('path'),crypto=require('crypto'),assert=require('assert/strict'),{inspect}=require('./rip-pin-stale-review.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex'),root=p.resolve('fixture-root'),relativePath='module/source.py',expectedPin='1'.repeat(64),currentSha='2'.repeat(64),receipt='fixture-receipt',manifest={schema:'rip.registered-integration/1',id:'fixture-integration',files:[{path:relativePath,before:expectedPin,after:currentSha}]},tx={id:receipt,raiz:root,especial:'registered-integration',desfeito:false,arquivos:[{nome:relativePath,antes:expectedPin,depois:currentSha,existia:true}]};
const manifestBytes=Buffer.from(JSON.stringify(manifest)),receiptBytes=Buffer.from(JSON.stringify(tx)),registration={manifestSha:sha(manifestBytes),receiptSha:sha(receiptBytes),receiptId:receipt,integrationId:manifest.id,root,allowedFiles:[relativePath]},q={registration,receipt,relativePath,expectedPin,currentSha,manifestBytes,receiptBytes,backupSha:expectedPin,canonicalRoot:root};
const checks=[];function ck(n,b){assert.ok(b,n);checks.push({name:n,pass:true})}const block=x=>inspect(x).state==='pin_unverified';
let out=inspect(q);ck('registered stale transition detected',out.state==='pin_stale_registered_transition'&&out.automaticUpdate===false&&out.executionAuthorized===false&&out.revalidationRequired===true);
ck('manifest tamper',block({...q,manifestBytes:Buffer.from(JSON.stringify({...manifest,id:'foreign'}))}));
ck('receipt tamper',block({...q,receiptBytes:Buffer.from(JSON.stringify({...tx,desfeito:true}))}));
ck('after hash mismatch',block({...q,currentSha:'3'.repeat(64)}));
ck('before hash mismatch',block({...q,expectedPin:'3'.repeat(64)}));
ck('backup preimage mismatch',block({...q,backupSha:'3'.repeat(64)}));
ck('unregistered path',block({...q,relativePath:'other.py'}));
ck('foreign root',block({...q,canonicalRoot:p.resolve('other-root')}));
ck('unregistered receipt',block({...q,receipt:'other-receipt'}));
ck('no registration',block({...q,registration:null}));
const rt=Buffer.from(JSON.stringify({...tx,desfeito:true}));ck('rolled back even if receipt hash matches',block({...q,receiptBytes:rt,registration:{...registration,receiptSha:sha(rt)}}));
const dupe=Buffer.from(JSON.stringify({...manifest,files:[...manifest.files,...manifest.files]}));ck('duplicate transition',block({...q,manifestBytes:dupe,registration:{...registration,manifestSha:sha(dupe)}}));
const result={fixture:true,checks,passed:checks.length,total:checks.length,automaticUpdate:false};fs.writeFileSync(p.join(__dirname,'QA-PIN-STALE.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result));

