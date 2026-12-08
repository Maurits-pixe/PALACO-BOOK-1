// Phase 228: durable transition evidence bundle, not an authorization token.
import { createHash } from 'node:crypto';
import { realpathSync, mkdtempSync, openSync, closeSync, writeFileSync, fsyncSync, linkSync, rmSync, constants, fstatSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { verifySignedGovernanceTransition } from './signed-governance-transition.mjs';
const DOMAIN = 'PALACO-BOOK1-FULL-STATE-V1\0';
const LIMIT = 700000;
function hex(v,n=64) {
  if(typeof v !== 'string' || v.length !== n || !/^[0-9a-f]+$/.test(v)) throw new Error('Invalid full-state field');
  return v;
}
const digest = s => createHash('sha256').update(DOMAIN).update(s).digest('hex');
function encode(history,count,head,record,next,key,fp,sig) {
  if (!Array.isArray(history) || !Number.isSafeInteger(count) || count < 1 || count > 10000 || history.length !== count) throw new Error('Invalid history');
  const ids = [];
  for(let i=0;i<count;i++) {
    const d = Object.getOwnPropertyDescriptor(history,String(i));
    if(!d || !Object.hasOwn(d,'value')) throw new Error('Invalid history entry');
    ids.push(hex(d.value));
  }
  const id=hex(record.id), incident=hex(record.incident), nonce=hex(record.nonce);
  hex(head); hex(next); hex(key,88); hex(fp); hex(sig,128);
  if(record.head!==head || record.count!==count || record.status!=='REGISTERED' || record.authorization!=='DENY' || record.recoveryExecution!=='BLOCKED') throw new Error('Invalid challenge record');
  const expected=createHash('sha256').update('PALACO-BOOK1-RECOVERY-CHALLENGE-V1\0'+incident+'\n'+head+'\n'+count+'\n'+nonce+'\n').digest('hex');
  if(expected!==id) throw new Error('Challenge commitment mismatch');
  return JSON.stringify([1,ids,count,head,id,incident,nonce,next,key,fp,sig]);
}
function replay(root,encoded,trustedCount,trustedHead,trustedFingerprint) {
  const v=JSON.parse(encoded);
  if(!Array.isArray(v)||v.length!==11||v[0]!==1) throw new Error('Invalid full-state envelope');
  const [,ids,count,head,id,incident,nonce,next,key,fp,sig]=v;
  if(count!==trustedCount||head!==trustedHead||fp!==trustedFingerprint) throw new Error('Full-state anchor mismatch');
  const record=Object.freeze({id,incident,nonce,head,count,status:'REGISTERED',authorization:'DENY',recoveryExecution:'BLOCKED'});
  if(encode(ids,count,head,record,next,key,fp,sig)!==encoded) throw new Error('Noncanonical full-state envelope');
  const registry=Object.freeze({read(requested){if(requested!==id)throw new Error('Unknown challenge');return record;}});
  const result=verifySignedGovernanceTransition(root,registry,ids,count,head,id,next,key,fp,sig);
  return Object.freeze({...result,bundleDigest:digest(encoded),registrationCustody:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// The directory and registry must be trusted by the caller. A bundle does not prove issuance custody.
export function persistFullState(directory,registry,history,count,head,challenge,next,key,fp,sig) {
  hex(challenge);
  const root=realpathSync(directory);
  const record=registry.read(challenge);
  if(record.id!==challenge) throw new Error('Challenge mismatch');
  const encoded=encode(history,count,head,record,next,key,fp,sig);
  const result=replay(root,encoded,count,head,fp);
  if(Buffer.byteLength(encoded)>LIMIT) throw new Error('Full-state size limit');
  const staging=mkdtempSync(join(root,'.palaco-full-state-'));
  const temp=join(staging,'bundle');
  try {
    const fd=openSync(temp,'wx',0o600);
    try {writeFileSync(fd,encoded,'utf8');fsyncSync(fd);} finally {closeSync(fd);}
    linkSync(temp,join(root,result.bundleDigest+'.full-state'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try {fsyncSync(dir);} finally {closeSync(dir);}
    return result;
  } finally {rmSync(staging,{recursive:true,force:true});}
}
export function readFullState(directory,expectedDigest,trustedCount,trustedHead,trustedFingerprint) {
  hex(expectedDigest);hex(trustedHead);hex(trustedFingerprint);
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number') throw new Error('Unsupported full-state inspection');
  const root=realpathSync(directory);
  const fd=openSync(join(root,expectedDigest+'.full-state'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let encoded;
  try {
    const before=fstatSync(fd);
    if(!before.isFile()||before.size<1||before.size>LIMIT) throw new Error('Invalid full-state size');
    const buf=Buffer.alloc(before.size+1);
    let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd);
    if(used!==before.size||before.size!==after.size||before.mtimeMs!==after.mtimeMs||before.ctimeMs!==after.ctimeMs) throw new Error('Full-state changed');
    encoded=buf.subarray(0,used).toString('latin1');
  } finally {closeSync(fd);}
  if(digest(encoded)!==expectedDigest) throw new Error('Full-state digest mismatch');
  return replay(root,encoded,trustedCount,trustedHead,trustedFingerprint);
}
