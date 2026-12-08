// Phase 246: exclusive publication of signed issuance evidence, not recovery authority.
import { createHash } from 'node:crypto';
import { realpathSync,mkdtempSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,rmSync,constants,fstatSync,readSync } from 'node:fs';
import { join } from 'node:path';
import { verifyChallengeIssuance } from './challenge-issuance-custody.mjs';
const LIMIT=4096;
const sha=v=>createHash('sha256').update('PALACO-BOOK1-DURABLE-ISSUANCE-V1\0').update(v).digest('hex');
function hex(v){
  if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw new Error('Invalid durable issuance identity');
}
function result(receipt,digest){
  return Object.freeze({...receipt,storageDigest:digest,externalCustody:'UNVERIFIED',crashDurability:'UNVERIFIED',
    authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Separate trusted evidence directory; existing evidence is never overwritten.
export function persistIssuanceEvidence(storageDirectory,evidenceDirectory,encoded,expectedDigest,signature,...verificationInputs){
  const receipt=verifyChallengeIssuance(encoded,expectedDigest,signature,evidenceDirectory,...verificationInputs);
  const body=JSON.stringify([1,encoded,expectedDigest,signature]);
  if(Buffer.byteLength(body)>LIMIT)throw new Error('Durable issuance size limit');
  const root=realpathSync(storageDirectory);
  const stage=mkdtempSync(join(root,'.palaco-issuance-')),temp=join(stage,'receipt');
  try{
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body,'utf8');fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,join(root,receipt.id+'.issuance'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    return result(receipt,sha(body));
  }finally{rmSync(stage,{recursive:true,force:true});}
}
// Both identity and storage digest must be independently retained.
export function readIssuanceEvidence(storageDirectory,evidenceDirectory,id,trustedStorageDigest,...verificationInputs){
  hex(id);hex(trustedStorageDigest);
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw new Error('Unsupported issuance inspection');
  const fd=openSync(join(realpathSync(storageDirectory),id+'.issuance'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let body;
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size<1n||before.size>BigInt(LIMIT))throw new Error('Invalid durable issuance size');
    const buf=Buffer.alloc(Number(before.size)+1);
    let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd,{bigint:true});
    if(BigInt(used)!==before.size||before.size!==after.size||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)
      throw new Error('Durable issuance changed');
    body=buf.subarray(0,used).toString('latin1');
  }finally{closeSync(fd);}
  if(sha(body)!==trustedStorageDigest)throw new Error('Durable issuance commitment mismatch');
  const v=JSON.parse(body);
  if(!Array.isArray(v)||v.length!==4||v[0]!==1||JSON.stringify(v)!==body)throw new Error('Noncanonical durable issuance');
  const receipt=verifyChallengeIssuance(v[1],v[2],v[3],evidenceDirectory,...verificationInputs);
  if(receipt.id!==id)throw new Error('Durable issuance identity mismatch');
  return result(receipt,trustedStorageDigest);
}
