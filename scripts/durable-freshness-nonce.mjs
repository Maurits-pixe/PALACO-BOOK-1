import {withSharedEvidenceWriter,assertPublicationAbsent} from './shared-evidence-writer-protocol.mjs';
// Phase 254: durable single-use freshness consumption, never execution authority.
import { createHash } from 'node:crypto';
import { realpathSync,mkdtempSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,rmSync,constants,fstatSync,readSync } from 'node:fs';
import { join } from 'node:path';
import { verifyAnchorFreshness } from './external-anchor-freshness.mjs';
const DOMAIN='PALACO-BOOK1-FRESHNESS-SPENT-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v){
  if(typeof v!=='string'||v.length!==64||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid freshness marker identity');
  return v;
}
function marker(nonce,digest){return DOMAIN+JSON.stringify([1,hex(nonce),hex(digest)])+'\n';}
function result(nonce,digest){
  return Object.freeze({nonce,attestationDigest:digest,markerDigest:sha(marker(nonce,digest)),
    status:'CONSUMED',clockTrust:'UNVERIFIED',nonceCustody:'UNVERIFIED',externalRollbackProtection:'UNVERIFIED',
    crashDurability:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// All callers must share the same trusted storage root. A failed fsync may leave
// a published marker: do not automatically delete, retry, or authorize recovery.
export function consumeFreshnessNonce(directory,...verificationInputs){
  const fresh=verifyAnchorFreshness(...verificationInputs);
  return publishVerifiedFreshnessMarker(directory,fresh);
}
// Internal publication primitive. No caller-supplied verification result is accepted.
function publishVerifiedFreshnessMarker(directory,fresh){
  const body=marker(fresh.nonce,fresh.digest);
  return withSharedEvidenceWriter(directory,'FRESHNESS_CONSUMPTION',root=>{
  const stage=mkdtempSync(join(root,'.palaco-freshness-')),temp=join(stage,'marker');
  try{
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body,'utf8');fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,join(root,fresh.nonce+'.freshness-spent'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    return result(fresh.nonce,fresh.digest);
  }finally{rmSync(stage,{recursive:true,force:true});}
  },root=>assertPublicationAbsent(root,fresh.nonce+'.freshness-spent'));
}
// Historical marker inspection is not a new freshness check. Expected nonce,
// attestation digest and marker digest must be independently retained.
export function readConsumedFreshnessNonce(directory,nonce,attestationDigest,trustedMarkerDigest){
  const body=marker(nonce,attestationDigest),expected=Buffer.from(body);
  if(sha(body)!==hex(trustedMarkerDigest))throw new Error('Freshness marker anchor mismatch');
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw new Error('Unsupported freshness marker inspection');
  const fd=openSync(join(realpathSync(directory),nonce+'.freshness-spent'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size!==BigInt(expected.length))throw new Error('Invalid freshness marker size or type');
    const buf=Buffer.alloc(expected.length+1);let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd,{bigint:true});
    if(used!==expected.length||!buf.subarray(0,used).equals(expected)||before.size!==after.size||
      before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)throw new Error('Invalid freshness marker content');
    return result(nonce,attestationDigest);
  }finally{closeSync(fd);}
}
