// Phase 233: signed append-only checkpoint evolution against externally pinned anchors.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { candidateQuarantineCheckpoint, verifyQuarantineHistory } from './quarantine-history.mjs';
const DOMAIN='PALACO-BOOK1-HISTORICAL-CHECKPOINT-V1\n';
const MAX=10000;
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid checkpoint field');
  return v;
}
const sha=v=>createHash('sha256').update(v).digest('hex');
function integer(n,min,max){
  if(!Number.isSafeInteger(n)||n<min||n>max) throw new Error('Invalid checkpoint integer');
  return n;
}
export function encodeHistoricalCheckpoint(generation,previousDigest,count,head,registryDigest,signer){
  integer(generation,1,Number.MAX_SAFE_INTEGER);integer(count,0,MAX);
  for(const v of [previousDigest,head,registryDigest,signer]) hex(v);
  return DOMAIN+JSON.stringify([1,generation,previousDigest,count,head,registryDigest,signer]);
}
function decode(encoded){
  if(typeof encoded!=='string'||encoded.length>1024||!encoded.startsWith(DOMAIN)) throw new Error('Invalid checkpoint envelope');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==7||v[0]!==1||encodeHistoricalCheckpoint(...v.slice(1))!==encoded)
    throw new Error('Noncanonical checkpoint');
  const [,generation,previousDigest,count,head,registryDigest,signer]=v;
  return {generation,previousDigest,count,head,registryDigest,signer};
}
function snapshot(input){
  if(types.isProxy(input)||!Array.isArray(input)||input.length>MAX) throw new Error('Invalid checkpoint history');
  const out=[];
  for(let i=0,n=input.length;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(input,String(i));
    if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid checkpoint history entry');
    out.push(hex(d.value));
  }
  return out;
}
// The previous checkpoint digest, registry pins and generation are externally supplied.
// Registry rotation/revocation and durable anti-rollback custody are not established here.
export function verifyHistoricalCheckpointAdvance(directory,history,previousEncoded,trustedPreviousDigest,
  nextEncoded,nextSignature,registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature){
  hex(trustedPreviousDigest);hex(nextSignature,128);
  const previous=decode(previousEncoded),next=decode(nextEncoded);
  if(sha(previousEncoded)!==trustedPreviousDigest) throw new Error('Previous checkpoint anchor mismatch');
  if(next.generation!==previous.generation+1||next.previousDigest!==trustedPreviousDigest||next.count<=previous.count)
    throw new Error('Checkpoint succession mismatch');
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  if(previous.registryDigest!==registry.digest||next.registryDigest!==registry.digest)
    throw new Error('Checkpoint registry mismatch');
  const signer=registry.entries.find(e=>e.fingerprint===next.signer&&e.role==='CHECKPOINT');
  if(!signer) throw new Error('Checkpoint signer not registered');
  const key=createPublicKey({key:Buffer.from(signer.publicKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(nextEncoded),key,Buffer.from(nextSignature,'hex'))) throw new Error('Invalid checkpoint signature');
  const ids=snapshot(history);
  if(ids.length!==next.count||candidateQuarantineCheckpoint(ids.slice(0,previous.count)).head!==previous.head)
    throw new Error('Historical checkpoint prefix mismatch');
  verifyQuarantineHistory(directory,ids,next.count,next.head);
  return Object.freeze({...next,digest:sha(nextEncoded),continuity:'VERIFIED_AGAINST_PINNED_PREDECESSOR',
    signature:'VERIFIED_AGAINST_REGISTERED_KEY',custody:'UNVERIFIED',independence:'UNVERIFIED',
    recoveryExecution:'BLOCKED',authorization:'DENY'});
}
