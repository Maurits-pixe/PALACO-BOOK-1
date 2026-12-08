// Phase 234: independently signed challenge issuance evidence, never authority.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyHistoricalCheckpointAdvance } from './signed-historical-checkpoint.mjs';
const DOMAIN='PALACO-BOOK1-CHALLENGE-ISSUANCE-V1\n';
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid issuance field');
  return v;
}
const sha=v=>createHash('sha256').update(v).digest('hex');
export function encodeChallengeIssuance(id,incident,head,count,nonce,checkpoint,registry,custodian){
  for(const v of [id,incident,head,nonce,checkpoint,registry,custodian]) hex(v);
  if(!Number.isSafeInteger(count)||count<1||count>10000) throw new Error('Invalid issuance count');
  if(sha('PALACO-BOOK1-RECOVERY-CHALLENGE-V1\0'+incident+'\n'+head+'\n'+count+'\n'+nonce+'\n')!==id)
    throw new Error('Issuance challenge commitment mismatch');
  return DOMAIN+JSON.stringify([1,id,incident,head,count,nonce,checkpoint,registry,custodian]);
}
// Verify all original signed inputs, not an arbitrary precomputed checkpoint result.
export function verifyChallengeIssuance(encoded,expectedDigest,signature,directory,history,
  previousEncoded,trustedPreviousDigest,nextEncoded,nextSignature,
  registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature){
  hex(expectedDigest);hex(signature,128);
  if(typeof encoded!=='string'||encoded.length>2048||!encoded.startsWith(DOMAIN)||sha(encoded)!==expectedDigest)
    throw new Error('Issuance commitment mismatch');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==9||v[0]!==1||encodeChallengeIssuance(...v.slice(1))!==encoded)
    throw new Error('Noncanonical issuance envelope');
  const [,id,incident,head,count,nonce,checkpoint,registry,custodian]=v;
  if(types.isProxy(history)||!Array.isArray(history)||history.length>10000) throw new Error('Invalid issuance history');
  const ids=[];
  for(let i=0,n=history.length;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(history,String(i));
    if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid issuance history entry');
    ids.push(hex(d.value));
  }
  const verifiedRegistry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,
    authorityKey,authorityFingerprint,registrySignature);
  if(registry!==verifiedRegistry.digest) throw new Error('Issuance registry mismatch');
  const signer=verifiedRegistry.entries.find(e=>e.fingerprint===custodian&&e.role==='CUSTODY');
  if(!signer) throw new Error('Issuance custodian not registered');
  const key=createPublicKey({key:Buffer.from(signer.publicKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex'))) throw new Error('Invalid issuance signature');
  const cp=verifyHistoricalCheckpointAdvance(directory,ids,previousEncoded,trustedPreviousDigest,
    nextEncoded,nextSignature,registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  if(cp.digest!==checkpoint||cp.head!==head||cp.count!==count||!ids.includes(incident))
    throw new Error('Issuance checkpoint mismatch');
  if(cp.signer===custodian) throw new Error('Issuance signer overlap');
  return Object.freeze({id,incident,head,count,nonce,checkpoint,registry,custodian,digest:expectedDigest,
    signature:'VERIFIED_AGAINST_REGISTERED_CUSTODY_KEY',independence:'UNVERIFIED',
    issuanceOrigin:'ATTESTED_NOT_INDEPENDENTLY_OBSERVED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
