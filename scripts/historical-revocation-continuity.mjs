// Phase 236: monotonic signed revocation snapshots, not authorization.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
const DOMAIN='PALACO-BOOK1-HISTORICAL-REVOCATION-V1\n';
const MAX=10000;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid revocation field');
  return v;
}
function snapshot(input){
  if(types.isProxy(input)||!Array.isArray(input)||input.length>MAX) throw new Error('Invalid revocation entries');
  const ids=[],seen=new Set();
  for(let i=0,n=input.length;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(input,String(i));
    if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid revocation entry');
    const id=hex(d.value);
    if(seen.has(id)) throw new Error('Duplicate revoked key');
    seen.add(id);ids.push(id);
  }
  return ids.sort();
}
export function encodeRevocationSnapshot(generation,previousDigest,registryDigest,revoked){
  if(!Number.isSafeInteger(generation)||generation<1) throw new Error('Invalid revocation generation');
  hex(previousDigest);hex(registryDigest);
  return DOMAIN+JSON.stringify([1,generation,previousDigest,registryDigest,snapshot(revoked)]);
}
function decode(encoded){
  if(typeof encoded!=='string'||encoded.length>700000||!encoded.startsWith(DOMAIN)) throw new Error('Invalid revocation envelope');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==5||v[0]!==1||encodeRevocationSnapshot(...v.slice(1))!==encoded)
    throw new Error('Noncanonical revocation snapshot');
  const [,generation,previousDigest,registryDigest,revoked]=v;
  return {generation,previousDigest,registryDigest,revoked};
}
// Same registry and pinned authority for this transition. Rotation is out of scope.
export function verifyRevocationAdvance(previousEncoded,trustedPreviousDigest,nextEncoded,nextSignature,
  registryEncoded,registryDigest,registryGeneration,authorityKeyHex,authorityFingerprint,registrySignature){
  hex(trustedPreviousDigest);hex(nextSignature,128);
  const previous=decode(previousEncoded),next=decode(nextEncoded);
  if(sha(previousEncoded)!==trustedPreviousDigest) throw new Error('Revocation predecessor anchor mismatch');
  if(next.generation!==previous.generation+1||next.previousDigest!==trustedPreviousDigest)
    throw new Error('Revocation succession mismatch');
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,
    authorityKeyHex,authorityFingerprint,registrySignature);
  if(previous.registryDigest!==registry.digest||next.registryDigest!==registry.digest)
    throw new Error('Revocation registry mismatch');
  const revoked=new Set(next.revoked),old=new Set(previous.revoked);
  for(const id of old) if(!revoked.has(id)) throw new Error('Revoked key reactivation');
  if(revoked.has(registry.authority)) throw new Error('Registry authority revoked');
  const known=new Set(registry.entries.map(e=>e.fingerprint));
  for(const id of revoked) if(!old.has(id)&&!known.has(id)) throw new Error('Unknown newly revoked key');
  const key=createPublicKey({key:Buffer.from(authorityKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(nextEncoded),key,Buffer.from(nextSignature,'hex'))) throw new Error('Invalid revocation signature');
  return Object.freeze({...next,revoked:Object.freeze(next.revoked),digest:sha(nextEncoded),
    continuity:'VERIFIED_AGAINST_PINNED_PREDECESSOR',signature:'VERIFIED_AGAINST_PINNED_AUTHORITY',
    custody:'UNVERIFIED',recoveryExecution:'BLOCKED',authorization:'DENY'});
}
// Reverify original signed inputs before checking key eligibility; no detached result accepted.
export function verifyUnrevokedAnchor(fingerprint,role,...advanceInputs){
  hex(fingerprint);
  const state=verifyRevocationAdvance(...advanceInputs);
  if(state.revoked.includes(fingerprint)) throw new Error('Anchor key revoked');
  const [,,,,registryEncoded,registryDigest,registryGeneration,authorityKeyHex,authorityFingerprint,registrySignature]=advanceInputs;
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,
    authorityKeyHex,authorityFingerprint,registrySignature);
  if(!registry.entries.some(e=>e.fingerprint===fingerprint&&e.role===role)) throw new Error('Anchor role not registered');
  return Object.freeze({fingerprint,role,revocationDigest:state.digest,
    eligibility:'NOT_REVOKED_IN_SUPPLIED_SNAPSHOT',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
