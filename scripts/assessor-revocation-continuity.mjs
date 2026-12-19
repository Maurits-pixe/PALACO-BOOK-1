// Phase 245: pinned assessor roster succession and current eligibility verification.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifySignerIndependence } from './signer-independence.mjs';
const DOMAIN='PALACO-BOOK1-ASSESSOR-ROSTER-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid assessor field');
  return v;
}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw new Error('Invalid assessor list');
  const out=[];
  for(let i=0,n=v.length;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid assessor entry');
    out.push(d.value);
  }
  return out;
}
function tuple(v,n){const out=list(v,n);if(out.length!==n)throw new Error('Invalid assessor tuple');return out;}
function ids(v,max){
  const out=list(v,max).map(x=>hex(x));
  if(new Set(out).size!==out.length)throw new Error('Duplicate assessor identity');
  return out.sort();
}
export function encodeAssessorRoster(generation,previousDigest,registryDigest,active,revoked){
  if(!Number.isSafeInteger(generation)||generation<1)throw new Error('Invalid assessor generation');
  hex(previousDigest);hex(registryDigest);
  const a=ids(active,256),b=ids(revoked,10000),retired=new Set(b);
  if(a.some(x=>retired.has(x)))throw new Error('Revoked assessor reactivation');
  return DOMAIN+JSON.stringify([1,generation,previousDigest,registryDigest,a,b]);
}
function decode(encoded){
  if(typeof encoded!=='string'||encoded.length>720000||!encoded.startsWith(DOMAIN))throw new Error('Invalid assessor envelope');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==6||v[0]!==1||encodeAssessorRoster(...v.slice(1))!==encoded)
    throw new Error('Noncanonical assessor roster');
  const [,generation,previousDigest,registryDigest,active,revoked]=v;
  return {generation,previousDigest,registryDigest,active,revoked};
}
// Exact predecessor and current digests are external pins, never self-established.
// Same registry authority for this advance; cross-authority migration is separate.
export function verifyAssessorRosterAdvance(previousEncoded,trustedPreviousDigest,nextEncoded,trustedNextDigest,nextSignature,registryInputs){
  hex(trustedPreviousDigest);hex(trustedNextDigest);hex(nextSignature,128);
  const args=tuple(registryInputs,6);
  const previous=decode(previousEncoded),next=decode(nextEncoded);
  if(sha(previousEncoded)!==trustedPreviousDigest||sha(nextEncoded)!==trustedNextDigest)
    throw new Error('Assessor roster anchor mismatch');
  if(next.generation!==previous.generation+1||next.previousDigest!==trustedPreviousDigest)
    throw new Error('Assessor succession mismatch');
  const registry=verifyExternalAnchorRegistry(...args);
  if(previous.registryDigest!==registry.digest||next.registryDigest!==registry.digest)
    throw new Error('Assessor registry mismatch');
  const retired=new Set(next.revoked),active=new Set(next.active),oldActive=new Set(previous.active),oldRetired=new Set(previous.revoked);
  for(const fp of oldRetired)if(!retired.has(fp))throw new Error('Historical assessor revocation removed');
  for(const fp of oldActive)if(!active.has(fp)&&!retired.has(fp))throw new Error('Assessor removal lacks revocation');
  for(const fp of retired)if(!oldRetired.has(fp)&&!oldActive.has(fp))throw new Error('Unknown newly revoked assessor');
  const registryKeys=new Set([registry.authority,...registry.entries.map(e=>e.fingerprint)]);
  if([...active,...retired].some(fp=>registryKeys.has(fp)))throw new Error('Assessor role overlap');
  const key=createPublicKey({key:Buffer.from(args[3],'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(nextEncoded),key,Buffer.from(nextSignature,'hex')))throw new Error('Invalid assessor roster signature');
  return Object.freeze({...next,active:Object.freeze(next.active),revoked:Object.freeze(next.revoked),
    digest:trustedNextDigest,continuity:'VERIFIED_AGAINST_PINNED_ROSTERS',freshness:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyCurrentAssessorDeclaration(independenceInputs,rosterInputs,registryInputs){
  const args=tuple(registryInputs,6),roster=tuple(rosterInputs,5),ind=tuple(independenceInputs,5);
  const state=verifyAssessorRosterAdvance(...roster,args);
  const fp=hex(ind[4]);
  if(state.revoked.includes(fp)||!state.active.includes(fp))throw new Error('Ineligible assessor declaration');
  const result=verifySignerIndependence(...ind,...args);
  return Object.freeze({declarationDigest:result.digest,assessor:fp,rosterDigest:state.digest,
    eligibility:'ACTIVE_IN_SUPPLIED_PINNED_ROSTER',domainSeparation:result.domainSeparation,
    independence:'UNVERIFIED_IN_REAL_WORLD',freshness:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
