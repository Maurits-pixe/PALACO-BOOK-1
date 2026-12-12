// Phase 244: planned dual-signed registry authority succession, not emergency recovery.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyRevocationAdvance, encodeRevocationSnapshot } from './historical-revocation-continuity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid rotation field');
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid rotation tuple');
  const out=[];
  for(let i=0;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid rotation entry');
    out.push(d.value);
  }
  return out;
}
export function encodeAuthorityRotation(oldRegistry,newRegistry,oldGeneration,newGeneration,oldAuthority,newAuthority,oldRevocation,newRevocation){
  for(const v of [oldRegistry,newRegistry,oldAuthority,newAuthority,oldRevocation,newRevocation])hex(v);
  if(!Number.isSafeInteger(oldGeneration)||oldGeneration<1||!Number.isSafeInteger(newGeneration)||newGeneration!==oldGeneration+1)
    throw new Error('Rotation generation mismatch');
  if(oldAuthority===newAuthority||oldRegistry===newRegistry)throw new Error('Rotation identity unchanged');
  return 'PALACO-BOOK1-AUTHORITY-ROTATION-V1\n'+JSON.stringify([1,oldRegistry,newRegistry,oldGeneration,newGeneration,oldAuthority,newAuthority,oldRevocation,newRevocation]);
}
// Caller supplies independently retained old registry/revocation pins and expected rotation digest.
// This transition retires the old authority permanently in the resulting revocation snapshot.
// The new snapshot must preserve all old revocations, and no active entry may be revoked.
export function verifyAuthorityRotation(expectedDigest,oldSignature,newSignature,oldRegistryInputs,newRegistryInputs,
  oldRevocationInputs,newRevocationEncoded,newRevocationSignature){
  hex(expectedDigest);hex(oldSignature,128);hex(newSignature,128);hex(newRevocationSignature,128);
  const oldArgs=tuple(oldRegistryInputs,6),newArgs=tuple(newRegistryInputs,6),revArgs=tuple(oldRevocationInputs,4);
  const before=verifyExternalAnchorRegistry(...oldArgs),after=verifyExternalAnchorRegistry(...newArgs);
  const revoked=verifyRevocationAdvance(...revArgs,...oldArgs);
  if(revoked.revoked.includes(after.authority)||before.entries.some(e=>e.fingerprint===after.authority))
    throw new Error('Ineligible successor authority');
  if(revoked.generation===Number.MAX_SAFE_INTEGER)throw new Error('Revocation generation exhausted');
  const retired=[...revoked.revoked,before.authority];
  const retiredSet=new Set(retired);
  if(after.entries.some(e=>retiredSet.has(e.fingerprint)))throw new Error('Revoked key reactivation');
  const previousRoles=new Map(before.entries.map(e=>[e.fingerprint,e.role]));
  if(after.entries.some(e=>previousRoles.has(e.fingerprint)&&previousRoles.get(e.fingerprint)!==e.role))
    throw new Error('Existing key role changed');
  const expectedRevocation=encodeRevocationSnapshot(revoked.generation+1,revoked.digest,after.digest,retired);
  if(typeof newRevocationEncoded!=='string'||newRevocationEncoded.length>700000||newRevocationEncoded!==expectedRevocation)
    throw new Error('Rotation revocation continuity mismatch');
  const body=encodeAuthorityRotation(before.digest,after.digest,before.generation,after.generation,
    before.authority,after.authority,revoked.digest,sha(expectedRevocation));
  if(sha(body)!==expectedDigest)throw new Error('Rotation commitment mismatch');
  function check(keyHex,encoded,signature){
    const key=createPublicKey({key:Buffer.from(keyHex,'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw new Error('Invalid rotation signature');
  }
  check(oldArgs[3],body,oldSignature);
  check(newArgs[3],body,newSignature);
  check(newArgs[3],expectedRevocation,newRevocationSignature);
  return Object.freeze({digest:expectedDigest,encoded:body,oldAuthority:before.authority,newAuthority:after.authority,
    generation:after.generation,registryDigest:after.digest,revocationDigest:sha(expectedRevocation),
    retired:Object.freeze(retired.sort()),continuity:'VERIFIED_DUAL_SIGNED_SUCCESSION',
    freshness:'UNVERIFIED',externalCustody:'UNVERIFIED',independence:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
