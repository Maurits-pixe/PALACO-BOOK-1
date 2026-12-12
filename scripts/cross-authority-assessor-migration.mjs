// Phase 255: dual-signed assessor roster migration across verified authority rotation.
import { createHash,createPublicKey,verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyAuthorityRotation } from './registry-authority-rotation.mjs';
import { verifyAssessorRosterAdvance,encodeAssessorRoster } from './assessor-revocation-continuity.mjs';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid migration field');
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid migration tuple');
  const out=[];
  for(let i=0;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid migration entry');
    out.push(d.value);
  }
  return out;
}
export function encodeAssessorMigration(rotationDigest,previousRoster,nextRoster,oldAuthority,newAuthority){
  for(const v of [rotationDigest,previousRoster,nextRoster,oldAuthority,newAuthority])hex(v);
  if(oldAuthority===newAuthority||previousRoster===nextRoster)throw new Error('Migration identity unchanged');
  return 'PALACO-BOOK1-ASSESSOR-MIGRATION-V1\n'+JSON.stringify([1,rotationDigest,previousRoster,nextRoster,oldAuthority,newAuthority]);
}
// Migration alone changes custody, not roster membership. All pins are external.
// Later membership changes require a separate verified roster advance.
export function verifyAssessorMigration(expectedDigest,oldSignature,newSignature,rotationInputs,oldRosterInputs,nextRoster){
  hex(expectedDigest);hex(oldSignature,128);hex(newSignature,128);
  const rot=tuple(rotationInputs,7),oldReg=tuple(rot[3],6),newReg=tuple(rot[4],6);
  // Rotation API has eight arguments; final signature is paired with the new revocation envelope.
  const [revocation,revocationSignature]=tuple(rot[6],2);
  const oldRev=tuple(rot[5],4);
  const rotation=verifyAuthorityRotation(rot[0],rot[1],rot[2],oldReg,newReg,oldRev,revocation,revocationSignature);
  const previous=verifyAssessorRosterAdvance(...tuple(oldRosterInputs,5),oldReg);
  const registry=verifyExternalAnchorRegistry(...newReg);
  const forbidden=new Set([registry.authority,...registry.entries.map(e=>e.fingerprint)]);
  const retired=new Set(rotation.retired);
  if([...previous.active,...previous.revoked].some(fp=>forbidden.has(fp))||
    previous.active.some(fp=>retired.has(fp)))throw new Error('Assessor migration key overlap');
  if(previous.generation===Number.MAX_SAFE_INTEGER)throw new Error('Assessor generation exhausted');
  const canonical=encodeAssessorRoster(previous.generation+1,previous.digest,registry.digest,previous.active,previous.revoked);
  if(typeof nextRoster!=='string'||nextRoster.length>720000||nextRoster!==canonical)
    throw new Error('Assessor migration roster continuity mismatch');
  const nextDigest=sha(canonical),body=encodeAssessorMigration(rotation.digest,previous.digest,nextDigest,rotation.oldAuthority,rotation.newAuthority);
  if(sha(body)!==expectedDigest)throw new Error('Assessor migration commitment mismatch');
  for(const [args,signature] of [[oldReg,oldSignature],[newReg,newSignature]]){
    const key=createPublicKey({key:Buffer.from(args[3],'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(body),key,Buffer.from(signature,'hex')))throw new Error('Invalid migration signature');
  }
  return Object.freeze({digest:expectedDigest,rotationDigest:rotation.digest,previousRoster:previous.digest,
    rosterDigest:nextDigest,generation:previous.generation+1,registryDigest:registry.digest,
    active:previous.active,revoked:previous.revoked,continuity:'VERIFIED_DUAL_SIGNED_ROSTER_MIGRATION',
    freshness:'UNVERIFIED',externalCustody:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
