// Phase 257: compare signed observations, not proof of two valid underlying histories.
import { createHash,createPublicKey,verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { verifyCurrentAssessorDeclaration } from './assessor-revocation-continuity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid split-view field');
  return v;
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid split-view tuple');
  const out=[];
  for(let i=0;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid split-view entry');
    out.push(d.value);
  }
  return out;
}
export function encodeRegisterObservation(registry,registryGeneration,eligibilityDigest,targetGeneration,context,head,signer){
  for(const v of [registry,eligibilityDigest,context,head,signer])hex(v);
  for(const n of [registryGeneration,targetGeneration])
    if(!Number.isSafeInteger(n)||n<1)throw new Error('Invalid observation generation');
  return 'PALACO-BOOK1-REGISTER-OBSERVATION-V1\n'+JSON.stringify([1,registry,registryGeneration,eligibilityDigest,targetGeneration,context,head,signer]);
}
// The eligibility snapshot is a separate, externally pinned authorization context.
// Observed heads are claims about a target generation, not validated histories.
export function compareRegisterObservations(first,second,registryInputs,revocationInputs,independenceInputs,rosterInputs,
  trustedEligibilityDigest,targetGeneration,context){
  hex(trustedEligibilityDigest);hex(context);
  const reg=tuple(registryInputs,6),rev=tuple(revocationInputs,4),ind=tuple(independenceInputs,5),roster=tuple(rosterInputs,5);
  const registry=verifyExternalAnchorRegistry(...reg);
  const eligibility=verifyRevocationAdvance(...rev,...reg);
  if(eligibility.digest!==trustedEligibilityDigest)throw new Error('Split-view eligibility anchor mismatch');
  const assessor=verifyCurrentAssessorDeclaration(ind,roster,reg);
  if(eligibility.revoked.includes(assessor.assessor))throw new Error('Ineligible observation assessor');
  function inspect(input){
    const [head,signer,signature]=tuple(input,3);
    hex(head);hex(signer);hex(signature,128);
    const entry=registry.entries.find(e=>e.fingerprint===signer&&e.role==='CUSTODY');
    if(!entry||eligibility.revoked.includes(signer))throw new Error('Ineligible observation witness');
    const encoded=encodeRegisterObservation(registry.digest,registry.generation,eligibility.digest,targetGeneration,context,head,signer);
    const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw new Error('Invalid observation signature');
    return [signer,head,sha(encoded),signature];
  }
  const a=inspect(first),b=inspect(second);
  if(a[0]===b[0])throw new Error('Distinct observation witnesses required');
  const rows=[a,b].sort((x,y)=>x[0]<y[0]?-1:1);
  const conflict=a[1]!==b[1];
  const encoded=JSON.stringify([1,registry.digest,registry.generation,eligibility.digest,assessor.declarationDigest,
    assessor.rosterDigest,targetGeneration,context,rows,conflict?'CONFLICT':'MATCH']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-SPLIT-VIEW-V1\0'+encoded),
    comparison:conflict?'CONFLICTING_SIGNED_OBSERVATIONS':'MATCHING_SIGNED_OBSERVATIONS',
    disposition:conflict?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',
    independence:'ATTESTED_DOMAINS_NOT_REAL_WORLD_PROOF',underlyingHistories:'UNVERIFIED',
    freshness:'UNVERIFIED',custody:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
