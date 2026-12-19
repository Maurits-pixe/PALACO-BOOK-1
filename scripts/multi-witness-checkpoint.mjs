// Phase 243: multiple distinct registered witnesses sign the same pinned checkpoint.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { verifySignerIndependence } from './signer-independence.mjs';
import { encodeStorageCheckpoint } from './storage-rollback-checkpoint.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid quorum field');
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid quorum tuple');
  const out=[];
  for(let i=0;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid quorum entry');
    out.push(d.value);
  }
  return out;
}
export function encodeWitnessCheckpoint(checkpoint,generation,registry,revocation,independence,threshold){
  for(const v of [checkpoint,registry,revocation,independence])hex(v);
  if(!Number.isSafeInteger(generation)||generation<1||!Number.isSafeInteger(threshold)||threshold<2||threshold>16)
    throw new Error('Invalid quorum policy');
  return 'PALACO-BOOK1-MULTI-WITNESS-CHECKPOINT-V1\n'+JSON.stringify([1,checkpoint,generation,registry,revocation,independence,threshold]);
}
// Threshold and exact checkpoint digest are externally pinned policy inputs.
// This verifies distinct attested domains, not actual organizational independence.
export function verifyMultiWitnessCheckpoint(storageEncoded,trustedDigest,trustedGeneration,threshold,witnesses,
  independenceInputs,revocationInputs,registryInputs){
  hex(trustedDigest);
  if(!Number.isSafeInteger(threshold)||threshold<2||threshold>16)throw new Error('Invalid quorum policy');
  if(types.isProxy(witnesses)||!Array.isArray(witnesses)||witnesses.length<threshold||witnesses.length>16)
    throw new Error('Invalid witness quorum size');
  const rows=tuple(witnesses,witnesses.length).map(v=>tuple(v,2));
  const seen=new Set();
  for(const [fp,sig] of rows){hex(fp);hex(sig,128);if(seen.has(fp))throw new Error('Duplicate witness');seen.add(fp);}
  const registryArgs=tuple(registryInputs,6),revArgs=tuple(revocationInputs,4),indArgs=tuple(independenceInputs,5);
  if(typeof storageEncoded!=='string'||storageEncoded.length>1024||sha(storageEncoded)!==trustedDigest||
    !storageEncoded.startsWith('PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n'))throw new Error('Witness checkpoint commitment mismatch');
  const cp=JSON.parse(storageEncoded.slice('PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n'.length));
  if(!Array.isArray(cp)||cp.length!==7||cp[0]!==1||encodeStorageCheckpoint(...cp.slice(1))!==storageEncoded||
    cp[1]!==trustedGeneration)throw new Error('Witness checkpoint state mismatch');
  const registry=verifyExternalAnchorRegistry(...registryArgs);
  const rev=verifyRevocationAdvance(...revArgs,...registryArgs);
  const ind=verifySignerIndependence(...indArgs,...registryArgs);
  if(cp[2]!==registry.digest||cp[3]!==rev.digest)throw new Error('Witness registry or revocation mismatch');
  if(rev.revoked.includes(ind.assessor))throw new Error('Ineligible assessor');
  if(!seen.has(cp[6]))throw new Error('Primary storage witness absent');
  const body=encodeWitnessCheckpoint(trustedDigest,trustedGeneration,registry.digest,rev.digest,ind.digest,threshold);
  const domains=new Set(),verified=[];
  for(const [fp,sig] of rows){
    const entry=registry.entries.find(e=>e.fingerprint===fp&&e.role==='CUSTODY');
    const domain=ind.entries.find(e=>e.fingerprint===fp)?.controlDomain;
    if(!entry||!domain||rev.revoked.includes(fp)||domains.has(domain))throw new Error('Ineligible checkpoint witness');
    const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(body),key,Buffer.from(sig,'hex')))throw new Error('Invalid witness signature');
    domains.add(domain);verified.push(fp);
  }
  return Object.freeze({checkpoint:trustedDigest,generation:trustedGeneration,threshold,
    witnesses:Object.freeze(verified.sort()),digest:sha(body),quorum:'VERIFIED_DISTINCT_ATTESTED_DOMAINS',
    independence:'UNVERIFIED_IN_REAL_WORLD',freshness:'UNVERIFIED',storageReproduction:'NOT_PERFORMED',
    authorization:'DENY',recoveryExecution:'BLOCKED'});
}
