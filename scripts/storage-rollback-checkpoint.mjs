// Phase 237: rollback detection against a separately retained exact checkpoint.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { buildIntegratedAssurance } from './integrated-constitutional-assurance.mjs';
const DOMAIN='PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid storage checkpoint field');
  return v;
}
export function encodeStorageCheckpoint(generation,registry,revocation,historyHead,assurance,witness){
  if(!Number.isSafeInteger(generation)||generation<1) throw new Error('Invalid storage generation');
  for(const v of [registry,revocation,historyHead,assurance,witness]) hex(v);
  return DOMAIN+JSON.stringify([1,generation,registry,revocation,historyHead,assurance,witness]);
}
// The exact current external digest and generation must never be sourced from
// the storage under audit. This function does not implement external custody.
export function verifyStorageCheckpoint(encoded,trustedDigest,trustedGeneration,signature,
  directory,history,count,head,transitionFingerprint,bundles,spent,
  previousRevocation,trustedPreviousRevocation,nextRevocation,revocationSignature,
  registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature){
  hex(trustedDigest);hex(signature,128);
  if(typeof encoded!=='string'||encoded.length>1024||!encoded.startsWith(DOMAIN)||sha(encoded)!==trustedDigest)
    throw new Error('Storage checkpoint anchor mismatch');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==7||v[0]!==1||encodeStorageCheckpoint(...v.slice(1))!==encoded)
    throw new Error('Noncanonical storage checkpoint');
  const [,generation,registryPin,revocationPin,historyHead,assurancePin,witness]=v;
  if(generation!==trustedGeneration||registryPin!==registryDigest||historyHead!==head)
    throw new Error('Storage checkpoint state mismatch');
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  const revocation=verifyRevocationAdvance(previousRevocation,trustedPreviousRevocation,nextRevocation,revocationSignature,
    registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  if(revocation.digest!==revocationPin) throw new Error('Storage revocation mismatch');
  const signer=registry.entries.find(e=>e.fingerprint===witness&&e.role==='CUSTODY');
  if(!signer||revocation.revoked.includes(witness)) throw new Error('Ineligible storage witness');
  if(!registry.entries.some(e=>e.fingerprint===transitionFingerprint&&e.role==='TRANSITION')||
    revocation.revoked.includes(transitionFingerprint)) throw new Error('Ineligible transition signer');
  const key=createPublicKey({key:Buffer.from(signer.publicKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex'))) throw new Error('Invalid storage witness signature');
  const report=buildIntegratedAssurance(directory,history,count,head,transitionFingerprint,bundles,spent);
  if(report.digest!==assurancePin) throw new Error('Storage assurance mismatch');
  return Object.freeze({generation,digest:trustedDigest,registryDigest,revocationDigest:revocation.digest,
    assuranceDigest:report.digest,witness,rollbackCheck:'MATCHES_SUPPLIED_EXTERNAL_CHECKPOINT',
    freshness:'UNVERIFIED',externalCustody:'UNVERIFIED',independence:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
