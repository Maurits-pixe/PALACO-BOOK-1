// Phase 256: independently pinned revocation freshness, tied to the storage freshness proof.
import { createHash,createPublicKey,verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyAnchorFreshness } from './external-anchor-freshness.mjs';
import { consumeFreshnessNonce } from './durable-freshness-nonce.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid revocation freshness field');
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid revocation freshness tuple');
  const out=[];
  for(let i=0;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value')||!['string','number'].includes(typeof d.value))
      throw new Error('Invalid revocation freshness entry');
    out.push(d.value);
  }
  return out;
}
export function encodeRevocationFreshness(registry,registryGeneration,revocation,revocationGeneration,freshnessDigest,nonce,signer){
  for(const v of [registry,revocation,freshnessDigest,nonce,signer])hex(v);
  for(const n of [registryGeneration,revocationGeneration])
    if(!Number.isSafeInteger(n)||n<1)throw new Error('Invalid revocation freshness generation');
  return 'PALACO-BOOK1-REVOCATION-FRESHNESS-V1\n'+JSON.stringify([1,registry,registryGeneration,revocation,revocationGeneration,freshnessDigest,nonce,signer]);
}
// The exact current revocation digest and generation are externally retained pins.
// A distinct CUSTODY signer attests the same nonce-bound freshness statement as TIME.
// This establishes consistency with supplied pins, not global latest-state knowledge.
export function verifyRevocationFreshness(encoded,expectedDigest,signature,trustedRevocation,trustedGeneration,signer,freshnessInputs){
  for(const v of [expectedDigest,trustedRevocation,signer])hex(v);
  hex(signature,128);
  const args=tuple(freshnessInputs,18),regArgs=args.slice(12),revArgs=args.slice(8,12);
  const registry=verifyExternalAnchorRegistry(...regArgs);
  const rev=verifyRevocationAdvance(...revArgs,...regArgs);
  if(rev.digest!==trustedRevocation||rev.generation!==trustedGeneration)throw new Error('Revocation freshness anchor mismatch');
  const fresh=verifyAnchorFreshness(...args);
  const entry=registry.entries.find(e=>e.fingerprint===signer&&e.role==='CUSTODY');
  if(!entry||rev.revoked.includes(signer)||signer===fresh.signer)throw new Error('Ineligible revocation freshness witness');
  const canonical=encodeRevocationFreshness(registry.digest,registry.generation,rev.digest,rev.generation,fresh.digest,fresh.nonce,signer);
  if(typeof encoded!=='string'||encoded.length>2048||encoded!==canonical||sha(encoded)!==expectedDigest)
    throw new Error('Revocation freshness commitment mismatch');
  const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw new Error('Invalid revocation freshness signature');
  return Object.freeze({digest:expectedDigest,revocationDigest:rev.digest,generation:rev.generation,
    registryDigest:registry.digest,nonce:fresh.nonce,freshnessDigest:fresh.digest,signer,timeSigner:fresh.signer,
    freshness:'MATCHES_SUPPLIED_CURRENT_ANCHORS_AND_TIME_WINDOW',globalLatestState:'UNVERIFIED',
    clockTrust:'UNVERIFIED',independence:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function consumeRevocationFreshness(directory,encoded,expectedDigest,signature,trustedRevocation,trustedGeneration,signer,freshnessInputs){
  const args=tuple(freshnessInputs,18);
  const evidence=verifyRevocationFreshness(encoded,expectedDigest,signature,trustedRevocation,trustedGeneration,signer,args);
  const marker=consumeFreshnessNonce(directory,...args);
  return Object.freeze({...evidence,markerDigest:marker.markerDigest,nonceStatus:marker.status,
    markerScope:'UNDERLYING_FRESHNESS_ATTESTATION',externalRollbackProtection:'UNVERIFIED'});
}
