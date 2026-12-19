// Phase 242: bounded signed freshness attestation against externally supplied time and nonce.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { encodeStorageCheckpoint } from './storage-rollback-checkpoint.mjs';
const DOMAIN='PALACO-BOOK1-EXTERNAL-FRESHNESS-V1\n';
const MAX_WINDOW=300000;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid freshness field');
}
function time(v){
  if(!Number.isSafeInteger(v)||v<0)throw new Error('Invalid freshness time');
}
export function encodeAnchorFreshness(checkpoint,generation,registry,revocation,nonce,issuedAt,expiresAt,signer){
  for(const v of [checkpoint,registry,revocation,nonce,signer])hex(v);
  if(!Number.isSafeInteger(generation)||generation<1)throw new Error('Invalid freshness generation');
  time(issuedAt);time(expiresAt);
  if(expiresAt<=issuedAt||expiresAt-issuedAt>MAX_WINDOW)throw new Error('Invalid freshness window');
  return DOMAIN+JSON.stringify([1,checkpoint,generation,registry,revocation,nonce,issuedAt,expiresAt,signer]);
}
// trustedNow, expectedNonce and checkpoint pins must come from outside audited storage.
// This verifier does not establish clock trust, nonce issuance custody or single-use consumption.
export function verifyAnchorFreshness(encoded,signature,expectedNonce,trustedNow,
  storageEncoded,trustedStorageDigest,trustedGeneration,storageSignature,
  previousRevocation,trustedPreviousRevocation,nextRevocation,revocationSignature,
  registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature){
  hex(signature,128);hex(expectedNonce);hex(trustedStorageDigest);hex(storageSignature,128);time(trustedNow);
  if(typeof encoded!=='string'||encoded.length>2048||!encoded.startsWith(DOMAIN))throw new Error('Invalid freshness envelope');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==9||v[0]!==1||encodeAnchorFreshness(...v.slice(1))!==encoded)throw new Error('Noncanonical freshness envelope');
  const [,checkpoint,generation,registryPin,revocationPin,nonce,issuedAt,expiresAt,signer]=v;
  if(checkpoint!==trustedStorageDigest||generation!==trustedGeneration||registryPin!==registryDigest||nonce!==expectedNonce)
    throw new Error('Freshness anchor mismatch');
  if(trustedNow<issuedAt||trustedNow>=expiresAt)throw new Error('Freshness window expired or not yet valid');
  if(typeof storageEncoded!=='string'||storageEncoded.length>1024||sha(storageEncoded)!==checkpoint||
    !storageEncoded.startsWith('PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n'))throw new Error('Freshness storage commitment mismatch');
  const cp=JSON.parse(storageEncoded.slice('PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n'.length));
  if(!Array.isArray(cp)||cp.length!==7||cp[0]!==1||encodeStorageCheckpoint(...cp.slice(1))!==storageEncoded||
    cp[1]!==generation||cp[2]!==registryPin||cp[3]!==revocationPin)throw new Error('Freshness storage state mismatch');
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  const rev=verifyRevocationAdvance(previousRevocation,trustedPreviousRevocation,nextRevocation,revocationSignature,
    registryEncoded,registryDigest,registryGeneration,authorityKey,authorityFingerprint,registrySignature);
  if(rev.digest!==revocationPin)throw new Error('Freshness revocation mismatch');
  function check(fp,role,body,sig){
    const entry=registry.entries.find(e=>e.fingerprint===fp&&e.role===role);
    if(!entry||rev.revoked.includes(fp))throw new Error('Ineligible freshness signer');
    const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(body),key,Buffer.from(sig,'hex')))throw new Error('Invalid freshness signature');
  }
  check(cp[6],'CUSTODY',storageEncoded,storageSignature);
  check(signer,'TIME',encoded,signature);
  return Object.freeze({digest:sha(encoded),checkpoint,generation,nonce,issuedAt,expiresAt,signer,
    freshness:'WITHIN_SUPPLIED_TRUSTED_TIME_WINDOW',clockTrust:'UNVERIFIED',nonceCustody:'UNVERIFIED',
    storageReproduction:'NOT_PERFORMED',independence:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
