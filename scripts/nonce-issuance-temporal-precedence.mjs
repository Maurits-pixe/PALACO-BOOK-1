// Phase 273: signed causal dependency, not independently established wall-clock time.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyNonceIssuance} from './independent-nonce-issuance-custody.mjs';
import {verifyAnchorFreshness} from './external-anchor-freshness.mjs';
import {verifyExternalAnchorRegistry} from './external-trust-anchor-registry.mjs';
import {verifyRevocationAdvance} from './historical-revocation-continuity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid temporal evidence field');
  return v;
}
function time(v){if(!Number.isSafeInteger(v)||v<0)throw Error('Invalid temporal evidence time');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw Error('Invalid temporal evidence tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid temporal evidence entry');
    if(typeof d.value==='string'){
      if(d.value.length>720000||Buffer.byteLength(d.value)>720000)throw Error('Temporal evidence field limit');
    }else if(!Number.isSafeInteger(d.value))throw Error('Invalid temporal evidence primitive');
    return d.value;
  });
}
export function encodeIssuanceTimeWitness(issuanceDigest,issuanceSignature,nonce,registry,revocation,observedAt,witness){
  for(const v of [issuanceDigest,nonce,registry,revocation,witness])hex(v);
  hex(issuanceSignature,128);time(observedAt);
  return 'PALACO-BOOK1-ISSUANCE-TIME-WITNESS-V1\n'+JSON.stringify([1,issuanceDigest,issuanceSignature,nonce,registry,revocation,observedAt,witness]);
}
export function encodeFreshnessCausalLink(freshnessDigest,freshnessSignature,witnessDigest,witnessSignature,nonce,linkedAt,signer){
  for(const v of [freshnessDigest,witnessDigest,nonce,signer])hex(v);
  hex(freshnessSignature,128);hex(witnessSignature,128);time(linkedAt);
  return 'PALACO-BOOK1-FRESHNESS-CAUSAL-LINK-V1\n'+JSON.stringify([1,freshnessDigest,freshnessSignature,witnessDigest,witnessSignature,nonce,linkedAt,signer]);
}
// The witness signs the already signed issuance; the TIME signer then signs
// the exact witness signature and original freshness signature. This establishes
// dependencies of signed bytes, not creation time of the legacy freshness signature.
export function verifyNonceTemporalPrecedence(issuanceInputs,freshnessInputs,witnessInputs,linkInputs){
  const [issuanceBody,issuancePin,issuanceSig,issuer]=tuple(issuanceInputs,4);
  const a=tuple(freshnessInputs,18);
  const [wBody,wPin,wSig,witness,observedAt]=tuple(witnessInputs,5);
  const [lBody,lPin,lSig,linkedAt]=tuple(linkInputs,4);
  for(const p of [wPin,lPin,witness])hex(p);
  for(const s of [wSig,lSig])hex(s,128);
  time(observedAt);time(linkedAt);
  const issuance=verifyNonceIssuance(issuanceBody,issuancePin,issuanceSig,issuer,a);
  const fresh=verifyAnchorFreshness(...a);
  const registry=verifyExternalAnchorRegistry(...a.slice(12));
  const rev=verifyRevocationAdvance(...a.slice(8,12),...a.slice(12));
  if(observedAt>=fresh.issuedAt||linkedAt<fresh.issuedAt||linkedAt>=fresh.expiresAt||linkedAt>a[3]||
    linkedAt-observedAt>300000)throw Error('Temporal evidence order mismatch');
  if(witness===fresh.signer||witness===issuer)throw Error('Distinct temporal witnesses required');
  function check(fp,body,sig){
    const entry=registry.entries.find(e=>e.fingerprint===fp&&e.role==='TIME');
    if(!entry||rev.revoked.includes(fp))throw Error('Ineligible temporal witness');
    const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
    if(!verify(null,Buffer.from(body),key,Buffer.from(sig,'hex')))throw Error('Invalid temporal signature');
  }
  const expectedWitness=encodeIssuanceTimeWitness(issuance.issuanceDigest,issuanceSig,fresh.nonce,registry.digest,rev.digest,observedAt,witness);
  if(wBody!==expectedWitness||sha(wBody)!==wPin)throw Error('Temporal witness commitment mismatch');
  check(witness,wBody,wSig);
  const expectedLink=encodeFreshnessCausalLink(fresh.digest,a[1],wPin,wSig,fresh.nonce,linkedAt,fresh.signer);
  if(lBody!==expectedLink||sha(lBody)!==lPin)throw Error('Temporal causal link mismatch');
  check(fresh.signer,lBody,lSig);
  return Object.freeze({digest:sha('PALACO-BOOK1-TEMPORAL-PRECEDENCE-V1\0'+JSON.stringify([issuancePin,wPin,lPin,fresh.digest])),
    nonce:fresh.nonce,issuanceDigest:issuancePin,witnessDigest:wPin,linkDigest:lPin,freshnessDigest:fresh.digest,
    observedAt,linkedAt,witness,signer:fresh.signer,causality:'SIGNED_DEPENDENCY_VERIFIED',
    legacyFreshnessSigningOrder:'UNVERIFIED',clockTrust:'UNVERIFIED',externalPublication:'UNVERIFIED',
    independence:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
