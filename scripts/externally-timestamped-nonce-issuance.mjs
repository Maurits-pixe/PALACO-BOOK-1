// Phase 283: offline dual external time receipts with explicit uncertainty intervals.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyNonceTemporalPrecedence} from './nonce-issuance-temporal-precedence.mjs';
import {verifyExternalAnchorRegistry} from './external-trust-anchor-registry.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid timestamp field');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw Error('Invalid timestamp tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid timestamp entry');
    return d.value;
  });
}
export function encodeExternalNonceTimestamp(issuanceDigest,issuanceSignature,nonce,registryDigest,authority,serial,earliest,latest){
  for(const v of [issuanceDigest,nonce,registryDigest,authority,serial])hex(v);
  hex(issuanceSignature,128);
  if(!Number.isSafeInteger(earliest)||!Number.isSafeInteger(latest)||earliest<0||latest<earliest||latest-earliest>1000)
    throw Error('Invalid timestamp interval');
  return 'PALACO-BOOK1-EXTERNAL-NONCE-TIMESTAMP-V1\n'+JSON.stringify([1,issuanceDigest,issuanceSignature,nonce,registryDigest,authority,serial,earliest,latest]);
}
// The two external keys and exact receipt digests must be obtained independently.
// Signed intervals are attested, not proof of actual clock accuracy or RFC 3161.
export function verifyExternallyTimestampedNonce(issuanceInputs,freshnessInputs,witnessInputs,linkInputs,receipts,keys,pins){
  const issuance=tuple(issuanceInputs,4),freshness=tuple(freshnessInputs,18);
  const witness=tuple(witnessInputs,5),link=tuple(linkInputs,4);
  const causal=verifyNonceTemporalPrecedence(issuance,freshness,witness,link);
  const registry=verifyExternalAnchorRegistry(...freshness.slice(12));
  const forbidden=new Set([registry.authority,...registry.entries.map(e=>e.fingerprint)]);
  const keyRows=tuple(keys,2).map((v)=>{
    const [encoded,pin]=tuple(v,2),der=Buffer.from(hex(encoded,88),'hex');
    const pub=createPublicKey({key:der,format:'der',type:'spki'});
    if(pub.asymmetricKeyType!=='ed25519'||!pub.export({format:'der',type:'spki'}).equals(der)||sha(der)!==hex(pin))
      throw Error('Untrusted timestamp authority');
    if(forbidden.has(pin))throw Error('Timestamp authority overlaps registry');
    return {pub,pin};
  });
  if(keyRows[0].pin===keyRows[1].pin)throw Error('Distinct timestamp authorities required');
  const expected=tuple(pins,2).map(v=>hex(v)),rows=tuple(receipts,2);
  const intervals=[],serials=new Set(),used=new Set();
  for(let i=0;i<2;i++){
    const [body,signature]=tuple(rows[i],2);
    hex(signature,128);
    const domain='PALACO-BOOK1-EXTERNAL-NONCE-TIMESTAMP-V1\n';
    if(typeof body!=='string'||body.length>2048||!body.startsWith(domain)||sha(body)!==expected[i])
      throw Error('Timestamp commitment mismatch');
    const [version,digest,issSig,nonce,reg,authority,serial,earliest,latest]=tuple(JSON.parse(body.slice(domain.length)),9);
    if(version!==1||body!==encodeExternalNonceTimestamp(issuance[1],issuance[2],causal.nonce,registry.digest,authority,serial,earliest,latest))
      throw Error('Timestamp issuance binding mismatch');
    const k=keyRows.find(k=>k.pin===authority);
    if(!k||used.has(authority)||serials.has(serial))throw Error('Timestamp identity mismatch');
    if(!verify(null,Buffer.from(body),k.pub,Buffer.from(signature,'hex')))throw Error('Invalid timestamp signature');
    if(latest>causal.observedAt||causal.linkedAt-earliest>300000)throw Error('Timestamp precedence mismatch');
    used.add(authority);serials.add(serial);intervals.push([earliest,latest,expected[i]]);
  }
  if(Math.max(...intervals.map(v=>v[0]))>Math.min(...intervals.map(v=>v[1])))throw Error('Timestamp intervals disagree');
  const ordered=intervals.map(v=>v[2]).sort();
  return Object.freeze({digest:sha('PALACO-BOOK1-EXTERNAL-NONCE-TIMESTAMP-PROOF-V1\0'+JSON.stringify([causal.digest,ordered])),
    causalDigest:causal.digest,issuanceDigest:issuance[1],nonce:causal.nonce,receiptDigests:Object.freeze(ordered),
    timestampEvidence:'DUAL_SIGNED_INTERVALS_VERIFIED',clockTrust:'UNVERIFIED',rfc3161:'NOT_IMPLEMENTED',
    externalPublication:'UNVERIFIED',organizationalIndependence:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
