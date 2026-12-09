import {withSharedEvidenceWriter,assertPublicationAbsent} from './shared-evidence-writer-protocol.mjs';
// Phase 264: signed nonce issuance custody, linked to subsequent freshness consumption.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {realpathSync,mkdtempSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,rmSync,constants,fstatSync,readSync} from 'node:fs';
import {join} from 'node:path';
import {verifyAnchorFreshness} from './external-anchor-freshness.mjs';
import {verifyExternalAnchorRegistry} from './external-trust-anchor-registry.mjs';
import {verifyRevocationAdvance} from './historical-revocation-continuity.mjs';
import {consumeFreshnessNonce,readConsumedFreshnessNonce} from './durable-freshness-nonce.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid nonce issuance field');return v;}
function capture(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw Error('Invalid nonce issuance tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value')||!(typeof d.value==='string'||Number.isSafeInteger(d.value)))throw Error('Invalid nonce issuance entry');
    if(typeof d.value==='string'&&d.value.length>720000)throw Error('Nonce issuance input limit');
    return d.value;
  });
}
export function encodeNonceIssuance(nonce,checkpoint,registry,revocation,issuedAt,expiresAt,issuer){
  for(const v of [nonce,checkpoint,registry,revocation,issuer])hex(v);
  if(!Number.isSafeInteger(issuedAt)||issuedAt<0||!Number.isSafeInteger(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>300000)throw Error('Invalid nonce issuance window');
  return 'PALACO-BOOK1-NONCE-ISSUANCE-V1\n'+JSON.stringify([1,nonce,checkpoint,registry,revocation,issuedAt,expiresAt,issuer]);
}
// External digest and issuer pins must come from trusted custody, not the receipt.
export function verifyNonceIssuance(encoded,pin,signature,issuer,freshnessInputs){
  hex(pin);hex(signature,128);hex(issuer);
  const a=capture(freshnessInputs,18),fresh=verifyAnchorFreshness(...a);
  const registry=verifyExternalAnchorRegistry(...a.slice(12));
  const rev=verifyRevocationAdvance(...a.slice(8,12),...a.slice(12));
  const storage=JSON.parse(a[4].slice('PALACO-BOOK1-STORAGE-CHECKPOINT-V1\n'.length));
  const entry=registry.entries.find(e=>e.fingerprint===issuer&&e.role==='CUSTODY');
  if(!entry||rev.revoked.includes(issuer)||issuer===fresh.signer||issuer===storage[6])throw Error('Ineligible nonce issuer');
  const canonical=encodeNonceIssuance(fresh.nonce,fresh.checkpoint,registry.digest,rev.digest,fresh.issuedAt,fresh.expiresAt,issuer);
  if(typeof encoded!=='string'||encoded.length>2048||encoded!==canonical||sha(encoded)!==pin)throw Error('Nonce issuance commitment mismatch');
  const key=createPublicKey({key:Buffer.from(entry.publicKeyHex,'hex'),format:'der',type:'spki'});
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid nonce issuance signature');
  return Object.freeze({nonce:fresh.nonce,issuanceDigest:pin,freshnessDigest:fresh.digest,issuer,
    issuanceOrigin:'ATTESTED_NOT_OBSERVED',independence:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
function envelope(encoded,pin,signature){return JSON.stringify([1,encoded,pin,signature]);}
export function persistNonceIssuance(directory,encoded,pin,signature,issuer,freshnessInputs){
  const result=verifyNonceIssuance(encoded,pin,signature,issuer,freshnessInputs);
  const body=envelope(encoded,pin,signature);
  return withSharedEvidenceWriter(directory,'NONCE_ISSUANCE',root=>{
  const stage=mkdtempSync(join(root,'.palaco-nonce-issuance-')),temp=join(stage,'receipt');
  try{
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,join(root,result.nonce+'.nonce-issuance'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    return Object.freeze({...result,storageDigest:sha(body),externalRollbackProtection:'UNVERIFIED'});
  }finally{rmSync(stage,{recursive:true,force:true});}
  },root=>assertPublicationAbsent(root,result.nonce+'.nonce-issuance'));
}
export function readNonceIssuance(directory,encoded,pin,signature,issuer,storagePin,freshnessInputs){
  const result=verifyNonceIssuance(encoded,pin,signature,issuer,freshnessInputs);
  const body=Buffer.from(envelope(encoded,pin,signature));
  if(sha(body)!==hex(storagePin))throw Error('Nonce issuance storage anchor mismatch');
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw Error('Unsupported nonce issuance inspection');
  const fd=openSync(join(realpathSync(directory),result.nonce+'.nonce-issuance'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size!==BigInt(body.length))throw Error('Invalid nonce issuance file');
    const buf=Buffer.alloc(body.length+1);let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd,{bigint:true});
    if(used!==body.length||!buf.subarray(0,used).equals(body)||before.size!==after.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs)throw Error('Nonce issuance content mismatch');
  }finally{closeSync(fd);}
  return Object.freeze({...result,storageDigest:storagePin,externalRollbackProtection:'UNVERIFIED'});
}
export function consumeIssuedNonce(directory,encoded,pin,signature,issuer,storagePin,freshnessInputs){
  const a=capture(freshnessInputs,18);
  const issuance=readNonceIssuance(directory,encoded,pin,signature,issuer,storagePin,a);
  const marker=consumeFreshnessNonce(directory,...a);
  return Object.freeze({...issuance,markerDigest:marker.markerDigest,status:marker.status});
}
export function verifyIssuedNonceConsumption(directory,encoded,pin,signature,issuer,storagePin,markerPin,freshnessInputs){
  const issuance=readNonceIssuance(directory,encoded,pin,signature,issuer,storagePin,freshnessInputs);
  const marker=readConsumedFreshnessNonce(directory,issuance.nonce,issuance.freshnessDigest,markerPin);
  return Object.freeze({...issuance,markerDigest:marker.markerDigest,status:marker.status});
}
