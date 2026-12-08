// Phase 232: externally pinned registry authority; no self-established trust.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
const DOMAIN='PALACO-BOOK1-EXTERNAL-ANCHOR-REGISTRY-V1\n';
const ROLES=new Set(['CHECKPOINT','TRANSITION','CUSTODY','TIME']);
const MAX=256;
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid anchor field');
  return v;
}
const sha=b=>createHash('sha256').update(b).digest('hex');
function publicKey(encoded){
  const der=Buffer.from(hex(encoded,88),'hex');
  const key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der))
    throw new Error('Invalid canonical Ed25519 key');
  return {key,fingerprint:sha(der)};
}
function own(obj,name){
  if(!obj||typeof obj!=='object'||types.isProxy(obj)) throw new Error('Invalid anchor object');
  const d=Object.getOwnPropertyDescriptor(obj,name);
  if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid anchor property');
  return d.value;
}
export function encodeExternalAnchorRegistry(generation,entries){
  if(!Number.isSafeInteger(generation)||generation<1) throw new Error('Invalid registry generation');
  if(types.isProxy(entries)||!Array.isArray(entries)||entries.length<1||entries.length>MAX) throw new Error('Invalid registry entries');
  const rows=[],seen=new Set();
  for(let i=0,n=entries.length;i<n;i++){
    const entry=own(entries,String(i));
    const role=own(entry,'role'),encodedKey=own(entry,'publicKeyHex'),fingerprint=hex(own(entry,'fingerprint'));
    if(!ROLES.has(role)||publicKey(encodedKey).fingerprint!==fingerprint) throw new Error('Invalid anchor role or fingerprint');
    if(seen.has(fingerprint)) throw new Error('Duplicate or overlapping anchor key');
    seen.add(fingerprint);rows.push([fingerprint,role,encodedKey]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  return DOMAIN+JSON.stringify([1,generation,rows]);
}
// Both authority fingerprint and registry digest must originate outside the supplied registry.
export function verifyExternalAnchorRegistry(encoded,expectedDigest,expectedGeneration,authorityKeyHex,trustedAuthorityFingerprint,signatureHex){
  hex(expectedDigest);hex(trustedAuthorityFingerprint);hex(signatureHex,128);
  if(typeof encoded!=='string'||encoded.length>50000||!encoded.startsWith(DOMAIN)||sha(encoded)!==expectedDigest)
    throw new Error('Registry commitment mismatch');
  const authority=publicKey(authorityKeyHex);
  if(authority.fingerprint!==trustedAuthorityFingerprint) throw new Error('Untrusted registry authority');
  if(!verify(null,Buffer.from(encoded,'utf8'),authority.key,Buffer.from(signatureHex,'hex'))) throw new Error('Invalid registry signature');
  const parsed=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(parsed)||parsed.length!==3||parsed[0]!==1||parsed[1]!==expectedGeneration||
    !Array.isArray(parsed[2])||parsed[2].length>MAX) throw new Error('Registry generation or structure mismatch');
  const entries=parsed[2].map(row=>{
    if(!Array.isArray(row)||row.length!==3) throw new Error('Invalid registry row');
    return {fingerprint:row[0],role:row[1],publicKeyHex:row[2]};
  });
  if(encodeExternalAnchorRegistry(parsed[1],entries)!==encoded) throw new Error('Noncanonical registry');
  if(entries.some(e=>e.fingerprint===trustedAuthorityFingerprint)) throw new Error('Registry authority role overlap');
  return Object.freeze({generation:expectedGeneration,digest:expectedDigest,authority:trustedAuthorityFingerprint,
    entries:Object.freeze(entries.map(e=>Object.freeze(e))),integrity:'VERIFIED_AGAINST_PINNED_AUTHORITY',
    independence:'UNVERIFIED',custody:'UNVERIFIED',recoveryExecution:'BLOCKED',authorization:'DENY'});
}
