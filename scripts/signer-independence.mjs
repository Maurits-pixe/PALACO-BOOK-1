// Phase 235: externally attested control-domain separation, not proof of real-world independence.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { verifyExternalAnchorRegistry } from './external-trust-anchor-registry.mjs';
const DOMAIN='PALACO-BOOK1-SIGNER-INDEPENDENCE-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v)) throw new Error('Invalid independence field');
  return v;
}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o)) throw new Error('Invalid independence object');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid independence property');
  return d.value;
}
export function encodeSignerIndependence(registryDigest,generation,assessor,authorityDomain,assessorDomain,entries){
  for(const v of [registryDigest,assessor,authorityDomain,assessorDomain]) hex(v);
  if(!Number.isSafeInteger(generation)||generation<1) throw new Error('Invalid independence generation');
  if(types.isProxy(entries)||!Array.isArray(entries)||entries.length<1||entries.length>256) throw new Error('Invalid independence entries');
  if(authorityDomain===assessorDomain) throw new Error('Overlapping control domain');
  const keys=new Set(),domains=new Set([authorityDomain,assessorDomain]),rows=[];
  for(let i=0,n=entries.length;i<n;i++){
    const entry=own(entries,String(i));
    const fingerprint=hex(own(entry,'fingerprint')),domain=hex(own(entry,'controlDomain'));
    if(keys.has(fingerprint)||fingerprint===assessor) throw new Error('Overlapping signer identity');
    if(domains.has(domain)) throw new Error('Overlapping control domain');
    keys.add(fingerprint);domains.add(domain);rows.push([fingerprint,domain]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  return DOMAIN+JSON.stringify([1,registryDigest,generation,assessor,authorityDomain,assessorDomain,rows]);
}
// Assessor fingerprint, authority fingerprint and registry anchors must be externally trusted.
export function verifySignerIndependence(encoded,expectedDigest,signature,assessorKeyHex,trustedAssessor,
  registryEncoded,registryDigest,generation,authorityKey,authorityFingerprint,registrySignature){
  hex(expectedDigest);hex(signature,128);hex(trustedAssessor);hex(assessorKeyHex,88);
  if(typeof encoded!=='string'||encoded.length>50000||!encoded.startsWith(DOMAIN)||sha(encoded)!==expectedDigest)
    throw new Error('Independence commitment mismatch');
  const registry=verifyExternalAnchorRegistry(registryEncoded,registryDigest,generation,authorityKey,authorityFingerprint,registrySignature);
  if(trustedAssessor===registry.authority||registry.entries.some(e=>e.fingerprint===trustedAssessor))
    throw new Error('Assessor key overlap');
  const der=Buffer.from(assessorKeyHex,'hex');
  const key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==trustedAssessor)
    throw new Error('Untrusted independence assessor');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex'))) throw new Error('Invalid independence signature');
  const v=JSON.parse(encoded.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==7||v[0]!==1||v[1]!==registry.digest||v[2]!==registry.generation||v[3]!==trustedAssessor||
    !Array.isArray(v[6])||v[6].length!==registry.entries.length) throw new Error('Independence registry mismatch');
  const entries=v[6].map(row=>{
    if(!Array.isArray(row)||row.length!==2) throw new Error('Invalid independence row');
    return {fingerprint:row[0],controlDomain:row[1]};
  });
  if(encodeSignerIndependence(v[1],v[2],v[3],v[4],v[5],entries)!==encoded) throw new Error('Noncanonical independence declaration');
  if(entries.some((e,i)=>e.fingerprint!==registry.entries[i].fingerprint)) throw new Error('Independence signer coverage mismatch');
  return Object.freeze({digest:expectedDigest,registry:registry.digest,generation,assessor:trustedAssessor,
    entries:Object.freeze(entries.map(e=>Object.freeze(e))),authorityDomain:v[4],assessorDomain:v[5],
    signature:'VERIFIED_AGAINST_PINNED_ASSESSOR',domainSeparation:'ATTESTED_DISTINCT',
    independence:'UNVERIFIED_IN_REAL_WORLD',custody:'UNVERIFIED',recoveryExecution:'BLOCKED',authorization:'DENY'});
}
