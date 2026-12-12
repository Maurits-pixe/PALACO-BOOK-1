// Phase 269: path-free, canonical evidence exchange. No extraction or execution.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
const DOMAIN='PALACO-BOOK1-PORTABLE-EVIDENCE-V1\n';
const MAX_BYTES=8*1024*1024,MAX_ITEM=2*1024*1024,MAX_ITEMS=64;
const sha=v=>createHash('sha256').update(v).digest('hex');
const kinds=new Set(['ASSURANCE','NONCE_ISSUANCE','NONCE_CONSUMPTION','SPLIT_VIEW','REVOCATION_MONITOR','CRASH_REPORT']);
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid portable evidence digest');
  return v;
}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid portable evidence list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid portable evidence entry');
    return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid portable evidence tuple');return a;}
function canonicalPayload(value){
  if(typeof value!=='string'||value.length<4||value.length>Math.ceil(MAX_ITEM/3)*4||
    value.length%4!==0||!/^[A-Za-z0-9+/]+={0,2}$/.test(value))throw Error('Invalid portable evidence base64');
  const bytes=Buffer.from(value,'base64');
  if(bytes.length<1||bytes.length>MAX_ITEM||bytes.toString('base64')!==value)throw Error('Noncanonical portable evidence payload');
  return bytes;
}
// Entries: [kind, logical identity, content digest, canonical base64].
// No path, timestamp, permission, platform or filename is part of the identity.
export function encodePortableEvidence(generation,context,signer,entries){
  hex(context);hex(signer);
  if(!Number.isSafeInteger(generation)||generation<1)throw Error('Invalid portable evidence generation');
  const captured=list(entries,MAX_ITEMS),seen=new Set(),rows=[];
  if(!captured.length)throw Error('Empty portable evidence bundle');
  let budget=0;
  for(const entry of captured){
    const [kind,id,digest,payload]=tuple(entry,4);
    if(typeof kind!=='string'||!kinds.has(kind))throw Error('Unsupported portable evidence kind');
    hex(id);hex(digest);
    if(seen.has(id))throw Error('Duplicate portable evidence identity');
    seen.add(id);
    const bytes=canonicalPayload(payload);
    budget+=bytes.length;
    if(budget>MAX_BYTES)throw Error('Portable evidence aggregate limit');
    if(sha(bytes)!==digest)throw Error('Portable evidence payload digest mismatch');
    rows.push([kind,id,digest,payload]);
  }
  rows.sort((a,b)=>a[1]<b[1]?-1:1);
  return DOMAIN+JSON.stringify([1,generation,context,signer,rows]);
}
// Externally retained bundle digest, generation, context and signer are mandatory.
// Content validation does not imply semantic trust, safe extraction or platform durability.
export function verifyPortableEvidence(encoded,pin,generation,context,signer,keyHex,signature){
  hex(pin);hex(context);hex(signer);hex(keyHex,88);hex(signature,128);
  if(typeof encoded!=='string'||encoded.length>12*1024*1024||!encoded.startsWith(DOMAIN)||sha(encoded)!==pin)
    throw Error('Portable evidence commitment mismatch');
  const parsed=tuple(JSON.parse(encoded.slice(DOMAIN.length)),5);
  if(parsed[0]!==1||parsed[1]!==generation||parsed[2]!==context||parsed[3]!==signer||
    encodePortableEvidence(generation,context,signer,parsed[4])!==encoded)
    throw Error('Portable evidence canonical binding mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==signer)
    throw Error('Untrusted portable evidence signer');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid portable evidence signature');
  const entries=Object.freeze(parsed[4].map(([kind,id,digest,payload])=>Object.freeze({kind,id,digest,size:Buffer.from(payload,'base64').length})));
  return Object.freeze({digest:pin,generation,context,signer,entries,count:entries.length,
    integrity:'VERIFIED_CANONICAL_CONTENT',representation:'PLATFORM_INDEPENDENT_BYTES',
    semanticEvidence:'NOT_VERIFIED_BY_BUNDLE',externalCustody:'UNVERIFIED',platformCertification:'NOT_CERTIFIED',
    extraction:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
