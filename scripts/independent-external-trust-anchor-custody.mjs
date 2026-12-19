// Phase 272: dual-signed external anchor custody history. Trust starts outside this module.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64),DOMAIN='PALACO-BOOK1-EXTERNAL-CUSTODY-V1\n';
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid custody digest');
  return v;
}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid custody list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid custody entry');
    return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid custody tuple');return a;}
function key(encoded){
  const der=Buffer.from(hex(encoded,88),'hex'),pub=createPublicKey({key:der,format:'der',type:'spki'});
  if(pub.asymmetricKeyType!=='ed25519'||!pub.export({format:'der',type:'spki'}).equals(der))throw Error('Invalid custody key');
  return {fp:sha(der),pub,encoded};
}
function pair(v){
  const keys=tuple(v,2).map(key).sort((a,b)=>a.fp<b.fp?-1:1);
  if(keys[0].fp===keys[1].fp)throw Error('Distinct custody keys required');
  return keys;
}
const kinds=new Set(['REGISTRY','REVOCATION','ASSESSOR_ROSTER','NONCE_HISTORY','MONITORING_HEAD','CI_PROVENANCE','PORTABLE_BUNDLE','ASSURANCE']);
function anchors(v){
  const rows=list(v,8).map(x=>{
    const [kind,digest]=tuple(x,2);
    if(typeof kind!=='string'||!kinds.has(kind))throw Error('Invalid custody anchor kind');
    return [kind,hex(digest)];
  }).sort((a,b)=>a[0]<b[0]?-1:1);
  if(rows.length!==8||new Set(rows.map(r=>r[0])).size!==8)throw Error('Custody anchor coverage mismatch');
  return rows;
}
export function encodeExternalCustodyCheckpoint(generation,previous,context,anchorRows,activeKeys,retiredKeys){
  if(!Number.isSafeInteger(generation)||generation<1)throw Error('Invalid custody generation');
  const active=pair(activeKeys),retired=list(retiredKeys,128).map(v=>hex(v)).sort();
  if(new Set(retired).size!==retired.length||active.some(k=>retired.includes(k.fp)))throw Error('Custody key revocation overlap');
  return DOMAIN+JSON.stringify([1,generation,hex(previous),hex(context),anchors(anchorRows),active.map(k=>k.encoded),retired]);
}
function authenticate(encoded,signatures,keys){
  const sigs=tuple(signatures,2).map(v=>tuple(v,2).map((x,i)=>hex(x,i===0?64:128)));
  if(new Set(sigs.map(s=>s[0])).size!==2)throw Error('Distinct custody signatures required');
  for(const k of keys){
    const row=sigs.find(s=>s[0]===k.fp);
    if(!row||!verify(null,Buffer.from(encoded),k.pub,Buffer.from(row[1],'hex')))throw Error('Invalid custody signature');
  }
}
// Initial two fingerprints and latest checkpoint are independently supplied.
// Each successor is signed by BOTH previous keys and BOTH new keys (same pair allowed).
// Removed keys are permanently retired; unchanged keys remain active.
export function verifyExternalCustodyHistory(history,initialFingerprints,expectedDigest,expectedGeneration,context,expectedAnchors){
  hex(expectedDigest);hex(context);
  const initial=tuple(initialFingerprints,2).map(v=>hex(v)).sort();
  if(initial[0]===initial[1])throw Error('Distinct initial custody fingerprints required');
  const entries=list(history,64);
  if(!entries.length||entries.length!==expectedGeneration)throw Error('Custody history coverage mismatch');
  let previous=ZERO,oldKeys=null,retired=[],lastAnchors;
  for(let i=0;i<entries.length;i++){
    const [encoded,oldSignatures,newSignatures]=tuple(entries[i],3);
    if(typeof encoded!=='string'||encoded.length>20000||!encoded.startsWith(DOMAIN))throw Error('Invalid custody checkpoint');
    const [version,generation,prior,ctx,rows,keys,revoked]=tuple(JSON.parse(encoded.slice(DOMAIN.length)),7);
    if(version!==1||generation!==i+1||prior!==previous||ctx!==context)throw Error('Custody succession mismatch');
    if(encodeExternalCustodyCheckpoint(generation,prior,ctx,rows,keys,revoked)!==encoded)throw Error('Noncanonical custody checkpoint');
    const active=pair(keys);
    if(!oldKeys){
      if(JSON.stringify(active.map(k=>k.fp))!==JSON.stringify(initial)||revoked.length||tuple(oldSignatures,0).length)
        throw Error('Custody genesis mismatch');
    }else{
      const expected=[...retired,...oldKeys.filter(k=>!active.some(a=>a.fp===k.fp)).map(k=>k.fp)].sort();
      if(JSON.stringify(expected)!==JSON.stringify(revoked))throw Error('Custody retirement continuity mismatch');
      authenticate(encoded,oldSignatures,oldKeys);
    }
    authenticate(encoded,newSignatures,active);
    previous=sha(encoded);oldKeys=active;retired=revoked;lastAnchors=rows;
  }
  if(previous!==expectedDigest)throw Error('External custody head mismatch');
  if(JSON.stringify(lastAnchors)!==JSON.stringify(anchors(expectedAnchors)))throw Error('External custody anchor mismatch');
  return Object.freeze({digest:previous,generation:entries.length,context,
    active:Object.freeze(oldKeys.map(k=>k.fp)),retired:Object.freeze([...retired]),
    continuity:'VERIFIED_DUAL_SIGNED_HISTORY',externalStorage:'UNVERIFIED',latestState:'UNVERIFIED',
    organizationalIndependence:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
