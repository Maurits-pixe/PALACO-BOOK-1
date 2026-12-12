// Phase 294: dual signed release succession, separate from custody trust.
// External initial keys and exact latest checkpoint are prerequisites.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
const DOMAIN='PALACO-BOOK1-RELEASE-SUCCESSION-V1\n',ZERO='0'.repeat(64);
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid release identity');return v;}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid release list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid release entry');return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid release tuple');return a;}
function pair(v){
  const a=tuple(v,2).map(encoded=>{
    const der=Buffer.from(hex(encoded,88),'hex'),pub=createPublicKey({key:der,format:'der',type:'spki'});
    if(pub.asymmetricKeyType!=='ed25519'||!pub.export({format:'der',type:'spki'}).equals(der))throw Error('Invalid release key');
    return {encoded,pub,fp:sha(der)};
  }).sort((a,b)=>a.fp<b.fp?-1:1);
  if(a[0].fp===a[1].fp)throw Error('Distinct release keys required');return a;
}
export function encodeReleaseCheckpoint(generation,previous,context,commit,manifest,source,activeKeys,retiredKeys){
  if(!Number.isSafeInteger(generation)||generation<1||generation>64)throw Error('Invalid release generation');
  for(const v of [previous,context,manifest,source])hex(v);
  hex(commit,40);
  if((generation===1)!==(previous===ZERO))throw Error('Invalid release predecessor');
  const active=pair(activeKeys),retired=list(retiredKeys,128).map(v=>hex(v)).sort();
  if(new Set(retired).size!==retired.length||active.some(k=>retired.includes(k.fp)))throw Error('Release key revocation overlap');
  return DOMAIN+JSON.stringify([1,generation,previous,context,commit,manifest,source,active.map(k=>k.encoded),retired]);
}
function authenticate(body,signatures,keys){
  const sigs=tuple(signatures,2).map(v=>tuple(v,2).map((x,i)=>hex(x,i===0?64:128)));
  if(new Set(sigs.map(s=>s[0])).size!==2)throw Error('Distinct release signatures required');
  for(const k of keys){
    const row=sigs.find(s=>s[0]===k.fp);
    if(!row||!verify(null,Buffer.from(body),k.pub,Buffer.from(row[1],'hex')))throw Error('Invalid release signature');
  }
}
export function verifyReleaseSuccession(history,initialPins,expectedHead,expectedGeneration,context,expectedCommit,expectedManifest,expectedSource){
  hex(expectedHead);hex(context);hex(expectedCommit,40);hex(expectedManifest);hex(expectedSource);
  if(!Number.isSafeInteger(expectedGeneration)||expectedGeneration<1||expectedGeneration>64)throw Error('Invalid release generation');
  const initial=tuple(initialPins,2).map(v=>hex(v)).sort(),rows=tuple(history,expectedGeneration);
  if(initial[0]===initial[1])throw Error('Distinct initial release keys required');
  let previous=ZERO,old=null,retired=[],last;
  const manifests=new Set();
  for(let i=0;i<rows.length;i++){
    const [body,oldSigs,newSigs]=tuple(rows[i],3);
    if(typeof body!=='string'||body.length>20000||!body.startsWith(DOMAIN))throw Error('Invalid release checkpoint');
    const [v,g,p,c,commit,manifest,source,keys,revoked]=tuple(JSON.parse(body.slice(DOMAIN.length)),9);
    if(v!==1||g!==i+1||p!==previous||c!==context||body!==encodeReleaseCheckpoint(g,p,c,commit,manifest,source,keys,revoked))
      throw Error('Release succession mismatch');
    if(manifests.has(manifest))throw Error('Repeated release manifest');
    manifests.add(manifest);
    const active=pair(keys);
    if(!old){
      if(JSON.stringify(active.map(k=>k.fp))!==JSON.stringify(initial)||revoked.length||tuple(oldSigs,0).length)
        throw Error('Release genesis mismatch');
    }else{
      const expected=[...retired,...old.filter(k=>!active.some(a=>a.fp===k.fp)).map(k=>k.fp)].sort();
      if(JSON.stringify(expected)!==JSON.stringify(revoked))throw Error('Release retirement continuity mismatch');
      authenticate(body,oldSigs,old);
    }
    authenticate(body,newSigs,active);
    previous=sha(body);old=active;retired=revoked;last=[commit,manifest,source];
  }
  if(previous!==expectedHead)throw Error('Release external head mismatch');
  if(JSON.stringify(last)!==JSON.stringify([expectedCommit,expectedManifest,expectedSource]))throw Error('Release content binding mismatch');
  return Object.freeze({digest:previous,generation:expectedGeneration,context,commit:last[0],manifestDigest:last[1],sourceDigest:last[2],
    active:Object.freeze(old.map(k=>k.fp)),retired:Object.freeze([...retired]),
    continuity:'VERIFIED_DUAL_SIGNED_RELEASE_HISTORY',latestState:'UNVERIFIED',organizationalIndependence:'UNVERIFIED',
    distributionBytes:'NOT_VERIFIED_BY_HISTORY',releasePublication:'NOT_PERFORMED',installation:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
