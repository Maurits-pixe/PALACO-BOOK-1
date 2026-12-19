// Phase 282: signed publication receipts for every authenticated custody generation.
// Receipt signatures attest publication; no external transport or clock trust is inferred.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyExternalCustodyHistory} from './independent-external-trust-anchor-custody.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64),DOMAIN='PALACO-BOOK1-CUSTODY-PUBLICATION-V1\n';
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid publication field');
  return v;
}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid publication list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid publication entry');
    return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid publication tuple');return a;}
function key(v){
  const der=Buffer.from(hex(v,88),'hex'),pub=createPublicKey({key:der,format:'der',type:'spki'});
  if(pub.asymmetricKeyType!=='ed25519'||!pub.export({format:'der',type:'spki'}).equals(der))throw Error('Invalid publication key');
  return {fp:sha(der),pub};
}
export function encodeCustodyPublicationReceipt(generation,previous,context,custodyDigest,publicationId,publishedAt,publishers){
  if(!Number.isSafeInteger(generation)||generation<1||generation>64||
    !Number.isSafeInteger(publishedAt)||publishedAt<0)throw Error('Invalid publication sequence or time');
  for(const v of [previous,context,custodyDigest,publicationId])hex(v);
  const ids=tuple(publishers,2).map(v=>hex(v)).sort();
  if(ids[0]===ids[1])throw Error('Distinct publication witnesses required');
  return DOMAIN+JSON.stringify([1,generation,previous,context,custodyDigest,publicationId,publishedAt,ids]);
}
// Fixed independently pinned publisher pair; rotation is deliberately unsupported.
// Replays the complete custody history and prohibits overlap with ANY historical custody key.
export function verifyCustodyPublicationHistory(custodyInputs,receipts,publisherKeys,publisherPins,expectedHead,trustedNow){
  hex(expectedHead);
  if(!Number.isSafeInteger(trustedNow)||trustedNow<0)throw Error('Invalid publication clock');
  const [history,initial,custodyHead,generation,context,anchors]=tuple(custodyInputs,6);
  const captured=list(history,64).map(entry=>{
    const [body,oldSigs,newSigs]=tuple(entry,3);
    if(typeof body!=='string'||body.length>20000)throw Error('Invalid custody publication source');
    const captureSigs=v=>list(v,2).map(s=>tuple(s,2).map((x,i)=>hex(x,i===0?64:128)));
    return [body,captureSigs(oldSigs),captureSigs(newSigs)];
  });
  const custody=verifyExternalCustodyHistory(captured,initial,custodyHead,generation,context,anchors);
  const keys=tuple(publisherKeys,2).map(key).sort((a,b)=>a.fp<b.fp?-1:1);
  const pins=tuple(publisherPins,2).map(v=>hex(v)).sort();
  if(pins[0]===pins[1]||JSON.stringify(keys.map(k=>k.fp))!==JSON.stringify(pins))throw Error('Untrusted publication witnesses');
  const historical=new Set([...custody.active,...custody.retired]);
  if(pins.some(fp=>historical.has(fp)))throw Error('Publication witness overlaps custody history');
  const rows=list(receipts,64);
  if(rows.length!==custody.generation)throw Error('Publication history coverage mismatch');
  let previous=ZERO,lastTime=-1;
  const seen=new Set();
  for(let i=0;i<rows.length;i++){
    const [body,signatures]=tuple(rows[i],2);
    if(typeof body!=='string'||body.length>2048||!body.startsWith(DOMAIN))throw Error('Invalid publication receipt');
    const [version,seq,prior,ctx,source,id,at,ids]=tuple(JSON.parse(body.slice(DOMAIN.length)),8);
    if(version!==1||seq!==i+1||prior!==previous||ctx!==context||source!==sha(captured[i][0])||
      body!==encodeCustodyPublicationReceipt(seq,prior,ctx,source,id,at,pins))throw Error('Publication receipt binding mismatch');
    if(at<=lastTime||at>trustedNow||seen.has(id))throw Error('Publication chronology or identity mismatch');
    const sigs=tuple(signatures,2).map(s=>tuple(s,2).map((v,j)=>hex(v,j===0?64:128)));
    if(new Set(sigs.map(s=>s[0])).size!==2)throw Error('Duplicate publication signature');
    for(const k of keys){
      const s=sigs.find(v=>v[0]===k.fp);
      if(!s||!verify(null,Buffer.from(body),k.pub,Buffer.from(s[1],'hex')))throw Error('Invalid publication signature');
    }
    seen.add(id);lastTime=at;previous=sha(body);
  }
  if(previous!==expectedHead)throw Error('Publication external head mismatch');
  return Object.freeze({digest:previous,custodyDigest:custody.digest,generation:custody.generation,context,
    publishedAt:lastTime,publishers:Object.freeze(pins),continuity:'VERIFIED_SIGNED_PUBLICATION_HISTORY',
    actualPublication:'ATTESTED_NOT_OBSERVED',clockTrust:'UNVERIFIED',latestState:'UNVERIFIED',
    organizationalIndependence:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
