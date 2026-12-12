// Phase 292: signed path-free offline transfer envelopes; no automatic import writes.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyPortableEvidence} from './cross-platform-evidence-compatibility.mjs';
const DOMAIN='PALACO-BOOK1-OFFLINE-TRANSFER-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64);
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid transfer identity');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid transfer tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid transfer entry');
    return d.value;
  });
}
export function encodeOfflineTransfer(sequence,previous,context,destination,bundleDigest,bundleSigner,exporter){
  if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64)throw Error('Invalid transfer sequence');
  for(const v of [previous,context,destination,bundleDigest,bundleSigner,exporter])hex(v);
  if((sequence===1)!==(previous===ZERO)||exporter===bundleSigner||exporter===destination||bundleSigner===destination)
    throw Error('Invalid transfer separation or predecessor');
  return DOMAIN+JSON.stringify([1,sequence,previous,context,destination,bundleDigest,bundleSigner,exporter]);
}
// External expected sequence, predecessor, recipient and exact envelope pin are mandatory.
// Payload remains opaque; recipient identity is a routing pin, not proof of possession.
export function verifyOfflineTransfer(encoded,pin,sequence,previous,context,destination,exporter,keyHex,signature,bundleInputs){
  hex(pin);hex(keyHex,88);hex(signature,128);
  const a=tuple(bundleInputs,7);
  const bundle=verifyPortableEvidence(...a);
  if(bundle.context!==context||bundle.generation!==sequence)throw Error('Transfer bundle context mismatch');
  if(typeof encoded!=='string'||encoded.length>2048||sha(encoded)!==pin||
    encoded!==encodeOfflineTransfer(sequence,previous,context,destination,bundle.digest,bundle.signer,exporter))
    throw Error('Transfer envelope commitment mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==exporter)
    throw Error('Untrusted transfer exporter');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid transfer signature');
  return Object.freeze({digest:pin,sequence,previous,context,destination,exporter,bundleDigest:bundle.digest,
    bundleSigner:bundle.signer,entryCount:bundle.count,entries:bundle.entries,
    integrity:'VERIFIED_SIGNED_TRANSFER',recipientPossession:'UNVERIFIED',semanticEvidence:'UNVERIFIED',
    importDisposition:'STAGED_FOR_REVIEW',persistence:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Replays every signed envelope against externally retained exact head and count.
// A logical identity cannot change its content or kind anywhere in the supplied history.
export function verifyOfflineTransferHistory(history,expectedHead,expectedSequence,context,destination,exporter,keyHex){
  hex(expectedHead);hex(context);hex(destination);hex(exporter);
  if(!Number.isSafeInteger(expectedSequence)||expectedSequence<1||expectedSequence>64)throw Error('Invalid transfer sequence');
  const rows=tuple(history,expectedSequence),seen=new Map();let previous=ZERO,bytes=0,last;
  for(let i=0;i<rows.length;i++){
    const [encoded,pin,signature,bundleInputs]=tuple(rows[i],4);
    const a=tuple(bundleInputs,7);
    if(typeof a[0]!=='string'||a[0].length>12*1024*1024)throw Error('Transfer history payload limit');
    bytes+=Buffer.byteLength(a[0]);if(bytes>32*1024*1024)throw Error('Transfer history byte budget');
    last=verifyOfflineTransfer(encoded,pin,i+1,previous,context,destination,exporter,keyHex,signature,a);
    for(const entry of last.entries){
      const identity=JSON.stringify([entry.kind,entry.digest,entry.size]);
      if(seen.has(entry.id)&&seen.get(entry.id)!==identity)throw Error('Transfer identity conflict: quarantine required');
      seen.set(entry.id,identity);
    }
    previous=last.digest;
  }
  if(previous!==expectedHead)throw Error('Transfer history head mismatch');
  return Object.freeze({digest:previous,sequence:expectedSequence,context,destination,exporter,uniqueEntries:seen.size,
    continuity:'VERIFIED_AGAINST_SUPPLIED_HEAD',latestState:'UNVERIFIED',importDisposition:'STAGED_FOR_REVIEW',
    persistence:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
