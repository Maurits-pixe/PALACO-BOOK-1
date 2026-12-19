// Phase 296: recipient-signed acknowledgement history over original offline transfers.
// External challenge pins and heads are mandatory; no device hardware or transport claims.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyOfflineTransferHistory} from './offline-evidence-transfer.mjs';
const DOMAIN='PALACO-BOOK1-DEVICE-ACK-V1\n',ZERO='0'.repeat(64);
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid device identity');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid device tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid device entry');return d.value;
  });
}
export function encodeDeviceAcknowledgement(sequence,previous,context,destination,exporter,transferDigest,transferSignature,challenge){
  if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64)throw Error('Invalid device sequence');
  for(const v of [previous,context,destination,exporter,transferDigest,challenge])hex(v);
  hex(transferSignature,128);
  if((sequence===1)!==(previous===ZERO)||destination===exporter||challenge===ZERO)throw Error('Invalid device predecessor or challenge');
  return DOMAIN+JSON.stringify([1,sequence,previous,context,destination,exporter,transferDigest,transferSignature,challenge,'VERIFIED_FOR_REVIEW']);
}
export function verifyDeviceSynchronization(transferInputs,acknowledgements,recipientKeyHex,challenges,expectedAckHead){
  hex(expectedAckHead);hex(recipientKeyHex,88);
  const a=tuple(transferInputs,7),sequence=a[2];
  if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64)throw Error('Invalid device sequence');
  const transfers=tuple(a[0],sequence).map(row=>{
    const [body,pin,sig,bundle]=tuple(row,4);
    return [body,pin,sig,tuple(bundle,7)];
  });
  const verified=verifyOfflineTransferHistory(transfers,...a.slice(1));
  const der=Buffer.from(recipientKeyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==verified.destination)
    throw Error('Untrusted recipient key');
  const pins=tuple(challenges,sequence).map(v=>hex(v));
  if(new Set(pins).size!==pins.length)throw Error('Repeated device challenge');
  const rows=tuple(acknowledgements,sequence);
  let previous=ZERO;
  for(let i=0;i<rows.length;i++){
    const [body,pin,signature]=tuple(rows[i],3);
    hex(pin);hex(signature,128);
    const canonical=encodeDeviceAcknowledgement(i+1,previous,verified.context,verified.destination,verified.exporter,transfers[i][1],transfers[i][2],pins[i]);
    if(typeof body!=='string'||body.length>2048||body!==canonical||sha(body)!==pin)
      throw Error('Device acknowledgement binding mismatch');
    if(!verify(null,Buffer.from(body),key,Buffer.from(signature,'hex')))throw Error('Invalid recipient signature');
    previous=pin;
  }
  if(previous!==expectedAckHead)throw Error('Device acknowledgement head mismatch');
  return Object.freeze({digest:sha('PALACO-BOOK1-DEVICE-SYNC-V1\0'+JSON.stringify([verified.digest,previous,sequence,verified.context,verified.destination])),
    transferHead:verified.digest,acknowledgementHead:previous,sequence,context:verified.context,destination:verified.destination,
    recipientPossession:'SIGNED_CHALLENGE_VERIFIED',continuity:'VERIFIED_AGAINST_SUPPLIED_HEADS',
    challengeFreshness:'EXTERNAL_PIN_REQUIRED',hardwareIdentity:'UNVERIFIED',transport:'NOT_OBSERVED',
    persistence:'NOT_PERFORMED',importDisposition:'STAGED_FOR_REVIEW',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
