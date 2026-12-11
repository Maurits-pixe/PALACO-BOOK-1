// Phase 307: independently pinned device keys attest a common verified archive.
// Remote execution, physical device independence and transport are not established.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {reviewOfflineRuntimeAndArchive} from './independent-offline-runtime-self-test.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const DOMAIN='PALACO-BOOK1-INTEROPERABILITY-V1\n',ZERO='0'.repeat(64);
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid interoperability pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid interoperability tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid interoperability entry');return d.value;
  });
}
export function encodeDeviceArchiveReceipt(context,archive,simulation,device,challenge,selfTest){
  for(const p of [context,archive,simulation,device,challenge,selfTest])hex(p);
  if(challenge===ZERO)throw Error('Invalid interoperability challenge');
  return DOMAIN+JSON.stringify([1,context,archive,simulation,device,challenge,selfTest,'REVIEW_ONLY']);
}
// Expected roster rows: [device fingerprint, challenge, expected self-test digest].
// Receipt rows in the same order: [canonical body, SPKI hex, signature hex].
export function verifyMultiDeviceOfflineInteroperability(context,localSelfTestPin,archiveInputs,roster,receipts,expectedHead){
  hex(context);hex(localSelfTestPin);hex(expectedHead);
  const a=tuple(archiveInputs,12);
  if(types.isProxy(roster)||!Array.isArray(roster)||roster.length<2||roster.length>16)throw Error('Invalid interoperability roster size');
  const expected=tuple(roster,roster.length).map(row=>tuple(row,3).map(v=>hex(v)));
  const signed=tuple(receipts,expected.length).map(row=>tuple(row,3));
  const devices=new Set(),challenges=new Set();
  for(const [device,challenge] of expected){
    if(device===a[9]||devices.has(device))throw Error('Interoperability device role overlap');
    if(challenge===ZERO||challenges.has(challenge))throw Error('Repeated or invalid interoperability challenge');
    devices.add(device);challenges.add(challenge);
  }
  const local=reviewOfflineRuntimeAndArchive(localSelfTestPin,...a);
  const rows=[];
  for(let i=0;i<expected.length;i++){
    const [device,challenge,selfTest]=expected[i],[body,keyHex,signature]=signed[i];
    hex(keyHex,88);hex(signature,128);
    const canonical=encodeDeviceArchiveReceipt(context,local.archiveDigest,local.installationSimulationDigest,device,challenge,selfTest);
    if(typeof body!=='string'||body.length>2048||body!==canonical)throw Error('Interoperability receipt binding mismatch');
    const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
    if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==device)
      throw Error('Untrusted interoperability device key');
    if(!verify(null,Buffer.from(body),key,Buffer.from(signature,'hex')))throw Error('Invalid interoperability signature');
    rows.push([device,sha(body)]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  const encoded=JSON.stringify([1,context,local.archiveDigest,local.installationSimulationDigest,rows]);
  const digest=sha('PALACO-BOOK1-INTEROPERABILITY-HEAD-V1\0'+encoded);
  if(digest!==expectedHead)throw Error('Interoperability external head mismatch');
  return Object.freeze({encoded,digest,context,archiveDigest:local.archiveDigest,installationSimulationDigest:local.installationSimulationDigest,
    localSelfTestDigest:local.runtimeSelfTestDigest,deviceCount:rows.length,receiptIdentity:'VERIFIED_SIGNED_CLAIMS',
    remoteRuntimeExecution:'ATTESTED_NOT_OBSERVED',physicalDeviceIndependence:'UNVERIFIED',transport:'NOT_OBSERVED',
    challengeFreshness:'EXTERNAL_PIN_REQUIRED',globalReplayProtection:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
