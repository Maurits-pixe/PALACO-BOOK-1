// Phase 265: externally pinned ordered nonce history; no autonomous recovery.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {realpathSync,opendirSync} from 'node:fs';
import {verifyIssuedNonceConsumption} from './independent-nonce-issuance-custody.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64),MAX=64;
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid nonce history field');return v;}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid nonce history list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid nonce history entry');
    return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid nonce history tuple');return a;}
export function encodeNonceHistoryCheckpoint(generation,previous,rows,witness){
  hex(previous);hex(witness);
  if(!Number.isSafeInteger(generation)||generation<1)throw Error('Invalid nonce history generation');
  const seen=new Set(),captured=list(rows,MAX).map(v=>tuple(v,4).map(x=>hex(x)));
  let head=ZERO;
  for(const [i,row] of captured.entries()){
    if(seen.has(row[0]))throw Error('Duplicate historical nonce');
    seen.add(row[0]);
    head=sha('PALACO-BOOK1-NONCE-HISTORY-ROW-V1\0'+JSON.stringify([i+1,head,row]));
  }
  return 'PALACO-BOOK1-NONCE-HISTORY-CHECKPOINT-V1\n'+JSON.stringify([1,generation,previous,captured.length,head,witness]);
}
function inventory(root){
  const names=[],dir=opendirSync(root);let count=0;
  try{
    for(let entry;(entry=dir.readSync())!==null;){
      if(++count>4096)throw Error('Nonce history directory limit');
      if(!/\.(nonce-issuance|freshness-spent)$/.test(entry.name))continue;
      if(!/^[0-9a-f]{64}\.(nonce-issuance|freshness-spent)$/.test(entry.name)||!entry.isFile())
        throw Error('Invalid nonce history file');
      names.push(entry.name);
    }
  }finally{dir.closeSync();}
  return names.sort();
}
// Rows [nonce, issuanceDigest, storageDigest, markerDigest] are ordered by external custody.
// All consumed entries must have original issuance and freshness evidence.
// This strict audit rejects incomplete/unconsumed inventories; no automatic deletion.
export function verifyNonceHistory(directory,rows,evidence,encoded,trustedDigest,generation,previous,witness,keyHex,signature){
  hex(trustedDigest);hex(keyHex,88);hex(signature,128);
  const captured=list(rows,MAX).map(v=>tuple(v,4).map(x=>hex(x)));
  const inputs=list(evidence,MAX).map(v=>{
    const a=tuple(v,6),fresh=tuple(a[5],18);
    for(const x of [...a.slice(0,5),...fresh]){
      if(typeof x==='string'){if(x.length>720000||Buffer.byteLength(x)>720000)throw Error('Nonce history input limit');}
      else if(!Number.isSafeInteger(x))throw Error('Invalid nonce history primitive');
    }
    return [...a.slice(0,5),fresh];
  });
  let budget=0;
  for(const a of inputs)for(const x of [...a.slice(0,5),...a[5]])if(typeof x==='string'){
    budget+=Buffer.byteLength(x);if(budget>8*1024*1024)throw Error('Nonce history aggregate limit');
  }
  const canonical=encodeNonceHistoryCheckpoint(generation,previous,captured,witness);
  if(typeof encoded!=='string'||encoded!==canonical||sha(encoded)!==trustedDigest)throw Error('Nonce history checkpoint mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==witness)
    throw Error('Untrusted nonce history witness');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid nonce history signature');
  if(inputs.length!==captured.length)throw Error('Nonce history evidence coverage mismatch');
  const root=realpathSync(directory),expected=captured.flatMap(r=>[r[0]+'.nonce-issuance',r[0]+'.freshness-spent']).sort();
  const checkInventory=()=>{if(JSON.stringify(inventory(root))!==JSON.stringify(expected))throw Error('Nonce history inventory mismatch');};
  checkInventory();
  for(let i=0;i<captured.length;i++){
    const [nonce,digest,storage,marker]=captured[i],a=inputs[i];
    if(a[1]!==digest||a[4]!==storage)throw Error('Nonce history receipt binding mismatch');
    if(a[3]===witness)throw Error('Nonce history witness overlaps issuer');
    const result=verifyIssuedNonceConsumption(root,...a.slice(0,5),marker,a[5]);
    if(result.nonce!==nonce||result.markerDigest!==marker)throw Error('Nonce history identity mismatch');
  }
  checkInventory();
  return Object.freeze({digest:trustedDigest,generation,count:captured.length,witness,
    integrity:'MATCHES_SUPPLIED_EXTERNAL_CHECKPOINT',freshness:'UNVERIFIED',externalCustody:'UNVERIFIED',
    atomicity:'UNVERIFIED',independence:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
