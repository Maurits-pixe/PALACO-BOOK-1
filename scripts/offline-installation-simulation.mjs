// Phase 305: Git-free, read-only virtual installation of a pinned source archive.
// No filesystem extraction, package execution or dependency installation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {encodeDistributionManifest} from './offline-distribution-integrity.mjs';
const MAGIC=Buffer.from('PALACO-BOOK1-SOURCE-ARCHIVE-V1\n');
const DOMAIN='PALACO-BOOK1-OFFLINE-DISTRIBUTION-V1\n';
const MAX=96*1024*1024,HEADER=24*1024*1024;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid simulation pin');return v;}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid simulation tuple');return v;}
function canonical(text){
  if(typeof text!=='string')throw Error('Invalid simulation metadata');
  const v=JSON.parse(text);
  if(JSON.stringify(v)!==text)throw Error('Noncanonical simulation metadata');
  return v;
}
// Every pin is a caller-provided trusted value. The detached manifest signature
// authenticates the file inventory, not the dependency metadata or Git ancestry.
export function simulateOfflineInstallation(bytes,archivePin,commit,sourcePin,dependencyPin,manifestPin,version,platform,previous,signer,keyHex,signature){
  for(const p of [archivePin,sourcePin,dependencyPin,manifestPin,previous,signer])hex(p);
  hex(commit,40);hex(keyHex,88);hex(signature,128);
  if(types.isProxy(bytes)||!Buffer.isBuffer(bytes)||bytes.length>MAX||bytes.length<MAGIC.length+4)
    throw Error('Invalid simulation archive');
  const captured=Buffer.from(bytes);
  if(sha(captured)!==archivePin)throw Error('Simulation archive pin mismatch');
  if(!captured.subarray(0,MAGIC.length).equals(MAGIC))throw Error('Invalid simulation magic');
  const length=captured.readUInt32BE(MAGIC.length),start=MAGIC.length+4,end=start+length;
  if(length<1||length>HEADER||end>captured.length)throw Error('Invalid simulation header length');
  const raw=captured.subarray(start,end),text=raw.toString('utf8');
  if(!Buffer.from(text).equals(raw))throw Error('Invalid simulation UTF-8');
  const [v,c,s,d,source,dependency,manifest,state]=tuple(canonical(text),8);
  if(v!==1||c!==commit||s!==sourcePin||d!==dependencyPin||state!=='UNSIGNED_DRAFT')throw Error('Simulation header binding mismatch');
  if(typeof source!=='string'||typeof dependency!=='string'||typeof manifest!=='string'||manifest.length>524288)
    throw Error('Invalid simulation metadata');
  if(sha('PALACO-BOOK1-DISTRIBUTION-SOURCE-V1\0'+source)!==sourcePin||
    sha('PALACO-BOOK1-DEPENDENCY-INVENTORY-V1\0'+dependency)!==dependencyPin||sha(manifest)!==manifestPin)
    throw Error('Simulation metadata pin mismatch');
  const [sv,sc,scope,rows]=tuple(canonical(source),4);
  const dep=tuple(canonical(dependency),7);
  if(sv!==1||sc!==commit||scope!=='SCRIPTS_MJS_ONLY'||dep[0]!==1||dep[1]!==commit||
    !Array.isArray(rows)||rows.length<1||rows.length>1024)throw Error('Simulation inventory binding mismatch');
  hex(dep[2]);hex(dep[3]);
  let last='';
  const inventory=rows.map(row=>{
    const [path,size,digest,oid]=tuple(row,4);
    if(typeof path!=='string'||!path.startsWith('scripts/')||!path.endsWith('.mjs')||path<=last)
      throw Error('Invalid simulation source order or scope');
    last=path;hex(oid,40);return [path,size,digest];
  });
  // Reuse existing portable path, collision, file size and aggregate limits.
  if(encodeDistributionManifest(version,platform,previous,signer,inventory)!==manifest)
    throw Error('Simulation manifest binding mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==signer)
    throw Error('Untrusted simulation signer');
  if(!verify(null,Buffer.from(manifest),key,Buffer.from(signature,'hex')))throw Error('Invalid simulation signature');
  if(platform!=='portable'&&platform!==process.platform)throw Error('Simulation platform mismatch');
  let offset=end;
  for(const [path,size,digest,oid] of rows){
    if(offset+size>captured.length)throw Error('Simulation truncated payload');
    const data=captured.subarray(offset,offset+size);
    if(sha(data)!==digest||createHash('sha1').update('blob '+size+'\0').update(data).digest('hex')!==oid)
      throw Error('Simulation payload digest mismatch');
    offset+=size;
  }
  if(offset!==captured.length)throw Error('Simulation trailing bytes');
  const encoded=JSON.stringify([1,archivePin,commit,sourcePin,dependencyPin,manifestPin,version,platform,previous,signer,inventory]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INSTALLATION-SIMULATION-V1\0'+encoded),
    archiveDigest:archivePin,commit,sourceDigest:sourcePin,dependencyDigest:dependencyPin,manifestDigest:manifestPin,
    fileCount:rows.length,payloadBytes:offset-end,virtualFiles:Object.freeze(inventory.map(Object.freeze)),
    integrity:'PINNED_ARCHIVE_AND_SIGNED_MANIFEST_MATCH',gitAncestry:'NOT_VERIFIED_OFFLINE',
    dependencyClosure:'UNVERIFIED',installation:'SIMULATED_IN_MEMORY_ONLY',filesystemWrites:'NOT_PERFORMED',
    execution:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
