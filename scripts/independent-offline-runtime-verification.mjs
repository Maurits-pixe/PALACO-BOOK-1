// Phase 295: offline runtime executable identity bound to verified release and source.
// This is static byte verification, not runtime attestation or sandboxing.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {openSync,closeSync,readSync,fstatSync,lstatSync,constants} from 'node:fs';
import {isAbsolute} from 'node:path';
import {types} from 'node:util';
import {verifyReleaseSuccession} from './signed-software-release-succession.mjs';
import {verifyDistributionSourceEquivalence} from './distribution-source-equivalence.mjs';
const DOMAIN='PALACO-BOOK1-OFFLINE-RUNTIME-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid runtime identity');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid runtime tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid runtime entry');return d.value;
  });
}
export function encodeRuntimeIdentity(release,manifest,source,commit,platform,arch,size,digest,signer){
  for(const v of [release,manifest,source,digest,signer])hex(v);
  hex(commit,40);
  if(!['linux','win32','darwin'].includes(platform)||!['x64','arm64'].includes(arch)||
    !Number.isSafeInteger(size)||size<1||size>256*1024*1024)throw Error('Invalid runtime target');
  return DOMAIN+JSON.stringify([1,release,manifest,source,commit,platform,arch,size,digest,signer]);
}
export function inspectOfflineRuntime(path,size,pin){
  hex(pin);
  if(!Number.isSafeInteger(size)||size<1||size>256*1024*1024)throw Error('Invalid runtime size');
  if(typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0'))throw Error('Invalid runtime path');
  if(process.platform!=='linux'||typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')
    throw Error('Unsupported runtime inspection platform');
  const named=lstatSync(path,{bigint:true});
  if(!named.isFile()||named.size!==BigInt(size))throw Error('Runtime file type or size mismatch');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true}),fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
    if(!before.isFile()||fields.some(k=>before[k]!==named[k]))throw Error('Runtime file changed');
    const digest=createHash('sha256'),buf=Buffer.alloc(65536);let used=0;
    while(used<size){
      const n=readSync(fd,buf,0,Math.min(buf.length,size-used),null);
      if(!n)throw Error('Runtime file truncated');
      digest.update(buf.subarray(0,n));used+=n;
    }
    const extra=readSync(fd,buf,0,1,null),after=fstatSync(fd,{bigint:true}),end=lstatSync(path,{bigint:true});
    if(extra||fields.some(k=>before[k]!==after[k]||before[k]!==end[k]))throw Error('Runtime file changed');
    if(digest.digest('hex')!==pin)throw Error('Runtime executable digest mismatch');
    return pin;
  }finally{closeSync(fd);}
}
// The runtime signer is a separate externally pinned role, not a release key.
// No process is started; dependencies and already-loaded executable pages are not measured.
export function verifyOfflineRuntimeIdentity(path,encoded,pin,signer,keyHex,signature,releaseInputs,sourceInputs){
  hex(pin);hex(signer);hex(keyHex,88);hex(signature,128);
  const release=verifyReleaseSuccession(...tuple(releaseInputs,8));
  if(release.active.includes(signer)||release.retired.includes(signer))throw Error('Runtime signer overlaps release history');
  const source=verifyDistributionSourceEquivalence(...tuple(sourceInputs,5));
  if(source.commit!==release.commit||source.sourceDigest!==release.sourceDigest||source.distributionDigest!==release.manifestDigest)
    throw Error('Runtime release source mismatch');
  if(typeof encoded!=='string'||encoded.length>2048||!encoded.startsWith(DOMAIN)||sha(encoded)!==pin)
    throw Error('Runtime commitment mismatch');
  const [v,r,m,s,c,platform,arch,size,digest,fp]=tuple(JSON.parse(encoded.slice(DOMAIN.length)),10);
  if(v!==1||encoded!==encodeRuntimeIdentity(release.digest,release.manifestDigest,release.sourceDigest,release.commit,platform,arch,size,digest,signer))
    throw Error('Runtime canonical binding mismatch');
  if(platform!==process.platform||arch!==process.arch)throw Error('Runtime target mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==signer)
    throw Error('Untrusted runtime signer');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid runtime signature');
  inspectOfflineRuntime(path,size,digest);
  if(verifyDistributionSourceEquivalence(...sourceInputs).digest!==source.digest)throw Error('Runtime source changed');
  inspectOfflineRuntime(path,size,digest);
  return Object.freeze({digest:pin,releaseDigest:release.digest,sourceDigest:source.sourceDigest,
    manifestDigest:release.manifestDigest,commit:release.commit,runtimeDigest:digest,platform,arch,
    integrity:'PINNED_EXECUTABLE_BYTES_MATCH',loadedProcess:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    execution:'NOT_PERFORMED',networkIsolation:'NOT_ENFORCED',platformCertification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
