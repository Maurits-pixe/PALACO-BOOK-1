// Phase 252: independently signed CI artifact provenance, not live API authentication.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { types } from 'node:util';
import { openSync,closeSync,readSync,fstatSync,constants } from 'node:fs';
const DOMAIN='PALACO-BOOK1-CI-ARTIFACT-PROVENANCE-V1\n';
const MAX=16*1024*1024;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid provenance hex field');
  return v;
}
function positive(v){if(!Number.isSafeInteger(v)||v<1)throw new Error('Invalid provenance identifier');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw new Error('Invalid provenance expectation');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw new Error('Invalid provenance expectation field');
  return d.value;
}
export function encodeCIArtifactProvenance(repository,repositoryId,commit,workflowId,runId,attempt,artifactId,artifactDigest,size,signer){
  if(typeof repository!=='string'||repository.length>200||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository))
    throw new Error('Invalid provenance repository');
  hex(commit,40);hex(artifactDigest);hex(signer);
  for(const n of [repositoryId,workflowId,runId,attempt,artifactId,size])positive(n);
  if(size>MAX)throw new Error('Provenance artifact size limit');
  return DOMAIN+JSON.stringify([1,repository,repositoryId,commit,workflowId,runId,attempt,artifactId,artifactDigest,size,signer,'SUCCESS']);
}
// The independently retained expectation and signer fingerprint must not originate
// from the artifact or the same untrusted CI response. Signature attests metadata;
// this module does not retrieve GitHub records or prove organizational independence.
export function verifyCIArtifactProvenance(encoded,signature,keyHex,expected,artifactPath){
  hex(signature,128);hex(keyHex,88);
  const fields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer'];
  const pins=fields.map(k=>own(expected,k)),expectedDigest=hex(own(expected,'provenanceDigest'));
  const canonical=encodeCIArtifactProvenance(...pins);
  if(typeof encoded!=='string'||encoded.length>2048||encoded!==canonical||sha(encoded)!==expectedDigest)
    throw new Error('Provenance commitment mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==pins[9])
    throw new Error('Untrusted provenance signer');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw new Error('Invalid provenance signature');
  if(typeof artifactPath!=='string'||!artifactPath.length||artifactPath.length>4096||artifactPath.includes('\0'))
    throw new Error('Invalid provenance artifact path');
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw new Error('Unsupported provenance inspection');
  const fd=openSync(artifactPath,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size!==BigInt(pins[8]))throw new Error('Artifact size or type mismatch');
    const digest=createHash('sha256'),buf=Buffer.alloc(65536);
    let used=0;
    while(used<pins[8]){
      const n=readSync(fd,buf,0,Math.min(buf.length,pins[8]-used),null);
      if(!n)throw new Error('Artifact truncated');
      digest.update(buf.subarray(0,n));used+=n;
    }
    const extra=readSync(fd,buf,0,1,null),after=fstatSync(fd,{bigint:true});
    if(extra||before.size!==after.size||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)
      throw new Error('Artifact changed');
    if(digest.digest('hex')!==pins[7])throw new Error('Artifact digest mismatch');
  }finally{closeSync(fd);}
  return Object.freeze({digest:expectedDigest,repository:pins[0],repositoryId:pins[1],commit:pins[2],
    workflowId:pins[3],runId:pins[4],attempt:pins[5],artifactId:pins[6],artifactDigest:pins[7],size:pins[8],signer:pins[9],
    integrity:'VERIFIED_AGAINST_PINNED_ATTESTATION',ciStatus:'ATTESTED_SUCCESS',
    liveProviderVerification:'NOT_PERFORMED',signerIndependence:'UNVERIFIED',freshness:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
