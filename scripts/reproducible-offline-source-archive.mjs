// Phase 304: canonical uncompressed source archive, built twice from exact Git blobs.
// Metadata only for npm dependencies; no installation, signing or executable build.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {collectDistributionSource} from './distribution-source-equivalence.mjs';
import {verifyDependencyInventory} from './offline-dependency-inventory.mjs';
import {encodeDistributionManifest} from './offline-distribution-integrity.mjs';
const MAGIC=Buffer.from('PALACO-BOOK1-SOURCE-ARCHIVE-V1\n');
const MAX=96*1024*1024,HEADER=24*1024*1024;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid archive pin');return v;}
function collect(root,commit,sourcePin,packagePin,lockPin,dependencyPin,version,platform,previous,signer){
  const source=collectDistributionSource(root,commit);
  if(source.digest!==sourcePin)throw Error('Archive source pin mismatch');
  const dep=verifyDependencyInventory(root,commit,packagePin,lockPin,dependencyPin);
  const manifest=encodeDistributionManifest(version,platform,previous,signer,source.rows.map(r=>r.slice(0,3)));
  const header=Buffer.from(JSON.stringify([1,commit,sourcePin,dependencyPin,source.encoded,dep.encoded,manifest,'UNSIGNED_DRAFT']));
  if(header.length>HEADER)throw Error('Archive metadata budget');
  const parts=[MAGIC,Buffer.alloc(4),header];parts[1].writeUInt32BE(header.length);
  let length=MAGIC.length+4+header.length;
  for(const [path,size,digest,oid] of source.rows){
    const run=spawnSync('/usr/bin/git',['-C',root,'cat-file','blob',oid],{
      env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'},
      timeout:5000,maxBuffer:16*1024*1024,killSignal:'SIGKILL'});
    if(run.error||run.status!==0||run.signal||run.stdout.length!==size||sha(run.stdout)!==digest||
      createHash('sha1').update('blob '+size+'\0').update(run.stdout).digest('hex')!==oid)
      throw Error('Archive source blob mismatch');
    length+=size;if(length>MAX)throw Error('Archive byte budget');
    parts.push(run.stdout);
  }
  return Buffer.concat(parts,length);
}
// Separate captures, no working-tree reads. Stable trusted local Git repository required.
export function buildReproducibleSourceArchive(gitRoot,commit,sourcePin,packagePin,lockPin,dependencyPin,version,platform,previous,signer){
  for(const p of [sourcePin,packagePin,lockPin,dependencyPin,previous,signer])hex(p);
  if(process.platform!=='linux'||typeof gitRoot!=='string'||!gitRoot.startsWith('/')||gitRoot.length>4096||gitRoot.includes('\0'))
    throw Error('Invalid archive root or platform');
  const root=realpathSync(gitRoot),args=[root,commit,sourcePin,packagePin,lockPin,dependencyPin,version,platform,previous,signer];
  const a=collect(...args),b=collect(...args);
  if(!a.equals(b))throw Error('Archive reproduction mismatch');
  return Object.freeze({bytes:a,digest:sha(a),size:a.length,commit,sourceDigest:sourcePin,dependencyDigest:dependencyPin,
    reproducibility:'TWO_LOCAL_CAPTURES_BYTE_IDENTICAL',scope:'SCRIPTS_MJS_AND_DEPENDENCY_METADATA',
    dependencyClosure:'UNVERIFIED',crossPlatformBuild:'NOT_VERIFIED',publication:'NOT_PERFORMED',
    installation:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Rebuild original source and compare supplied archive bytes against independent exact pin.
// This is not a standalone archive parser or extraction API.
export function verifyReproducibleSourceArchive(bytes,pin,...args){
  hex(pin);
  if(!Buffer.isBuffer(bytes)||bytes.length>MAX)throw Error('Invalid archive bytes');
  const captured=Buffer.from(bytes);
  if(sha(captured)!==pin)throw Error('Archive external commitment mismatch');
  const rebuilt=buildReproducibleSourceArchive(...args);
  if(rebuilt.digest!==pin||!captured.equals(rebuilt.bytes))throw Error('Archive exact reproduction mismatch');
  return Object.freeze({digest:pin,size:captured.length,commit:rebuilt.commit,
    sourceDigest:rebuilt.sourceDigest,dependencyDigest:rebuilt.dependencyDigest,
    integrity:'EXACT_LOCAL_REPRODUCTION',extraction:'NOT_PERFORMED',dependencyClosure:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
