// Phase 293: exact source-only distribution equivalence against a pinned Git commit.
// Trusted local Git object database and runtime required. No builds or execution.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {types} from 'node:util';
import {encodeDistributionManifest,verifyOfflineDistribution} from './offline-distribution-integrity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid source distribution pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid source distribution tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid source distribution entry');
    return d.value;
  });
}
function git(root,args,max){
  const run=spawnSync('/usr/bin/git',['-C',root,...args],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',
    GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_TERMINAL_PROMPT:'0',GIT_NO_LAZY_FETCH:'1'},
    timeout:5000,maxBuffer:max,killSignal:'SIGKILL'});
  if(run.error||run.status!==0||run.signal)throw Error('Source distribution Git inspection failed');
  return run.stdout;
}
// Fixed scope: all regular .mjs files within scripts/. All other distribution
// content is forbidden by the exact inventory comparison, not silently trusted.
export function collectDistributionSource(root,commit){
  if(process.platform!=='linux')throw Error('Unsupported source distribution platform');
  hex(commit,40);
  if(typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0'))throw Error('Invalid source distribution root');
  root=realpathSync(root);
  if(git(root,['rev-parse','--verify',commit+'^{commit}'],1024).toString('utf8').trim()!==commit)
    throw Error('Source distribution commit mismatch');
  const raw=git(root,['ls-tree','-r','-z',commit,'--','scripts'],2*1024*1024),text=raw.toString('utf8');
  if(!Buffer.from(text).equals(raw))throw Error('Invalid source distribution tree encoding');
  const rows=[];let total=0;
  for(const entry of text.split('\0').filter(Boolean)){
    const tab=entry.indexOf('\t'),path=entry.slice(tab+1);
    if(!path.endsWith('.mjs'))continue;
    const m=/^100(?:644|755) blob ([a-f0-9]{40})\t(scripts\/[A-Za-z0-9_.\/-]+\.mjs)$/.exec(entry);
    if(!m)throw Error('Invalid source distribution tree entry');
    if(rows.length>=1024)throw Error('Source distribution file limit');
    const bytes=git(root,['cat-file','blob',m[1]],16*1024*1024);
    total+=bytes.length;if(total>64*1024*1024)throw Error('Source distribution byte budget');
    const oid=createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
    if(oid!==m[1])throw Error('Source distribution Git blob mismatch');
    rows.push([m[2],bytes.length,sha(bytes),oid]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  // Reuse the portable path and collision policy before accepting a source inventory.
  encodeDistributionManifest(1,'portable','0'.repeat(64),'0'.repeat(64),rows.map(r=>r.slice(0,3)));
  const encoded=JSON.stringify([1,commit,'SCRIPTS_MJS_ONLY',rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-DISTRIBUTION-SOURCE-V1\0'+encoded),
    rows:Object.freeze(rows.map(Object.freeze))});
}
export function verifyDistributionSourceEquivalence(gitRoot,commit,sourcePin,directory,distributionInputs){
  hex(sourcePin);
  const a=tuple(distributionInputs,8);
  const distribution=verifyOfflineDistribution(directory,...a);
  const source=collectDistributionSource(gitRoot,commit);
  if(source.digest!==sourcePin)throw Error('Source distribution inventory pin mismatch');
  const canonical=encodeDistributionManifest(a[2],a[3],a[4],a[5],source.rows.map(r=>r.slice(0,3)));
  if(canonical!==a[0])throw Error('Distribution source equivalence mismatch');
  if(verifyOfflineDistribution(directory,...a).digest!==distribution.digest)throw Error('Distribution changed during source verification');
  return Object.freeze({digest:sha('PALACO-BOOK1-DISTRIBUTION-EQUIVALENCE-V1\0'+JSON.stringify([commit,sourcePin,distribution.digest])),
    commit,sourceDigest:sourcePin,distributionDigest:distribution.digest,fileCount:source.rows.length,
    equivalence:'EXACT_SOURCE_FILE_BYTES',scope:'SCRIPTS_MJS_ONLY',dependencyClosure:'UNVERIFIED',
    reproducibleBuild:'NOT_PERFORMED',installation:'NOT_PERFORMED',platformCertification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
