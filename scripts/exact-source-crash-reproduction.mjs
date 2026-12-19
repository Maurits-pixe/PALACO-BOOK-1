// Phase 285: reproduce from exact Git blobs, not the current working tree.
// Requires trusted Git, Node, object database and independently pinned manifest.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,realpathSync} from 'node:fs';
import {join,dirname,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {parseReproducedCrashReport} from './independent-crash-evidence-reproduction.mjs';
import {verifySemanticCrashEvidence} from './semantic-crash-evidence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid source anchor');return v;}
const env={PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_TERMINAL_PROMPT:'0'};
function git(root,args,max=16*1024*1024){
  const run=spawnSync('/usr/bin/git',['-C',root,...args],{env,timeout:5000,maxBuffer:max,killSignal:'SIGKILL'});
  if(run.error||run.status!==0||run.signal)throw Error('Source Git inspection failed');
  return run.stdout;
}
export function collectCrashSource(root,commit){
  if(process.platform!=='linux')throw Error('Unsupported source reproduction platform');
  hex(commit,40);
  if(typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0'))throw Error('Invalid source root');
  root=realpathSync(root);
  if(git(root,['rev-parse','--verify',commit+'^{commit}'],1024).toString('utf8').trim()!==commit)
    throw Error('Source commit mismatch');
  const raw=git(root,['ls-tree','-r','-z',commit,'--','scripts','tests'],2*1024*1024);
  const rows=[],files=[];let budget=0;
  for(const entry of raw.toString('utf8').split('\0').filter(Boolean)){
    const m=/^100(?:644|755) blob ([a-f0-9]{40})\t((?:scripts|tests)\/[A-Za-z0-9_.\/-]+\.mjs)$/.exec(entry);
    if(!m){
      // Other file types are deliberately not materialized.
      if(entry.endsWith('.mjs'))throw Error('Invalid source module tree entry');
      continue;
    }
    const [,oid,path]=m;
    if(path.length>512||path.split('/').some(v=>!v||v==='.'||v==='..')||rows.some(r=>r[0]===path))throw Error('Invalid source module path');
    if(rows.length>=4096)throw Error('Source inventory limit');
    const bytes=git(root,['cat-file','blob',oid],2*1024*1024);
    budget+=bytes.length;if(budget>32*1024*1024)throw Error('Source byte budget exceeded');
    const gitHash=createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
    if(gitHash!==oid)throw Error('Source blob identity mismatch');
    rows.push([path,oid,sha(bytes),bytes.length]);files.push([path,bytes]);
  }
  if(!rows.some(r=>r[0]==='tests/controlled-crash-fault-injection.test.mjs'))throw Error('Missing source crash test');
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  const encoded=JSON.stringify([1,commit,rows]);
  return {encoded,digest:sha('PALACO-BOOK1-CRASH-SOURCE-V1\0'+encoded),files};
}
export function reproduceExactSourceCrash(root,commit,sourcePin,report,...attestationInputs){
  hex(sourcePin);
  const original=verifySemanticCrashEvidence(report,...attestationInputs);
  if(original.commit!==commit)throw Error('Source attestation commit mismatch');
  const source=collectCrashSource(root,commit);
  if(source.digest!==sourcePin)throw Error('Source inventory anchor mismatch');
  const stage=mkdtempSync(join(tmpdir(),'palaco-exact-source-'));
  try{
    for(const [path,bytes] of source.files){
      const target=join(stage,path);mkdirSync(dirname(target),{recursive:true});writeFileSync(target,bytes,{flag:'wx',mode:0o600});
    }
    const run=spawnSync(process.execPath,['--test','--test-reporter=tap',join(stage,'tests/controlled-crash-fault-injection.test.mjs')],
      {cwd:stage,env:{PATH:'/usr/bin:/bin',HOME:stage},encoding:'utf8',timeout:30000,maxBuffer:131072,killSignal:'SIGKILL'});
    if(run.error||run.status!==0||run.signal)throw Error('Exact source reproduction failed');
    if(parseReproducedCrashReport(run.stdout)!==report)throw Error('Exact source report mismatch');
    if(verifySemanticCrashEvidence(report,...attestationInputs).digest!==original.digest)throw Error('Source attestation changed');
    return Object.freeze({digest:sha('PALACO-BOOK1-EXACT-SOURCE-CRASH-V1\0'+JSON.stringify([commit,sourcePin,original.digest,sha(report)])),
      commit,sourceDigest:sourcePin,reportDigest:sha(report),execution:'PINNED_GIT_MODULES_REPRODUCED',
      fullRepositoryClosure:'UNVERIFIED',runtimeIdentity:'UNVERIFIED',sandbox:'NOT_ESTABLISHED',powerLossDurability:'UNVERIFIED',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  }finally{rmSync(stage,{recursive:true,force:true});}
}
