// Phase 312: exact tracked source inventory, not an application build or secret audit.
// Trusted local SHA-1 Git repository required. Unsupported paths/types fail closed.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {isAbsolute} from 'node:path';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid application source pin');return v;}
function git(root,args,max){
  const run=spawnSync('/usr/bin/git',['-C',root,...args],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',
    GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'},
    timeout:10000,maxBuffer:max,killSignal:'SIGKILL'});
  if(run.error||run.status!==0||run.signal)throw Error('Application source Git inspection failed');return run.stdout;
}
function checkPath(path,seen){
  if(path.length>512)throw Error('Invalid application source path');
  const parts=path.split('/');
  if(parts.length>32)throw Error('Application source path depth');
  for(let i=0;i<parts.length;i++){
    const p=parts[i];
    if(!/^[A-Za-z0-9_.-]{1,120}$/.test(p)||p==='.'||p==='..'||p.toLowerCase()==='.git'||p.endsWith('.')||
      /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(p))throw Error('Invalid application source path');
    const prefix=parts.slice(0,i+1).join('/'),fold=prefix.toLowerCase(),kind=i===parts.length-1?'file':'dir';
    const old=seen.get(fold);
    if(old&&(old[0]!==prefix||old[1]!==kind||kind==='file'))throw Error('Application source path collision');
    seen.set(fold,[prefix,kind]);
  }
}
export function collectApplicationSourceInventory(root,commit){
  hex(commit,40);
  if(process.platform!=='linux'||typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0'))
    throw Error('Invalid application source root or platform');
  root=realpathSync(root);
  if(git(root,['rev-parse','--verify',commit+'^{commit}'],1024).toString('utf8').trim()!==commit)
    throw Error('Application source commit mismatch');
  const raw=git(root,['ls-tree','-r','-z','--full-tree',commit],16*1024*1024),text=raw.toString('utf8');
  if(!Buffer.from(text).equals(raw)||!text.endsWith('\0'))throw Error('Invalid application source tree encoding');
  const entries=text.slice(0,-1).split('\0');
  if(entries.length>20000)throw Error('Application source file limit');
  const rows=[],seen=new Map();let total=0;
  for(const entry of entries){
    const m=/^(100644|100755) blob ([a-f0-9]{40})\t([^\n\r\t]+)$/.exec(entry);
    if(!m)throw Error('Unsupported application source tree entry');
    const [,mode,oid,path]=m;checkPath(path,seen);
    const bytes=git(root,['cat-file','blob',oid],32*1024*1024);
    total+=bytes.length;if(total>256*1024*1024)throw Error('Application source byte budget');
    if(createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex')!==oid)
      throw Error('Application source blob mismatch');
    rows.push([path,mode,bytes.length,sha(bytes),oid]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  if(!git(root,['ls-tree','-r','-z','--full-tree',commit],16*1024*1024).equals(raw))
    throw Error('Application source tree changed');
  const encoded=JSON.stringify([1,commit,'ALL_TRACKED_REGULAR_FILES',rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-APPLICATION-SOURCE-V1\0'+encoded),commit,
    rows:Object.freeze(rows.map(Object.freeze)),fileCount:rows.length,totalBytes:total,
    executableCount:rows.filter(r=>r[1]==='100755').length,scope:'ALL_TRACKED_REGULAR_FILES',
    dependencyClosure:'UNVERIFIED',secretAudit:'NOT_PERFORMED',lfsResolution:'NOT_PERFORMED',
    build:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyApplicationSourceInventory(root,commit,pin){
  hex(pin);const result=collectApplicationSourceInventory(root,commit);
  if(result.digest!==pin)throw Error('Application source inventory commitment mismatch');return result;
}
