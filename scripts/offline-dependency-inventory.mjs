// Phase 303: exact package/lock inventory from pinned Git objects.
// Inventory is not dependency installation, source import analysis or complete closure.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {isAbsolute} from 'node:path';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid dependency pin');return v;}
function git(root,args,max){
  const r=spawnSync('/usr/bin/git',['-C',root,...args],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'},timeout:5000,maxBuffer:max,killSignal:'SIGKILL'});
  if(r.error||r.status!==0||r.signal)throw Error('Dependency Git inspection failed');return r.stdout;
}
// JSON.parse establishes grammar validity, but silently collapses duplicate
// members. Scan the original spelling, comparing decoded keys per object.
function verifyUnambiguousMembers(text){
  const stack=[];
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(c==='{'||c==='['){
      if(stack.length>=128)throw Error('Dependency JSON nesting limit');
      stack.push(c==='{'?new Set():null);
    }else if(c==='}'||c===']'){
      stack.pop();
    }else if(c==='"'){
      const start=i++;
      while(i<text.length&&text[i]!=='"'){
        if(text[i]==='\\')i++;
        i++;
      }
      let next=i+1;
      while(next<text.length&&' \t\r\n'.includes(text[next]))next++;
      if(text[next]===':'){
        const keys=stack[stack.length-1],key=JSON.parse(text.slice(start,i+1));
        if(keys.has(key))throw Error('Duplicate dependency JSON member');
        keys.add(key);
      }
    }
  }
}
function json(bytes){
  const text=bytes.toString('utf8');
  if(!Buffer.from(text).equals(bytes))throw Error('Invalid dependency UTF-8');
  const obj=JSON.parse(text);
  verifyUnambiguousMembers(text);
  if(!obj||typeof obj!=='object'||Array.isArray(obj))throw Error('Invalid dependency document');
  return obj;
}
function declarations(value){
  if(value===undefined)return [];
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length>4096)throw Error('Invalid dependency declarations');
  return Object.entries(value).map(([name,spec])=>{
    if(!/^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/i.test(name)||name.length>214||typeof spec!=='string'||!spec.length||spec.length>512)
      throw Error('Invalid dependency declaration');
    return [name,spec];
  }).sort((a,b)=>a[0]<b[0]?-1:1);
}
// A lock path must consist of complete node_modules/package hops, not
// arbitrary descendants. Keep the existing ASCII metadata name alphabet.
function validPackagePath(path){
  if(path.length>1024)return false;
  const parts=path.split('/');
  const segment=v=>typeof v==='string'&&v!=='.'&&v!=='..'&&/^[A-Za-z0-9_.-]+$/.test(v);
  let i=0;
  while(i<parts.length){
    if(parts[i++]!=='node_modules')return false;
    let name=parts[i++];
    if(typeof name==='string'&&name.startsWith('@')){
      if(!segment(name.slice(1)))return false;
      name=parts[i++];
    }
    if(!segment(name))return false;
  }
  return parts.length>=2;
}
export function collectDependencyInventory(root,commit,packagePin,lockPin){
  hex(commit,40);hex(packagePin);hex(lockPin);
  if(process.platform!=='linux'||typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0'))throw Error('Invalid dependency root or platform');
  root=realpathSync(root);
  if(git(root,['rev-parse','--verify',commit+'^{commit}'],1024).toString('utf8').trim()!==commit)throw Error('Dependency commit mismatch');
  function read(path,pin,max){
    const row=git(root,['ls-tree',commit,'--',path],1024).toString('utf8').trimEnd();
    const m=/^100(?:644|755) blob ([a-f0-9]{40})\t(package\.json|package-lock\.json)$/.exec(row);
    if(!m||m[2]!==path)throw Error('Invalid dependency tree entry');
    const bytes=git(root,['cat-file','blob',m[1]],max);
    if(sha(bytes)!==pin||createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex')!==m[1])throw Error('Dependency document pin mismatch');
    return json(bytes);
  }
  const pkg=read('package.json',packagePin,1024*1024),lock=read('package-lock.json',lockPin,16*1024*1024);
  if(lock.lockfileVersion!==3||!lock.packages||typeof lock.packages!=='object'||Array.isArray(lock.packages)||!Object.hasOwn(lock.packages,''))throw Error('Unsupported dependency lock schema');
  const rootPkg=lock.packages[''];
  if(!rootPkg||typeof rootPkg!=='object'||Array.isArray(rootPkg)||rootPkg.name!==pkg.name||rootPkg.version!==pkg.version)throw Error('Dependency root identity mismatch');
  const groups=['dependencies','devDependencies','optionalDependencies','peerDependencies'];
  const direct=groups.map(k=>[k,declarations(pkg[k])]);
  for(const [k,rows] of direct)if(JSON.stringify(rows)!==JSON.stringify(declarations(rootPkg[k])))throw Error('Dependency declaration mismatch');
  const entries=Object.entries(lock.packages);
  if(entries.length>20000)throw Error('Dependency inventory limit');
  const rows=[],unresolved=[];
  for(const [path,p] of entries){
    if(path==='')continue;
    if(!validPackagePath(path)||!p||typeof p!=='object'||Array.isArray(p))throw Error('Invalid dependency package entry');
    const version=p.version??null,integrity=p.integrity??null,resolved=p.resolved??null;
    if(version!==null&&(typeof version!=='string'||version.length>512)||integrity!==null&&(typeof integrity!=='string'||integrity.length>1024)||resolved!==null&&(typeof resolved!=='string'||resolved.length>2048))throw Error('Invalid dependency metadata');
    // Missing flags are false by lockfile convention; explicitly malformed
    // values must not silently become false in the committed inventory.
    for(const flag of ['link','optional','hasInstallScript']){
      if(Object.hasOwn(p,flag)&&typeof p[flag]!=='boolean')
        throw Error('Invalid dependency boolean flag: '+flag);
    }
    if(p.link===true||!integrity||!resolved||!version)unresolved.push(path);
    rows.push([path,version,integrity,resolved,p.hasInstallScript===true,p.optional===true,p.link===true,groups.map(k=>[k,declarations(p[k])])]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:1);unresolved.sort();
  const encoded=JSON.stringify([1,commit,packagePin,lockPin,direct,rows,unresolved]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-DEPENDENCY-INVENTORY-V1\0'+encoded),commit,packagePin,lockPin,
    packageCount:rows.length,unresolvedCount:unresolved.length,installScriptCount:rows.filter(r=>r[4]).length,
    inventory:'PINNED_LOCK_METADATA_ONLY',dependencyClosure:'UNVERIFIED',importGraph:'NOT_ANALYZED',
    packageBytes:'NOT_VERIFIED',nativeLibraries:'UNVERIFIED',installation:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyDependencyInventory(root,commit,packagePin,lockPin,expected){
  hex(expected);const report=collectDependencyInventory(root,commit,packagePin,lockPin);
  if(report.digest!==expected)throw Error('Dependency inventory commitment mismatch');return report;
}
