// Phase 325: lock-bound offline dependency staging, not npm installation.
// Trusted private filesystem and independently retained content/toolchain pins required.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {lstatSync,openSync,closeSync,fstatSync,readSync,realpathSync,mkdtempSync,constants} from 'node:fs';
import {join,isAbsolute,sep} from 'node:path';
import {verifyDependencyInventory} from './offline-dependency-inventory.mjs';
import {verifyOfflineDependencyPackages,validateOfflinePackageSource} from './offline-dependency-package-verification.mjs';
import {inspectVerifiedPackageArchive} from './verified-package-archive-contents.mjs';
import {stageVerifiedPackageArchive} from './offline-package-extraction-safety.mjs';
import {verifyMeasuredBuildToolchain} from './measured-build-toolchain.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid offline staging pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid offline staging tuple');
  return Array.from({length:n},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid offline staging entry');return d.value;});
}
function nameFromPath(path){
  if(typeof path!=='string'||path.length>1024)throw Error('Invalid lock package path');
  const parts=path.split('/');let i=0,name;
  while(i<parts.length){
    if(parts[i++]!=='node_modules')throw Error('Invalid lock package path');
    name=parts[i++];
    if(typeof name==='string'&&name.startsWith('@')){
      // Reject missing scope members before string concatenation can coerce undefined.
      const member=parts[i++];
      if(typeof member!=='string'||member.length===0)throw Error('Invalid lock package name');
      name+='/'+member;
    }
    if(typeof name!=='string'||! /^(?:@[a-z0-9_-][a-z0-9_.-]*\/)?[a-z0-9_-][a-z0-9_.-]*$/.test(name)||
      name.length>214||name.split('/').some(s=>s.endsWith('.')||/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(s)))
      throw Error('Invalid lock package name');
  }
  if(!name)throw Error('Invalid lock package path');return name;
}
// Capture bounded, canonical content commitments before any filesystem work.
function captureContentPins(contentPins){
  if(types.isProxy(contentPins)||!Array.isArray(contentPins)||contentPins.length<1||contentPins.length>1024)
    throw Error('Invalid offline staging content inventory');
  const seen=new Set();
  return Object.freeze(tuple(contentPins,contentPins.length).map(entry=>{
    const [path,pin]=tuple(entry,2);hex(pin);
    if(typeof path!=='string'||seen.has(path))throw Error('Duplicate staging content pin');
    nameFromPath(path);seen.add(path);
    return Object.freeze([path,pin]);
  }));
}
export function planOfflineDependencyStaging(lockRows,contentPins){
  if(types.isProxy(lockRows)||!Array.isArray(lockRows)||lockRows.length<1||lockRows.length>1024||
    types.isProxy(contentPins)||!Array.isArray(contentPins)||contentPins.length!==lockRows.length)throw Error('Invalid offline staging inventory');
  const pins=new Map(captureContentPins(contentPins)),seen=new Set(),rows=[];
  for(const entry of tuple(lockRows,lockRows.length)){
    const [path,version,integrity,resolved,install,optional,link]=tuple(entry,8),name=nameFromPath(path);
    if(seen.has(path.toLowerCase())||!pins.has(path)||link!==false||typeof install!=='boolean'||typeof optional!=='boolean'||
      typeof version!=='string'||version.length>128||!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version)||
      typeof integrity!=='string'||!/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity))throw Error('Unsupported offline staging lock entry');
    validateOfflinePackageSource(resolved);
    const raw=Buffer.from(integrity.slice(7),'base64');
    if(raw.length!==64||raw.toString('base64')!==integrity.slice(7))throw Error('Noncanonical staging integrity');
    seen.add(path.toLowerCase());rows.push(Object.freeze([path,name,version,raw.toString('hex'),pins.get(path),install,optional]));
  }
  return Object.freeze(rows.sort((a,b)=>a[0]<b[0]?-1:1));
}
function readArchive(cache,pin,size){
  if(!Number.isSafeInteger(size)||size<1||size>64*1024*1024)
    throw Error('Invalid staging archive file');
  const path=join(cache,pin+'.tgz'),st=lstatSync(path,{bigint:true});
  if(!st.isFile()||st.nlink!==1n||st.size!==BigInt(size))
    throw Error('Invalid staging archive file');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid','gid'];
  const same=(a,b)=>a.isFile()&&b.isFile()&&fields.every(k=>a[k]===b[k]);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!same(a,st))throw Error('Staging archive changed');
    const buf=Buffer.alloc(size),hash=createHash('sha512');let n=0;
    while(n<size){
      const got=readSync(fd,buf,n,Math.min(65536,size-n),null);
      if(!got)throw Error('Staging archive truncated');
      hash.update(buf.subarray(n,n+got));n+=got;
    }
    if(readSync(fd,Buffer.alloc(1),0,1,null))throw Error('Staging archive changed');
    // Compare complete observations, rather than a different stat call for
    // every field. Include ownership without changing portable evidence.
    const finalDescriptor=fstatSync(fd,{bigint:true}),finalName=lstatSync(path,{bigint:true});
    if(!same(a,finalDescriptor)||!same(a,finalName))throw Error('Staging archive changed');
    if(hash.digest('hex')!==pin)throw Error('Staging archive digest mismatch');
    return buf;
  }finally{closeSync(fd);}
}
export function stageOfflineDependencyEnvironment(dependencyInputs,packageReportPin,contentPins,tools,toolchainPin,outputParent){
  const args=tuple(dependencyInputs,6);
  if(args.some(v=>typeof v!=='string'))throw Error('Invalid dependency staging inputs');
  hex(packageReportPin);hex(toolchainPin);
  // Match the measured toolchain inventory bounds before reading caller-controlled length.
  if(types.isProxy(tools)||!Array.isArray(tools)||tools.length<5||tools.length>64)
    throw Error('Invalid staging toolchain inventory');
  const toolRows=tuple(tools,tools.length).map(row=>tuple(row,6));
  if(process.platform!=='linux'||typeof outputParent!=='string'||!isAbsolute(outputParent)||outputParent.length>4096||outputParent.includes('\0'))
    throw Error('Invalid staging output parent');
  const capturedPins=captureContentPins(contentPins);
  const st=lstatSync(outputParent,{bigint:true});
  if(!st.isDirectory()||st.uid!==BigInt(process.getuid())||(st.mode&0o022n)!==0n)throw Error('Unsafe staging output parent');
  const parent=realpathSync(outputParent),repo=realpathSync(args[0]),cache=realpathSync(args[5]);
  if(parent!==outputParent)throw Error('Noncanonical staging output parent');
  const contains=(a,b)=>a===b||b.startsWith(a.endsWith(sep)?a:a+sep);
  if([repo,cache].some(p=>contains(parent,p)||contains(p,parent)))throw Error('Staging output overlaps inputs');
  // Own staging writes legitimately change directory timestamps and link count.
  // Keep the stable identity and permission fields bound instead.
  const parentFields=['dev','ino','mode','uid','gid'];
  function verifyParent(){
    const current=lstatSync(parent,{bigint:true});
    if(!current.isDirectory()||realpathSync(outputParent)!==parent||
      parentFields.some(k=>current[k]!==st[k]))throw Error('Staging output parent changed');
  }
  verifyParent();
  // Reconcile all content commitments against the pinned Git lock before
  // reading toolchain binaries or compressed package payloads.
  const dep=verifyDependencyInventory(...args.slice(0,5));
  const plan=planOfflineDependencyStaging(JSON.parse(dep.encoded)[5],capturedPins);
  const measured=verifyMeasuredBuildToolchain(toolRows,toolchainPin);
  const pkg=verifyOfflineDependencyPackages(...args);
  if(pkg.digest!==packageReportPin)throw Error('Staging package report mismatch');
  const objects=new Map(JSON.parse(pkg.encoded)[3].map(r=>[r[0],r]));
  let expanded=0;
  // Validate all contents before creating any staging directory.
  for(const [path,name,version,pin,content] of plan){
    const object=objects.get(pin);
    if(!object||!object[3].includes(path))throw Error('Staging archive lock binding mismatch');
    const report=inspectVerifiedPackageArchive(readArchive(cache,pin,object[1]),pin,name,version);
    if(report.digest!==content)throw Error('Staging content commitment mismatch');
    if((expanded+=report.expandedBytes)>512*1024*1024)throw Error('Offline staging aggregate expansion limit');
  }
  verifyParent();
  const root=mkdtempSync(join(parent,'palaco-dependency-review-')),records=[],locations=[];
  verifyParent();
  const rootIdentity=lstatSync(root,{bigint:true});
  if(!rootIdentity.isDirectory()||realpathSync(root)!==root||
    rootIdentity.uid!==BigInt(process.getuid())||(rootIdentity.mode&0o7777n)!==0o700n)
    throw Error('Unsafe dependency staging root');
  function verifyRoot(){
    verifyParent();
    const current=lstatSync(root,{bigint:true});
    if(!current.isDirectory()||realpathSync(root)!==root||
      parentFields.some(k=>current[k]!==rootIdentity[k]))
      throw Error('Dependency staging root changed');
  }
  verifyRoot();
  for(const [path,name,version,pin,content,install,optional] of plan){
    verifyRoot();
    const bytes=readArchive(cache,pin,objects.get(pin)[1]);
    verifyRoot();
    const report=stageVerifiedPackageArchive(bytes,pin,name,version,content,root);
    verifyRoot();
    records.push([path,name,version,pin,content,report.digest,install,optional]);
    locations.push(Object.freeze([path,report.directory]));
  }
  if(verifyOfflineDependencyPackages(...args).digest!==pkg.digest||
    verifyMeasuredBuildToolchain(toolRows,toolchainPin).encoded!==measured.encoded)throw Error('Offline staging inputs changed');
  verifyRoot();
  const encoded=JSON.stringify([1,dep.commit,dep.digest,pkg.digest,toolchainPin,records,'SEPARATE_PACKAGE_STAGING_ONLY']);
  return Object.freeze({directory:root,locations:Object.freeze(locations),encoded,digest:sha('PALACO-BOOK1-OFFLINE-DEPENDENCY-STAGING-V1\0'+encoded),
    commit:dep.commit,dependencyDigest:dep.digest,packageReportDigest:pkg.digest,toolchainDigest:toolchainPin,
    packageCount:records.length,installScriptCount:records.filter(r=>r[6]).length,staging:'LOCK_BOUND_PRIVATE_PACKAGE_TREES',
    nodeModulesAssembly:'NOT_PERFORMED',installation:'NOT_PERFORMED',lifecycleExecution:'NOT_PERFORMED',
    dependencyClosure:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
