// Phase 314: read-only verification of compressed package bytes against pinned lock metadata.
// No archive extraction, package installation, network retrieval or lifecycle execution.
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,openSync,closeSync,fstatSync,readSync,opendirSync,constants} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {verifyDependencyInventory} from './offline-dependency-inventory.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX=64*1024*1024,TOTAL=512*1024*1024;
// Shared source policy: validate the raw spelling before URL normalization.
export function validateOfflinePackageSource(resolved){
  if(typeof resolved!=='string'||resolved.length>2048||!resolved.startsWith('https://')||
    /[\u0000-\u0020\u007f\\]/.test(resolved))throw Error('Unsupported package source');
  // Inspect the literal authority before WHATWG URL normalization can erase
  // empty userinfo, extra slashes, encoded host bytes or an empty port.
  const pathStart=resolved.indexOf('/',8);
  const authority=pathStart===-1?'':resolved.slice(8,pathStart);
  if(!authority||authority.includes('@')||authority.includes('%')||authority.endsWith(':'))
    throw Error('Unsupported package source');
  // Check literal path segments before the URL parser removes dot segments.
  // Decode once, rejecting encoded delimiters and residual percent escapes.
  const rawPath=resolved.slice(pathStart);
  for(const segment of rawPath.slice(1).split('/')){
    let decoded;
    try{decoded=decodeURIComponent(segment);}catch{throw Error('Unsupported package source');}
    if(!decoded||decoded==='.'||decoded==='..'||/[\u0000-\u0020\u007f\/\\%?#]/.test(decoded))
      throw Error('Unsupported package source');
  }
  let url;
  try{url=new URL(resolved);}catch{throw Error('Unsupported package source');}
  if(url.protocol!=='https:'||!url.hostname||url.username||url.password||
    resolved.includes('?')||resolved.includes('#')||!url.pathname.endsWith('.tgz'))
    throw Error('Unsupported package source');
}
function sri(value){
  if(typeof value!=='string'||!/^sha512-[A-Za-z0-9+/]{86}==$/.test(value))throw Error('Unsupported package integrity');
  const raw=Buffer.from(value.slice(7),'base64');
  if(raw.length!==64||raw.toString('base64')!==value.slice(7))throw Error('Noncanonical package integrity');
  return raw.toString('hex');
}
// Local continuity evidence is deliberately excluded from the portable report.
const archiveFields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid','gid'];
const sameArchive=(a,b)=>a.isFile()&&b.isFile()&&archiveFields.every(k=>a[k]===b[k]);
function capture(root,name,st){
  const path=join(root,name);
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!sameArchive(a,st))throw Error('Package archive changed');
    // Bound working memory independently of archive size. Hash each byte once
    // per pass, including when a read returns fewer bytes than requested.
    const size=Number(a.size),data=Buffer.alloc(64*1024),header=Buffer.alloc(3);
    const h256=createHash('sha256'),h512=createHash('sha512');
    let n=0;
    while(n<size){
      const requested=Math.min(data.length,size-n);
      const got=readSync(fd,data,0,requested,null);
      if(!Number.isSafeInteger(got)||got<1||got>requested)throw Error('Package archive changed');
      if(n<3)data.copy(header,n,0,Math.min(got,3-n));
      const chunk=data.subarray(0,got);
      h256.update(chunk);h512.update(chunk);n+=got;
    }
    const extra=readSync(fd,data,0,1,null);
    const b=fstatSync(fd,{bigint:true}),named=lstatSync(path,{bigint:true});
    if(extra!==0||BigInt(n)!==a.size||!sameArchive(a,b)||!sameArchive(a,named))throw Error('Package archive changed');
    if(n<3||header[0]!==31||header[1]!==139||header[2]!==8)throw Error('Invalid package gzip header');
    return [n,h256.digest('hex'),h512.digest('hex'),a];
  }finally{closeSync(fd);}
}
// Dedicated cache: one <sha512 hex>.tgz per distinct integrity value.
// All lock entries including optional/dev packages are required by this conservative policy.
export function verifyOfflineDependencyPackages(gitRoot,commit,packagePin,lockPin,dependencyPin,cacheDirectory){
  if(process.platform!=='linux'||typeof cacheDirectory!=='string'||!isAbsolute(cacheDirectory)||cacheDirectory.length>4096||cacheDirectory.includes('\0'))
    throw Error('Invalid package cache root or platform');
  const inventory=verifyDependencyInventory(gitRoot,commit,packagePin,lockPin,dependencyPin);
  const rows=JSON.parse(inventory.encoded)[5],expected=new Map();
  for(const [path,version,integrity,resolved,install,optional,link] of rows){
    if(link||!version||typeof resolved!=='string'||!resolved.startsWith('https://'))throw Error('Unsupported offline package entry');
    validateOfflinePackageSource(resolved);
    const digest=sri(integrity);
    if(!expected.has(digest))expected.set(digest,[]);
    expected.get(digest).push(path);
  }
  // Bind the named cache to its canonical directory; never silently follow aliases.
  const before=lstatSync(cacheDirectory,{bigint:true});
  if(!before.isDirectory())throw Error('Invalid package cache directory');
  const root=realpathSync(cacheDirectory);
  if(root!==cacheDirectory)throw Error('Noncanonical package cache directory');
  const rootFields=['dev','ino','mode','uid','gid','nlink','mtimeNs','ctimeNs'];
  function verifyCacheRoot(){
    const current=lstatSync(root,{bigint:true});
    if(!current.isDirectory()||realpathSync(cacheDirectory)!==root||
      rootFields.some(k=>before[k]!==current[k]))throw Error('Package cache changed');
  }
  verifyCacheRoot();
  const names=[...expected.keys()].sort().map(v=>v+'.tgz');
  // Enumerate with a small fixed directory buffer. Refuse an unexpected or
  // duplicate name immediately instead of materializing an unbounded listing.
  function verifyCacheInventory(){
    const remaining=new Set(names);
    const dir=opendirSync(root,{bufferSize:32});
    try{
      for(;;){
        const entry=dir.readSync();
        if(entry===null)break;
        if(!remaining.delete(entry.name))throw Error('Package cache inventory mismatch');
        if(!entry.isFile())throw Error('Invalid package archive size or type');
      }
      if(remaining.size!==0)throw Error('Package cache inventory mismatch');
    }finally{dir.closeSync();}
  }
  function pass(previousIdentities=null){
    verifyCacheRoot();
    verifyCacheInventory();
    verifyCacheRoot();
    // Reject the entire inventory before opening any archive if the total
    // declared filesystem size exceeds the existing compressed-byte budget.
    let budget=0n;
    const preflight=names.map(name=>{
      const st=lstatSync(join(root,name),{bigint:true});
      if(!st.isFile()||st.nlink!==1n||st.size<1n||st.size>BigInt(MAX))
        throw Error('Invalid package archive size or type');
      budget+=st.size;
      if(budget>BigInt(TOTAL))throw Error('Package cache aggregate byte budget exceeded');
      return st;
    });
    verifyCacheRoot();
    // Reject changes anywhere in the second preflight before opening any
    // archive again. The later cross-pass and final checks remain mandatory.
    if(previousIdentities!==null&&preflight.some((identity,i)=>!sameArchive(previousIdentities[i],identity)))
      throw Error('Package archive identity changed between passes');
    let total=0;const objects=[],identities=[];
    for(let i=0;i<names.length;i++){
      const name=names[i],digest=name.slice(0,-4);
      const [size,hash,observed,identity]=capture(root,name,preflight[i]);
      if(observed!==digest)throw Error('Package archive integrity mismatch');
      total+=size;objects.push([digest,size,hash,expected.get(digest)]);identities.push(identity);
    }
    verifyCacheRoot();
    if(BigInt(total)!==budget)throw Error('Package cache aggregate size changed');
    return {objects,total,identities};
  }
  const a=pass(),b=pass(a.identities);
  if(JSON.stringify(a.objects)!==JSON.stringify(b.objects)||a.total!==b.total)throw Error('Package cache changed');
  if(a.identities.some((identity,i)=>!sameArchive(identity,b.identities[i])))
    throw Error('Package archive identity changed between passes');
  verifyDependencyInventory(gitRoot,commit,packagePin,lockPin,dependencyPin);
  verifyCacheRoot();
  for(let i=0;i<names.length;i++){
    if(!sameArchive(a.identities[i],lstatSync(join(root,names[i]),{bigint:true})))
      throw Error('Package archive identity changed after verification');
  }
  verifyCacheRoot();
  const encoded=JSON.stringify([1,commit,dependencyPin,a.objects]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-OFFLINE-PACKAGES-V1\0'+encoded),commit,dependencyDigest:dependencyPin,
    packageCount:rows.length,archiveCount:a.objects.length,totalBytes:a.total,integrity:'PINNED_COMPRESSED_BYTES_MATCH',
    archiveContents:'NOT_VALIDATED',packageSemantics:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    installation:'NOT_PERFORMED',lifecycleExecution:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
