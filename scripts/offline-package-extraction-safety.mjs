// Phase 323: private staging from the original verified archive parser.
// Trusted, non-shared output parent and stable filesystem required. No installation.
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,fstatSync,mkdtempSync,mkdirSync,openSync,closeSync,writeFileSync,readSync,fsyncSync,fchmodSync,opendirSync,constants} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {captureVerifiedPackagePayloads} from './verified-package-archive-contents.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid','gid'];
const same=(a,b)=>fields.every(k=>a[k]===b[k]);
const stableDirectoryFields=['dev','ino','mode','uid','gid'];
function syncDir(path,expected){
  const before=lstatSync(path,{bigint:true});
  if(!expected||!before.isDirectory()||realpathSync(path)!==path||
    stableDirectoryFields.some(k=>before[k]!==expected[k]))
    throw Error('Package directory identity changed before synchronization');
  const fd=openSync(path,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
  try{
    const opened=fstatSync(fd,{bigint:true});
    if(!opened.isDirectory()||!same(opened,before)||
      !same(opened,lstatSync(path,{bigint:true}))||realpathSync(path)!==path)
      throw Error('Package directory descriptor changed before synchronization');
    fsyncSync(fd);
    if(!same(opened,fstatSync(fd,{bigint:true}))||
      !same(opened,lstatSync(path,{bigint:true}))||realpathSync(path)!==path)
      throw Error('Package directory changed during synchronization');
  }finally{closeSync(fd);}
}
function inspectFile(path,row){
  const st=lstatSync(path,{bigint:true});
  if(!st.isFile()||st.nlink!==1n||st.size!==BigInt(row[2])||st.uid!==BigInt(process.getuid())||(st.mode&0o7777n)!==0o600n)
    throw Error('Staged package file type, mode or size mismatch');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!same(a,st))throw Error('Staged package file changed');
    const hash=createHash('sha256'),buf=Buffer.alloc(65536);let n=0;
    while(n<row[2]){
      const got=readSync(fd,buf,0,Math.min(buf.length,row[2]-n),null);
      if(!got)throw Error('Staged package file truncated');hash.update(buf.subarray(0,got));n+=got;
    }
    if(readSync(fd,buf,0,1,null)||!same(a,fstatSync(fd,{bigint:true}))||!same(a,lstatSync(path,{bigint:true})))
      throw Error('Staged package file changed');
    if(hash.digest('hex')!==row[3])throw Error('Staged package file digest mismatch');
    return a;
  }finally{closeSync(fd);}
}
function verifyTree(root,expected){
  const seen=new Set(),identities=new Map();
  function walk(dir,prefix){
    const before=lstatSync(dir,{bigint:true});
    if(!before.isDirectory()||before.uid!==BigInt(process.getuid())||
      (before.mode&0o7777n)!==0o700n||realpathSync(dir)!==dir)
      throw Error('Staged package directory mode mismatch');
    identities.set(prefix?prefix.slice(0,-1):'',before);
    // Keep enumeration memory independent of unexpected directory contents.
    const handle=opendirSync(dir,{bufferSize:32});
    try{
      for(;;){
        const entry=handle.readSync();
        if(entry===null)break;
        const path=prefix+entry.name,row=expected.get(path);
        if(!row||seen.has(path))throw Error('Unexpected staged package entry');
        if(row[1]==='DIRECTORY'?!entry.isDirectory():!entry.isFile())
          throw Error('Unexpected staged package entry type');
        seen.add(path);const full=join(dir,entry.name);
        if(row[1]==='DIRECTORY')walk(full,path+'/');else identities.set(path,inspectFile(full,row));
      }
    }finally{handle.closeSync();}
    if(!same(before,lstatSync(dir,{bigint:true})))throw Error('Staged package directory changed');
  }
  walk(root,'');
  if(seen.size!==expected.size)throw Error('Missing staged package entry');
  return identities;
}
export function stageVerifiedPackageArchive(bytes,compressedPin,name,version,contentsPin,outputParent){
  if(process.platform!=='linux'||typeof outputParent!=='string'||!isAbsolute(outputParent)||outputParent.length>4096||outputParent.includes('\0'))
    throw Error('Invalid staging parent or platform');
  if(typeof contentsPin!=='string'||!/^[a-f0-9]{64}$/.test(contentsPin))throw Error('Invalid package contents pin');
  const named=lstatSync(outputParent,{bigint:true});
  if(!named.isDirectory()||(named.mode&0o022n)!==0n||named.uid!==BigInt(process.getuid()))
    throw Error('Staging parent must be privately controlled');
  const parent=realpathSync(outputParent);
  if(parent!==outputParent)throw Error('Noncanonical package staging parent');
  function verifyDirectory(path,identity){
    const current=lstatSync(path,{bigint:true});
    if(!identity||!current.isDirectory()||realpathSync(path)!==path||
      stableDirectoryFields.some(k=>current[k]!==identity[k]))
      throw Error('Package staging write ancestor changed');
  }
  const {report,payloads}=captureVerifiedPackagePayloads(bytes,compressedPin,name,version);
  if(report.digest!==contentsPin)throw Error('Package contents commitment mismatch');
  const expected=new Map(),rows=JSON.parse(report.encoded)[4];
  for(const [path,kind,mode,size,digest] of rows){
    const parts=path.split('/');
    for(let i=1;i<parts.length;i++){
      const prefix=parts.slice(0,i).join('/');
      if(!expected.has(prefix))expected.set(prefix,[prefix,'DIRECTORY']);
    }
    expected.set(path,kind==='DIRECTORY'?[path,kind]:[path,kind,size,digest]);
    if(expected.size>30000)throw Error('Staging object limit');
  }
  const data=new Map(payloads.map(p=>[p.path,p.bytes]));
  for(const row of expected.values())if(row[1]==='FILE'){
    const b=data.get(row[0]);if(!b||b.length!==row[2]||sha(b)!==row[3])throw Error('Captured payload mismatch');
  }
  const ordered=[...expected.values()].sort((a,b)=>a[0]<b[0]?-1:1);
  verifyDirectory(parent,named);
  const root=mkdtempSync(join(parent,'palaco-package-review-'));
  verifyDirectory(parent,named);
  // Bind the original written objects, not just two later observations.
  const created=new Map();
  function verifyWriteAncestors(key){
    verifyDirectory(parent,named);
    verifyDirectory(root,created.get(''));
    const parts=key.split('/');
    for(let i=1;i<parts.length;i++){
      const prefix=parts.slice(0,i).join('/');
      verifyDirectory(join(root,prefix),created.get(prefix));
    }
  }
  function rememberDirectory(path,key){
    const identity=lstatSync(path,{bigint:true});
    if(!identity.isDirectory()||identity.uid!==BigInt(process.getuid())||
      (identity.mode&0o7777n)!==0o700n||realpathSync(path)!==path)
      throw Error('Unsafe newly created package directory');
    created.set(key,identity);
  }
  rememberDirectory(root,'');
  // Failure leaves a private incomplete staging tree, never published or reused.
  for(const row of ordered){
    const path=join(root,row[0]);
    verifyWriteAncestors(row[0]);
    if(row[1]==='DIRECTORY'){
      mkdirSync(path,{mode:0o700});rememberDirectory(path,row[0]);
      verifyWriteAncestors(row[0]);continue;
    }
    const fd=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
    try{
      // Bind the empty, exclusively opened file before modifying its contents.
      const opened=fstatSync(fd,{bigint:true});
      if(!opened.isFile()||opened.nlink!==1n||opened.uid!==BigInt(process.getuid())||
        opened.size!==0n||(opened.mode&0o7177n)!==0n||
        !same(opened,lstatSync(path,{bigint:true}))||realpathSync(path)!==path)
        throw Error('Unsafe newly opened package file');
      const stableFileFields=['dev','ino','uid','gid','nlink'];
      fchmodSync(fd,0o600);
      const ready=fstatSync(fd,{bigint:true});
      if(!ready.isFile()||ready.size!==0n||(ready.mode&0o7777n)!==0o600n||
        stableFileFields.some(k=>opened[k]!==ready[k])||
        !same(ready,lstatSync(path,{bigint:true}))||realpathSync(path)!==path)
        throw Error('Newly opened package file changed before write');
      verifyWriteAncestors(row[0]);
      writeFileSync(fd,data.get(row[0]));fsyncSync(fd);
      verifyWriteAncestors(row[0]);
      const identity=fstatSync(fd,{bigint:true});
      if(!identity.isFile()||identity.nlink!==1n||identity.uid!==BigInt(process.getuid())||
        stableFileFields.some(k=>opened[k]!==identity[k])||
        identity.size!==BigInt(row[2])||(identity.mode&0o7777n)!==0o600n||
        !same(identity,lstatSync(path,{bigint:true}))||realpathSync(path)!==path)
        throw Error('Newly written package file changed');
      created.set(row[0],identity);
    }finally{closeSync(fd);}
  }
  for(const row of [...ordered].reverse())if(row[1]==='DIRECTORY'){
    verifyWriteAncestors(row[0]);syncDir(join(root,row[0]),created.get(row[0]));
  }
  verifyDirectory(parent,named);
  syncDir(root,created.get(''));syncDir(parent,named);
  // Bind local identities across the two independent content checks without
  // incorporating machine-specific inode metadata into portable evidence.
  const first=verifyTree(root,expected);
  // Directory timestamps and link counts legitimately change as children
  // are created; regular file identities must remain unchanged in full.
  if(created.size!==first.size)throw Error('Staged package creation identity changed');
  for(const [path,identity] of created){
    const current=first.get(path);
    if(!current||(identity.isDirectory()
      ?!current.isDirectory()||stableDirectoryFields.some(k=>identity[k]!==current[k])
      :!current.isFile()||!same(identity,current)))
      throw Error('Staged package creation identity changed');
  }
  const second=verifyTree(root,expected);
  if(first.size!==second.size)throw Error('Staged package identity changed between passes');
  for(const [path,identity] of first){
    if(!second.has(path)||!same(identity,second.get(path)))
      throw Error('Staged package identity changed between passes');
  }
  // A file checked early in the second traversal may change while a later
  // file is read. Reconcile all named identities once more, children first.
  // This is an observation boundary, not an atomic filesystem snapshot.
  for(const [path,identity] of [...second].reverse()){
    const full=path?join(root,path):root;
    const current=lstatSync(full,{bigint:true});
    if(!same(identity,current)||realpathSync(full)!==full)
      throw Error('Staged package identity changed after verification');
  }
  verifyDirectory(parent,named);
  const encoded=JSON.stringify([1,compressedPin,contentsPin,ordered,'PRIVATE_NONEXECUTABLE_STAGING']);
  return Object.freeze({directory:root,encoded,digest:sha('PALACO-BOOK1-PACKAGE-STAGING-V1\0'+encoded),
    compressedDigest:compressedPin,contentsDigest:contentsPin,fileCount:payloads.length,objectCount:ordered.length,
    extraction:'PRIVATE_STAGING_VERIFIED',archiveModes:'NORMALIZED_TO_0600_0700',installation:'NOT_PERFORMED',
    execution:'NOT_PERFORMED',powerLossDurability:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
