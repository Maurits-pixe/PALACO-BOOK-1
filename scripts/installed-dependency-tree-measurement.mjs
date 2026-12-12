// Phase 326.3: strict installed dependency tree measurement, not package derivation.
// Trusted Linux filesystem and externally retained inventory pin required.
// Symlinks (including npm .bin links) are deliberately unsupported in this profile.
import {createHash} from 'node:crypto';
import {lstatSync,realpathSync,opendirSync,openSync,closeSync,readSync,fstatSync,constants} from 'node:fs';
import {isAbsolute,join} from 'node:path';
const sha=v=>createHash('sha256').update(v).digest('hex');
const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid','gid'];
const same=(a,b)=>fields.every(k=>a[k]===b[k]);
function pin(v){if(typeof v!=='string'||v.length!==64||/[^a-f0-9]/.test(v))throw Error('Invalid installed dependency pin');return v;}
function readFile(path,st){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!a.isFile()||!same(a,st))throw Error('Installed dependency changed');
    const hash=createHash('sha256'),buf=Buffer.alloc(65536),size=Number(a.size);let used=0;
    while(used<size){
      const n=readSync(fd,buf,0,Math.min(buf.length,size-used),null);
      if(!n)throw Error('Installed dependency truncated');
      hash.update(buf.subarray(0,n));used+=n;
    }
    if(readSync(fd,buf,0,1,null)||!same(a,fstatSync(fd,{bigint:true}))||!same(a,lstatSync(path,{bigint:true})))
      throw Error('Installed dependency changed');
    return hash.digest('hex');
  }finally{closeSync(fd);}
}
function snapshot(root){
  const rows=[],identities=[],seen=new Set();let nodes=0,total=0;
  function walk(dir,prefix,depth){
    if(depth>32)throw Error('Installed dependency depth limit');
    const st=lstatSync(dir,{bigint:true});
    if(!st.isDirectory()||realpathSync(dir)!==dir||(st.mode&0o7022n)!==0n)
      throw Error('Unsafe installed dependency directory');
    identities.push([prefix,String(st.dev),String(st.ino),String(st.ctimeNs)]);
    const handle=opendirSync(dir);
    try{
      for(let entry;(entry=handle.readSync())!==null;){
        if(++nodes>100000)throw Error('Installed dependency node limit');
        const name=entry.name,path=prefix+name,fold=path.toLowerCase(),full=join(dir,name);
        if(!/^[A-Za-z0-9_.@+-]{1,120}$/.test(name)||name.endsWith('.')||name==='.'||name==='..'||name.toLowerCase()==='.git'||
          /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(name)||path.length>1024||seen.has(fold))
          throw Error('Unsafe installed dependency path');
        seen.add(fold);
        const a=lstatSync(full,{bigint:true});
        if(a.isDirectory()){rows.push([path,'DIRECTORY',Number(a.mode&0o777n)]);walk(full,path+'/',depth+1);continue;}
        if(!a.isFile()||a.nlink!==1n||(a.mode&0o7022n)!==0n||a.size>256n*1024n*1024n)
          throw Error('Unsafe installed dependency file');
        total+=Number(a.size);if(total>2*1024*1024*1024)throw Error('Installed dependency byte limit');
        rows.push([path,'FILE',Number(a.mode&0o777n),Number(a.size),readFile(full,a)]);
        identities.push([path,String(a.dev),String(a.ino),String(a.ctimeNs)]);
      }
    }finally{handle.closeSync();}
    if(!same(st,lstatSync(dir,{bigint:true})))throw Error('Installed dependency directory changed');
  }
  walk(root,'',0);
  if(!rows.some(r=>r[0]==='next/dist/bin/next'&&r[1]==='FILE'))throw Error('Missing installed Next entrypoint');
  const sort=(a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0;
  return {rows:rows.sort(sort),identities:identities.sort(sort),total};
}
export function measureInstalledDependencyTree(root,packageReportPin){
  pin(packageReportPin);
  if(process.platform!=='linux'||typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0')||realpathSync(root)!==root)
    throw Error('Invalid installed dependency root');
  const a=snapshot(root),b=snapshot(root);
  if(JSON.stringify(a)!==JSON.stringify(b))throw Error('Installed dependency changed between measurements');
  const encoded=JSON.stringify([1,packageReportPin,a.rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INSTALLED-DEPENDENCY-TREE-V1\0'+encoded),
    packageReportDigest:packageReportPin,entryCount:a.rows.length,totalBytes:a.total,
    measurement:'TWO_STRICT_TREE_CAPTURES_MATCH',packageDerivation:'UNVERIFIED',loadedDependencyIdentity:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyInstalledDependencyTree(root,packageReportPin,expectedPin){
  pin(expectedPin);const report=measureInstalledDependencyTree(root,packageReportPin);
  if(report.digest!==expectedPin)throw Error('Installed dependency commitment mismatch');return report;
}
