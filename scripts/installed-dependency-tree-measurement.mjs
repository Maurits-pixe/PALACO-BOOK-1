// Phase 326.3: strict installed dependency tree measurement, not package derivation.
// Trusted Linux filesystem and externally retained inventory pin required.
// Strict V1 rejects all links. Explicit V2 permits only bounded npm .bin links.
import {createHash} from 'node:crypto';
import {lstatSync,realpathSync,opendirSync,openSync,closeSync,readSync,fstatSync,readlinkSync,constants} from 'node:fs';
import {isAbsolute,join,posix} from 'node:path';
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
function snapshot(root,profile){
  const rows=[],identities=[],seen=new Set(),links=[];let nodes=0,total=0;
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
        if(a.isSymbolicLink()&&profile==='NPM_BIN_V2'){
          // Only immediate children of .bin in a node_modules root, not arbitrary package links.
          if(!/^(?:[^/]+\/)*\.bin\/[^/]+$/.test(path)||
            !(prefix==='.bin/'||prefix.endsWith('/node_modules/.bin/')))
            throw Error('Unsupported installed dependency link');
          const target=readlinkSync(full);
          if(target.length>1024||!target.startsWith('../')||!/^[A-Za-z0-9_.@+\/-]+$/.test(target)||
            target.split('/').slice(1).some(s=>!s||s==='.'||s==='..'||s==='.bin'))
            throw Error('Unsafe installed dependency link target');
          const resolved=posix.normalize(posix.join(posix.dirname(path),target));
          const scope=prefix.slice(0,-5);
          if(!resolved.startsWith(scope)||resolved===scope||resolved.startsWith('../')||isAbsolute(resolved)||
            !same(a,lstatSync(full,{bigint:true}))||readlinkSync(full)!==target)
            throw Error('Unsafe installed dependency link target');
          links.push([path,target,resolved]);
          identities.push([path,String(a.dev),String(a.ino),String(a.ctimeNs)]);
          continue;
        }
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
  const files=new Map(rows.filter(r=>r[1]==='FILE').map(r=>[r[0],r]));
  for(const [path,target,resolved] of links){
    const row=files.get(resolved);
    if(!row||!(row[2]&0o111)||realpathSync(join(root,path))!==join(root,resolved))
      throw Error('Unverified installed dependency link target');
    rows.push([path,'NPM_BIN_LINK',target,resolved,row[4]]);
  }
  const sort=(a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0;
  return {rows:rows.sort(sort),identities:identities.sort(sort),total};
}
export function measureInstalledDependencyTree(root,packageReportPin,profile='STRICT_V1'){
  pin(packageReportPin);
  if(!['STRICT_V1','NPM_BIN_V2'].includes(profile))throw Error('Invalid installed dependency profile');
  if(process.platform!=='linux'||typeof root!=='string'||!isAbsolute(root)||root.length>4096||root.includes('\0')||realpathSync(root)!==root)
    throw Error('Invalid installed dependency root');
  const a=snapshot(root,profile),b=snapshot(root,profile);
  if(JSON.stringify(a)!==JSON.stringify(b))throw Error('Installed dependency changed between measurements');
  const encoded=JSON.stringify([profile==='STRICT_V1'?1:2,packageReportPin,a.rows]);
  return Object.freeze({encoded,digest:sha((profile==='STRICT_V1'?'PALACO-BOOK1-INSTALLED-DEPENDENCY-TREE-V1\0':'PALACO-BOOK1-INSTALLED-DEPENDENCY-TREE-V2\0')+encoded),
    profile,packageReportDigest:packageReportPin,entryCount:a.rows.length,totalBytes:a.total,
    measurement:'TWO_STRICT_TREE_CAPTURES_MATCH',packageDerivation:'UNVERIFIED',loadedDependencyIdentity:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyInstalledDependencyTree(root,packageReportPin,expectedPin,profile='STRICT_V1'){
  pin(expectedPin);const report=measureInstalledDependencyTree(root,packageReportPin,profile);
  if(report.digest!==expectedPin)throw Error('Installed dependency commitment mismatch');return report;
}
