// Phase 324: static measurement of explicitly pinned build tool files.
// No tool is executed; version labels are externally supplied, not runtime attestations.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {lstatSync,realpathSync,openSync,closeSync,fstatSync,readSync,constants} from 'node:fs';
import {isAbsolute} from 'node:path';
import {reviewReproducibleApplicationBuild} from './reproducible-application-build-review.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const REQUIRED=['NODE','NPM','TYPESCRIPT','NEXT','NATIVE_COMPILER'];
const MAX=256*1024*1024,TOTAL=1024*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('Invalid toolchain pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid toolchain tuple');
  return Array.from({length:n},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid toolchain entry');return d.value;});
}
function capture(entries){
  if(types.isProxy(entries)||!Array.isArray(entries)||entries.length<5||entries.length>64)throw Error('Invalid toolchain inventory');
  const ids=new Set(),paths=new Set();let total=0;
  const rows=tuple(entries,entries.length).map(row=>{
    const [id,path,version,size,pin,executable]=tuple(row,6);
    if(typeof id!=='string'||!/^[A-Z][A-Z0-9_]{0,63}$/.test(id)||ids.has(id))throw Error('Invalid toolchain role');
    if(typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0')||paths.has(path))throw Error('Invalid toolchain path');
    if(typeof version!=='string'||!/^[A-Za-z0-9_.+:-]{1,128}$/.test(version)||typeof executable!=='boolean')throw Error('Invalid toolchain metadata');
    if(!Number.isSafeInteger(size)||size<1||size>MAX||(total+=size)>TOTAL)throw Error('Toolchain byte budget');
    hex(pin);ids.add(id);paths.add(path);return [id,path,version,size,pin,executable];
  });
  if(REQUIRED.some(id=>!ids.has(id)))throw Error('Missing required toolchain role');
  if(rows.some(r=>['NODE','NATIVE_COMPILER'].includes(r[0])&&!r[5]))throw Error('Required executable tool mode');
  return rows.sort((a,b)=>a[0]<b[0]?-1:1);
}
const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid','gid'];
const same=(a,b)=>fields.every(k=>a[k]===b[k]);
function measure(row){
  const [id,path,version,size,pin,executable]=row;
  const st=lstatSync(path,{bigint:true});
  if(realpathSync(path)!==path||!st.isFile()||st.nlink!==1n||st.size!==BigInt(size)||
    (st.mode&0o7022n)!==0n||Boolean(st.mode&0o111n)!==executable)throw Error('Toolchain file type, path or mode mismatch');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!a.isFile()||!same(a,st))throw Error('Toolchain file changed');
    const hash=createHash('sha256'),buf=Buffer.alloc(65536);let used=0;
    while(used<size){
      const n=readSync(fd,buf,0,Math.min(buf.length,size-used),null);
      if(!n)throw Error('Toolchain file truncated');hash.update(buf.subarray(0,n));used+=n;
    }
    if(readSync(fd,buf,0,1,null)||!same(a,fstatSync(fd,{bigint:true}))||!same(a,lstatSync(path,{bigint:true})))
      throw Error('Toolchain file changed');
    if(hash.digest('hex')!==pin)throw Error('Toolchain file digest mismatch');
    return [id,path,version,size,pin,Number(a.mode&0o777n),String(a.dev),String(a.ino),String(a.ctimeNs)];
  }finally{closeSync(fd);}
}
export function measureBuildToolchain(entries){
  if(process.platform!=='linux'||!['x64','arm64'].includes(process.arch))throw Error('Unsupported toolchain inspection host');
  const rows=capture(entries),a=rows.map(measure),b=rows.map(measure);
  if(JSON.stringify(a)!==JSON.stringify(b))throw Error('Toolchain changed between measurements');
  if(new Set(a.map(r=>r[6]+':'+r[7])).size!==a.length)throw Error('Toolchain file identity reused');
  // Local inode metadata checks continuity but is not part of portable content identity.
  const encoded=JSON.stringify([1,process.platform,process.arch,a.map(r=>r.slice(0,6))]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-MEASURED-TOOLCHAIN-V1\0'+encoded),
    toolCount:a.length,totalBytes:a.reduce((n,r)=>n+r[3],0),platform:process.platform,arch:process.arch,
    measurement:'TWO_PINNED_FILE_CAPTURES_MATCH',coverage:'SUPPLIED_TOOL_FILES_ONLY',
    versionIdentity:'EXTERNALLY_DECLARED',transitiveToolDependencies:'UNVERIFIED',loadedToolIdentity:'UNVERIFIED',
    execution:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyMeasuredBuildToolchain(entries,expectedPin){
  hex(expectedPin);const report=measureBuildToolchain(entries);
  if(report.digest!==expectedPin)throw Error('Toolchain commitment mismatch');return report;
}
export function reviewBuildWithMeasuredToolchain(entries,expectedPin,buildInputs){
  const rows=capture(entries),args=tuple(buildInputs,12);
  hex(expectedPin);
  if(args.some(v=>typeof v!=='string')||args[9]!==expectedPin)throw Error('Build toolchain binding mismatch');
  const before=verifyMeasuredBuildToolchain(rows,expectedPin);
  const build=reviewReproducibleApplicationBuild(...args);
  const after=verifyMeasuredBuildToolchain(rows,expectedPin);
  if(before.encoded!==after.encoded||build.toolchainDigest!==expectedPin)throw Error('Build toolchain evidence changed');
  const encoded=JSON.stringify([1,build.digest,expectedPin,build.commit]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-MEASURED-BUILD-REVIEW-V1\0'+encoded),commit:build.commit,
    buildReportDigest:build.digest,toolchainDigest:expectedPin,toolchainMeasurement:before.measurement,
    buildExecution:'NOT_PERFORMED',actualBuildToolUsage:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
