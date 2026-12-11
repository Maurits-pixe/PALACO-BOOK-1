// Phase 316: compare two independently supplied application build output trees.
// No build execution. Matching output is not proof of derivation or builder independence.
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,readdirSync,openSync,closeSync,readSync,fstatSync,constants} from 'node:fs';
import {join,isAbsolute,sep} from 'node:path';
import {verifyApplicationSourceInventory} from './application-source-inventory.mjs';
import {verifyOfflineDependencyPackages} from './offline-dependency-package-verification.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX=128*1024*1024,TOTAL=512*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('Invalid build pin');return v;}
function rootOf(path){
  if(process.platform!=='linux'||typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0'))
    throw Error('Invalid build output root');
  const st=lstatSync(path,{bigint:true});
  if(!st.isDirectory())throw Error('Invalid build output directory');
  return realpathSync(path);
}
const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
const same=(a,b)=>fields.every(k=>a[k]===b[k]);
function capture(path,st){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!a.isFile()||!same(a,st))throw Error('Build output changed');
    const size=Number(a.size),hash=createHash('sha256'),buf=Buffer.alloc(65536);let used=0;
    while(used<size){
      const n=readSync(fd,buf,0,Math.min(buf.length,size-used),null);
      if(!n)throw Error('Build output truncated');hash.update(buf.subarray(0,n));used+=n;
    }
    if(readSync(fd,buf,0,1,null)||!same(a,fstatSync(fd,{bigint:true}))||!same(a,lstatSync(path,{bigint:true})))
      throw Error('Build output changed');
    return hash.digest('hex');
  }finally{closeSync(fd);}
}
function snapshot(root){
  const rows=[],seen=new Set();let nodes=0,total=0;
  function walk(dir,prefix,depth){
    if(depth>32)throw Error('Build output depth limit');
    const before=lstatSync(dir,{bigint:true});
    if(!before.isDirectory())throw Error('Invalid build output directory');
    for(const entry of readdirSync(dir).sort()){
      if(++nodes>20000)throw Error('Build output node limit');
      if(!/^[A-Za-z0-9_.-]{1,120}$/.test(entry)||entry==='.'||entry==='..'||entry.toLowerCase()==='.git'||entry.endsWith('.')||
        /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(entry))throw Error('Invalid build output path');
      const path=prefix+entry,fold=path.toLowerCase(),full=join(dir,entry);
      if(path.length>512||seen.has(fold))throw Error('Build output path collision or limit');
      seen.add(fold);const st=lstatSync(full,{bigint:true});
      if(st.isDirectory()){rows.push([path,'DIRECTORY']);walk(full,path+'/',depth+1);continue;}
      if(!st.isFile()||st.nlink!==1n||st.size>BigInt(MAX))throw Error('Invalid build output file type or size');
      if((total+=Number(st.size))>TOTAL)throw Error('Build output byte budget');
      rows.push([path,'FILE',Number(st.mode&0o111n),Number(st.size),capture(full,st)]);
    }
    if(!same(before,lstatSync(dir,{bigint:true})))throw Error('Build output directory changed');
  }
  walk(root,'',0);
  if(!rows.some(r=>r[1]==='FILE'))throw Error('Empty build output');
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  return {rows,total};
}
// Build environment pins are external commitments, not measured environments.
export function compareApplicationBuildOutputs(first,second,commit,sourcePin,packageReportPin,toolchainPin){
  for(const p of [sourcePin,packageReportPin,toolchainPin])hex(p);
  if(typeof commit!=='string'||!/^[a-f0-9]{40}$/.test(commit))throw Error('Invalid build commit');
  const a=rootOf(first),b=rootOf(second),sa=lstatSync(a,{bigint:true}),sb=lstatSync(b,{bigint:true});
  if(a===b||a.startsWith(b+sep)||b.startsWith(a+sep)||(sa.dev===sb.dev&&sa.ino===sb.ino))
    throw Error('Build output roots overlap');
  const x=snapshot(a),y=snapshot(b),x2=snapshot(a),y2=snapshot(b);
  if(JSON.stringify(x)!==JSON.stringify(x2)||JSON.stringify(y)!==JSON.stringify(y2)||
    !same(sa,lstatSync(a,{bigint:true}))||!same(sb,lstatSync(b,{bigint:true})))throw Error('Build output changed between passes');
  if(JSON.stringify(x)!==JSON.stringify(y))throw Error('Build output reproducibility mismatch');
  const encoded=JSON.stringify([1,commit,sourcePin,packageReportPin,toolchainPin,x.rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-APPLICATION-BUILD-COMPARISON-V1\0'+encoded),
    commit,sourceDigest:sourcePin,packageReportDigest:packageReportPin,toolchainDigest:toolchainPin,
    fileCount:x.rows.filter(r=>r[1]==='FILE').length,totalBytes:x.total,
    reproducibility:'TWO_SUPPLIED_OUTPUT_TREES_MATCH',sourceDerivation:'UNVERIFIED',
    independentBuilders:'UNVERIFIED',toolchainMeasurement:'UNVERIFIED',buildExecution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function reviewReproducibleApplicationBuild(gitRoot,commit,sourcePin,packagePin,lockPin,dependencyPin,cache,first,second,toolchainPin,expectedPackageReport,expectedBuildReport){
  hex(expectedPackageReport);hex(expectedBuildReport);hex(toolchainPin);
  const a=rootOf(first),b=rootOf(second),repo=realpathSync(gitRoot),packages=realpathSync(cache);
  const overlap=(x,y)=>x===y||x.startsWith(y+sep)||y.startsWith(x+sep);
  if([a,b].some(x=>[repo,packages].some(y=>overlap(x,y))))throw Error('Build output overlaps input root');
  verifyApplicationSourceInventory(repo,commit,sourcePin);
  const p=verifyOfflineDependencyPackages(repo,commit,packagePin,lockPin,dependencyPin,packages);
  if(p.digest!==expectedPackageReport)throw Error('Build package report mismatch');
  const result=compareApplicationBuildOutputs(a,b,commit,sourcePin,p.digest,toolchainPin);
  if(result.digest!==expectedBuildReport)throw Error('Build report commitment mismatch');
  verifyApplicationSourceInventory(repo,commit,sourcePin);
  if(verifyOfflineDependencyPackages(repo,commit,packagePin,lockPin,dependencyPin,packages).digest!==p.digest)
    throw Error('Build package evidence changed');
  return result;
}
