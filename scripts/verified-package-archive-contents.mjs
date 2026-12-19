// Phase 322: strict bounded USTAR content inspection. No extraction or code execution.
// Unsupported TAR extensions (including PAX and GNU long names) fail closed.
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {types} from 'node:util';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX_COMPRESSED=64*1024*1024,MAX_EXPANDED=128*1024*1024,MAX_FILE=32*1024*1024;
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[a-f0-9]+$/.test(v))throw Error('Invalid archive pin');return v;}
function field(b,start,length){
  const raw=b.subarray(start,start+length),end=raw.indexOf(0),part=end<0?raw:raw.subarray(0,end);
  if(end>=0&&raw.subarray(end).some(v=>v!==0))throw Error('Invalid TAR field padding');
  if(part.some(v=>v<32||v>126))throw Error('Invalid TAR text field');
  return part.toString('ascii');
}
function octal(b,start,length){
  const s=b.subarray(start,start+length).toString('latin1');
  if(!/^[ ]*[0-7]+[\x00 ]+$/.test(s))throw Error('Invalid TAR numeric field');
  const n=Number.parseInt(s.trim(),8);
  if(!Number.isSafeInteger(n)||n<0)throw Error('Invalid TAR numeric value');return n;
}
function zero(b){return !b.some(v=>v!==0);}
function checkedPath(path,kind,seen){
  if(kind==='DIRECTORY'&&path.endsWith('/'))path=path.slice(0,-1);
  if(path==='package'&&kind==='DIRECTORY')return path;
  if(path.length>512||!path.startsWith('package/'))throw Error('Invalid package archive path');
  const parts=path.split('/');
  if(parts.length>32)throw Error('Package archive path depth');
  for(let i=0;i<parts.length;i++){
    const s=parts[i];
    if(!/^[A-Za-z0-9_.@+-]{1,120}$/.test(s)||s==='.'||s==='..'||s.toLowerCase()==='.git'||s.endsWith('.')||
      /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(s))throw Error('Invalid package archive path');
    const prefix=parts.slice(0,i+1).join('/'),fold=prefix.toLowerCase(),type=i===parts.length-1?kind:'DIRECTORY',old=seen.get(fold);
    if(old&&(old.path!==prefix||old.type!==type||(i===parts.length-1&&old.explicit)))throw Error('Package archive path collision');
    if(!old)seen.set(fold,{path:prefix,type,explicit:i===parts.length-1});
    else if(i===parts.length-1)old.explicit=true;
  }
  return path;
}
function identity(b){
  if(b.length>1024*1024)throw Error('Package manifest size limit');
  const text=b.toString('utf8');
  if(!Buffer.from(text).equals(b))throw Error('Invalid package manifest UTF-8');
  const p=JSON.parse(text);
  if(!p||typeof p!=='object'||Array.isArray(p)||!Object.hasOwn(p,'name')||!Object.hasOwn(p,'version')||
    typeof p.name!=='string'||p.name.length>214||! /^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/.test(p.name)||
    typeof p.version!=='string'||p.version.length>128||!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(p.version))
    throw Error('Invalid package manifest identity');
  return [p.name,p.version];
}
function parseVerifiedPackageArchive(bytes,compressedPin,expectedName,expectedVersion,retainPayloads){
  hex(compressedPin,128);
  if(types.isProxy(bytes)||!Buffer.isBuffer(bytes)||bytes.length<3||bytes.length>MAX_COMPRESSED)throw Error('Invalid package archive bytes');
  const input=Buffer.from(bytes);
  if(createHash('sha512').update(input).digest('hex')!==compressedPin)throw Error('Package compressed integrity mismatch');
  const tar=gunzipSync(input,{maxOutputLength:MAX_EXPANDED});
  if(tar.length<1024||tar.length%512!==0)throw Error('Invalid TAR block length');
  const seen=new Map(),rows=[],payloads=[];let pos=0,ended=false,manifest=null,rootSeen=false;
  while(pos+512<=tar.length){
    const b=tar.subarray(pos,pos+512);pos+=512;
    if(zero(b)){
      if(pos+512>tar.length||!zero(tar.subarray(pos)))throw Error('Invalid TAR termination');
      ended=true;break;
    }
    if(rows.length>=20000)throw Error('Package archive entry limit');
    if(!b.subarray(257,263).equals(Buffer.from('ustar\0'))||b.subarray(263,265).toString('ascii')!=='00')
      throw Error('Unsupported TAR header format');
    let checksum=0;for(let i=0;i<512;i++)checksum+=i>=148&&i<156?32:b[i];
    if(octal(b,148,8)!==checksum)throw Error('TAR checksum mismatch');
    const type=b[156],kind=type===0||type===48?'FILE':type===53?'DIRECTORY':null;
    if(!kind||!zero(b.subarray(157,257)))throw Error('Unsupported TAR entry type');
    const name=field(b,0,100),prefix=field(b,345,155);
    const path=checkedPath(prefix?prefix+'/'+name:name,kind,seen);
    const mode=octal(b,100,8),size=octal(b,124,12);
    if(mode>0o777||size>MAX_FILE||(kind==='DIRECTORY'&&size!==0))throw Error('Invalid TAR mode or size');
    if(path==='package'){if(rootSeen)throw Error('Duplicate package root');rootSeen=true;}
    const padded=Math.ceil(size/512)*512;
    if(pos+padded>tar.length||!zero(tar.subarray(pos+size,pos+padded)))throw Error('Invalid TAR payload padding');
    const data=tar.subarray(pos,pos+size);pos+=padded;
    if(path==='package/package.json'){
      if(kind!=='FILE'||manifest!==null)throw Error('Invalid package manifest entry');manifest=identity(data);
    }
    rows.push([path,kind,mode,size,kind==='FILE'?sha(data):null]);
    if(retainPayloads&&kind==='FILE')payloads.push(Object.freeze({path,bytes:Buffer.from(data)}));
  }
  if(!ended||!manifest||manifest[0]!==expectedName||manifest[1]!==expectedVersion)throw Error('Package archive identity or termination mismatch');
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  const encoded=JSON.stringify([1,compressedPin,sha(tar),manifest,rows]);
  const report=Object.freeze({encoded,digest:sha('PALACO-BOOK1-PACKAGE-ARCHIVE-CONTENTS-V1\0'+encoded),
    compressedDigest:compressedPin,expandedDigest:sha(tar),name:manifest[0],version:manifest[1],
    entryCount:rows.length,expandedBytes:tar.length,integrity:'PINNED_GZIP_AND_STRICT_USTAR_MATCH',
    packageSemantics:'UNVERIFIED',extraction:'NOT_PERFORMED',execution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  return {report,payloads};
}
export function inspectVerifiedPackageArchive(bytes,compressedPin,expectedName,expectedVersion){
  return parseVerifiedPackageArchive(bytes,compressedPin,expectedName,expectedVersion,false).report;
}
// Payload copies are for synchronous staging only; consumers must recheck their digests.
export function captureVerifiedPackagePayloads(bytes,compressedPin,expectedName,expectedVersion){
  const result=parseVerifiedPackageArchive(bytes,compressedPin,expectedName,expectedVersion,true);
  return Object.freeze({report:result.report,payloads:Object.freeze(result.payloads)});
}
