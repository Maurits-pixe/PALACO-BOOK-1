// Phase 315: static native binary identity checks. Linux inspection host only.
// Headers are not proof of loadability, ABI compatibility or safe machine code.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {lstatSync,openSync,closeSync,fstatSync,readSync,constants} from 'node:fs';
import {isAbsolute} from 'node:path';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX=128*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('Invalid native library pin');return v;}
function header(b,platform,arch){
  if(platform==='linux'){
    if(b.length<64||!b.subarray(0,4).equals(Buffer.from([127,69,76,70]))||b[4]!==2||b[5]!==1||b[6]!==1||
      b.readUInt16LE(16)!==3||b.readUInt32LE(20)!==1||b.readUInt16LE(52)!==64||
      b.readUInt16LE(18)!==(arch==='x64'?62:183))throw Error('Native ELF header mismatch');
    return 'ELF64_SHARED_OBJECT';
  }
  if(platform==='win32'){
    if(b.length<64||b.readUInt16LE(0)!==0x5a4d)throw Error('Native PE header mismatch');
    const p=b.readUInt32LE(60);
    if(p<64||p>65536||p+26>b.length||b.readUInt32LE(p)!==0x4550||
      b.readUInt16LE(p+4)!==(arch==='x64'?0x8664:0xaa64)||!(b.readUInt16LE(p+22)&0x2000)||
      b.readUInt16LE(p+20)<112||p+24+b.readUInt16LE(p+20)>b.length||b.readUInt16LE(p+24)!==0x20b)
      throw Error('Native PE header mismatch');
    return 'PE32_PLUS_DLL';
  }
  if(b.length<32||b.readUInt32LE(0)!==0xfeedfacf||b.readUInt32LE(4)!==(arch==='x64'?0x01000007:0x0100000c)||
    ![6,8].includes(b.readUInt32LE(12))||b.readUInt32LE(20)>b.length-32)
    throw Error('Native Mach-O header mismatch');
  return 'MACHO64_DYLIB_OR_BUNDLE';
}
function capture(path,size,pin,platform,arch){
  const st=lstatSync(path,{bigint:true});
  if(!st.isFile()||st.nlink!==1n||st.size!==BigInt(size))throw Error('Native library file type or size mismatch');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true}),fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
    if(!a.isFile()||fields.some(k=>a[k]!==st[k]))throw Error('Native library changed');
    const buf=Buffer.alloc(size+1);let n=0;
    while(n<buf.length){const got=readSync(fd,buf,n,buf.length-n,null);if(!got)break;n+=got;}
    const b=fstatSync(fd,{bigint:true}),named=lstatSync(path,{bigint:true});
    if(n!==size||fields.some(k=>a[k]!==b[k]||a[k]!==named[k]))throw Error('Native library changed');
    const bytes=buf.subarray(0,n);
    if(sha(bytes)!==pin)throw Error('Native library digest mismatch');
    return header(bytes,platform,arch);
  }finally{closeSync(fd);}
}
// The caller must independently retain the binary pin, size, target and package report pin.
// The package pin is contextual only: derivation from that package is not established.
export function inspectNativeLibrary(path,size,pin,platform,arch,packageReportPin){
  hex(pin);hex(packageReportPin);
  if(process.platform!=='linux'||typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0'))
    throw Error('Invalid native library inspection host or path');
  if(!Number.isSafeInteger(size)||size<32||size>MAX||!['linux','win32','darwin'].includes(platform)||!['x64','arm64'].includes(arch))
    throw Error('Invalid native library target');
  const a=capture(path,size,pin,platform,arch),b=capture(path,size,pin,platform,arch);
  if(a!==b)throw Error('Native library header changed');
  const encoded=JSON.stringify([1,packageReportPin,platform,arch,size,pin,a]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-NATIVE-LIBRARY-V1\0'+encoded),
    packageReportDigest:packageReportPin,binaryDigest:pin,size,platform,arch,format:a,
    integrity:'PINNED_BYTES_AND_HEADER_MATCH',packageDerivation:'UNVERIFIED',abiCompatibility:'UNVERIFIED',
    loaderDependencies:'UNVERIFIED',loadedProcess:'UNVERIFIED',execution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyNativeLibraryInventory(packageReportPin,entries,expectedPin){
  hex(packageReportPin);hex(expectedPin);
  if(types.isProxy(entries)||!Array.isArray(entries)||entries.length<1||entries.length>64||Reflect.ownKeys(entries).length!==entries.length+1)
    throw Error('Invalid native inventory');
  const seen=new Set(),rows=[];let total=0;
  function own(o,k){const d=Object.getOwnPropertyDescriptor(o,k);if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid native inventory entry');return d.value;}
  for(let i=0;i<entries.length;i++){
    const row=own(entries,String(i));
    if(types.isProxy(row)||!Array.isArray(row)||row.length!==6||Reflect.ownKeys(row).length!==7)throw Error('Invalid native inventory row');
    const [id,path,size,pin,platform,arch]=Array.from({length:6},(_,j)=>own(row,String(j)));
    if(typeof id!=='string'||!/^[a-zA-Z0-9_.-]{1,120}$/.test(id)||seen.has(id))throw Error('Invalid native library identity');
    if(!Number.isSafeInteger(size)||size<32||size>MAX||(total+=size)>512*1024*1024)throw Error('Native inventory byte budget');
    seen.add(id);const report=inspectNativeLibrary(path,size,pin,platform,arch,packageReportPin);
    rows.push([id,report.digest]);
  }
  rows.sort((a,b)=>a[0]<b[0]?-1:1);
  const encoded=JSON.stringify([1,packageReportPin,rows]),digest=sha('PALACO-BOOK1-NATIVE-INVENTORY-V1\0'+encoded);
  if(digest!==expectedPin)throw Error('Native inventory commitment mismatch');
  return Object.freeze({encoded,digest,packageReportDigest:packageReportPin,count:rows.length,totalBytes:total,
    coverage:'EXACT_SUPPLIED_INVENTORY_ONLY',dependencyClosure:'UNVERIFIED',execution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
