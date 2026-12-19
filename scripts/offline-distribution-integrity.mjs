// Phase 289: offline distribution verification over a trusted, stable extracted directory.
// No extraction, installation, execution or release authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {realpathSync,lstatSync,readdirSync,openSync,fstatSync,readSync,closeSync,constants} from 'node:fs';
import {join} from 'node:path';
const DOMAIN='PALACO-BOOK1-OFFLINE-DISTRIBUTION-V1\n';
const MAX=64*1024*1024,MAXFILE=16*1024*1024;
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid distribution digest');return v;}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid distribution list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid distribution entry');
    return d.value;
  });
}
function pathCheck(v){
  if(typeof v!=='string'||v.length>240||!v.length)throw Error('Invalid distribution path');
  for(const p of v.split('/')){
    if(!/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}$/.test(p)||p.endsWith('.')||
      /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(p))throw Error('Invalid distribution path');
  }
  return v;
}
export function encodeDistributionManifest(version,platform,previous,signer,entries){
  if(!Number.isSafeInteger(version)||version<1||!['linux','win32','darwin','portable'].includes(platform))throw Error('Invalid distribution version or platform');
  hex(previous);hex(signer);
  const rows=list(entries,1024).map(v=>{
    const row=list(v,3);
    if(row.length!==3)throw Error('Invalid distribution row');
    const [path,size,digest]=row;
    if(!Number.isSafeInteger(size)||size<0||size>MAXFILE)throw Error('Invalid distribution size');
    return [pathCheck(path),size,hex(digest)];
  }).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  if(!rows.length||rows.reduce((n,r)=>n+r[1],0)>MAX)throw Error('Distribution budget exceeded');
  const seen=new Map();
  for(const [path] of rows){
    const parts=path.split('/');
    for(let i=1;i<=parts.length;i++){
      const prefix=parts.slice(0,i).join('/'),fold=prefix.toLowerCase(),kind=i===parts.length?'file':'dir';
      const prior=seen.get(fold);
      if(prior&&(prior[0]!==prefix||prior[1]!==kind||kind==='file'))throw Error('Distribution path collision');
      seen.set(fold,[prefix,kind]);
    }
  }
  return DOMAIN+JSON.stringify([1,version,platform,previous,signer,rows]);
}
function snapshot(root){
  const files=[],dirs=[],budget={bytes:0,nodes:0};
  function scan(dir,prefix,depth){
    if(depth>32)throw Error('Distribution depth limit');
    for(const entry of readdirSync(dir,{withFileTypes:true})){
      if(++budget.nodes>4096)throw Error('Distribution inventory limit');
      const path=pathCheck(prefix+entry.name),full=join(dir,entry.name),st=lstatSync(full,{bigint:true});
      if(st.isDirectory()){dirs.push(path);scan(full,path+'/',depth+1);continue;}
      if(!st.isFile()||st.nlink!==1n||st.size>BigInt(MAXFILE))throw Error('Invalid distribution file type or size');
      if(files.length>=1024)throw Error('Distribution file count limit');
      budget.bytes+=Number(st.size);if(budget.bytes>MAX)throw Error('Distribution budget exceeded');
      const fd=openSync(full,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
      try{
        const before=fstatSync(fd,{bigint:true});
        const fields=['dev','ino','size','mtimeNs','ctimeNs','nlink'];
        if(!before.isFile()||fields.some(k=>before[k]!==st[k]))throw Error('Distribution file changed');
        const buf=Buffer.alloc(Number(st.size)+1);let n=0;
        while(n<buf.length){const got=readSync(fd,buf,n,buf.length-n,null);if(!got)break;n+=got;}
        const after=fstatSync(fd,{bigint:true}),named=lstatSync(full,{bigint:true});
        if(n!==Number(st.size)||fields.some(k=>before[k]!==after[k]||before[k]!==named[k]))throw Error('Distribution file changed');
        files.push([path,n,sha(buf.subarray(0,n))]);
      }finally{closeSync(fd);}
    }
  }
  scan(root,'',0);
  return {files,dirs:dirs.sort()};
}
// The caller must independently retain the expected version, predecessor, signer and manifest digest.
// No latest-version or real-world signer independence is inferred from a valid signature.
export function verifyOfflineDistribution(directory,encoded,pin,version,platform,previous,signer,keyHex,signature){
  hex(pin);hex(keyHex,88);hex(signature,128);hex(signer);hex(previous);
  if(typeof encoded!=='string'||encoded.length>524288||!encoded.startsWith(DOMAIN)||sha(encoded)!==pin)
    throw Error('Distribution commitment mismatch');
  const parsed=list(JSON.parse(encoded.slice(DOMAIN.length)),6);
  if(parsed.length!==6||parsed[0]!==1||parsed[1]!==version||parsed[2]!==platform||parsed[3]!==previous||parsed[4]!==signer||
    encodeDistributionManifest(version,platform,previous,signer,parsed[5])!==encoded)throw Error('Distribution canonical binding mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==signer)
    throw Error('Untrusted distribution signer');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid distribution signature');
  if(platform!=='portable'&&platform!==process.platform)throw Error('Distribution platform mismatch');
  if(typeof directory!=='string'||!directory.length||directory.length>4096||directory.includes('\0'))throw Error('Invalid distribution root');
  const root=realpathSync(directory),before=lstatSync(root,{bigint:true});
  if(!before.isDirectory())throw Error('Invalid distribution root');
  const expectedDirs=new Set();
  for(const [path] of parsed[5]){
    const parts=path.split('/');
    for(let i=1;i<parts.length;i++)expectedDirs.add(parts.slice(0,i).join('/'));
  }
  for(let i=0;i<2;i++){
    const observed=snapshot(root);
    if(encodeDistributionManifest(version,platform,previous,signer,observed.files)!==encoded||
      JSON.stringify(observed.dirs)!==JSON.stringify([...expectedDirs].sort()))throw Error('Distribution inventory mismatch');
  }
  const after=lstatSync(root,{bigint:true});
  if(!after.isDirectory()||before.dev!==after.dev||before.ino!==after.ino||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)
    throw Error('Distribution root changed');
  return Object.freeze({digest:pin,version,platform,previous,signer,fileCount:parsed[5].length,
    integrity:'TWO_PASS_SIGNED_INVENTORY_MATCH',rollbackProtection:'EXACT_SUPPLIED_VERSION_AND_PIN',
    latestVersion:'UNVERIFIED',atomicity:'UNVERIFIED',platformCertification:'NOT_CERTIFIED',
    installation:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
