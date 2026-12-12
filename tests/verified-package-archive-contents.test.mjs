import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {inspectVerifiedPackageArchive} from '../scripts/verified-package-archive-contents.mjs';
const sha512=b=>createHash('sha512').update(b).digest('hex');
function entry(name,body='',type='0',mode=0o644){
  const data=Buffer.from(body),h=Buffer.alloc(512);
  h.write(name,0,100,'ascii');
  function oct(n,offset,len){h.write(n.toString(8).padStart(len-1,'0')+'\0',offset,len,'ascii');}
  oct(mode,100,8);oct(0,108,8);oct(0,116,8);oct(data.length,124,12);oct(0,136,12);
  h.fill(32,148,156);h.write(type,156,1);h.write('ustar\0',257,6);h.write('00',263,2);
  const sum=h.reduce((a,b)=>a+b,0);h.write(sum.toString(8).padStart(6,'0')+'\0 ',148,8);
  return Buffer.concat([h,data,Buffer.alloc((512-data.length%512)%512)]);
}
const manifest=()=>entry('package/package.json',JSON.stringify({name:'fixture',version:'1.0.0'}));
const tar=(...rows)=>Buffer.concat([...rows,Buffer.alloc(1024)]);
const inspect=(raw,name='fixture',version='1.0.0')=>{const b=gzipSync(raw);return inspectVerifiedPackageArchive(b,sha512(b),name,version);};
test('phase 322 strict USTAR inventory and package identity',()=>{
  const raw=tar(manifest(),entry('package/lib/','', '5',0o755),entry('package/lib/index.js','export {};'));
  const r=inspect(raw);
  assert.equal(r.entryCount,3);assert.equal(r.name,'fixture');assert.equal(r.version,'1.0.0');
  assert.equal(r.extraction,'NOT_PERFORMED');assert.equal(r.authorization,'DENY');
  assert.equal(inspect(raw).digest,r.digest);
  assert.throws(()=>inspect(raw,'other'),/identity or termination mismatch/);
  assert.throws(()=>inspect(raw,'fixture','2.0.0'),/identity or termination mismatch/);
  const b=gzipSync(raw);assert.throws(()=>inspectVerifiedPackageArchive(b,'0'.repeat(128),'fixture','1.0.0'),/compressed integrity mismatch/);
  for(const name of ['../escape','package/../escape','/package/a','package/CON.txt','package/.git/config','package/a//b','package/a\\b'])
    assert.throws(()=>inspect(tar(manifest(),entry(name,'x'))),/Invalid package archive path/);
  for(const type of ['1','2','3','4','6','x','g','L','K','S'])
    assert.throws(()=>inspect(tar(manifest(),entry('package/extra','',type))),/Unsupported TAR entry type/);
  assert.throws(()=>inspect(tar(manifest(),entry('package/A','x'),entry('package/a','y'))),/path collision/);
  assert.throws(()=>inspect(tar(manifest(),manifest())),/path collision/);
  assert.throws(()=>inspect(tar(manifest(),entry('package/a','x'),entry('package/a/b','y'))),/path collision/);
  assert.throws(()=>inspect(tar(manifest(),entry('package/suid','x','0',0o4755))),/mode or size/);
  assert.throws(()=>inspect(tar(entry('package/index.js','x'))),/identity or termination mismatch/);
  const damaged=Buffer.from(raw);damaged[0]^=1;assert.throws(()=>inspect(damaged),/checksum mismatch/);
  assert.throws(()=>inspect(raw.subarray(0,raw.length-512)),/Invalid TAR termination/);
  const trailing=Buffer.from(raw);trailing[trailing.length-1]=1;assert.throws(()=>inspect(trailing),/Invalid TAR termination/);
});
