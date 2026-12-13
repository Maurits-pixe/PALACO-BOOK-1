import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {mkdtempSync,mkdirSync,readFileSync,readdirSync,lstatSync,chmodSync,rmSync,symlinkSync} from 'node:fs';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {inspectVerifiedPackageArchive,captureVerifiedPackagePayloads} from '../scripts/verified-package-archive-contents.mjs';
import {stageVerifiedPackageArchive} from '../scripts/offline-package-extraction-safety.mjs';
function entry(name,body='',type='0',mode=0o644){
  const data=Buffer.from(body),h=Buffer.alloc(512);
  h.write(name,0,100,'ascii');
  function oct(n,offset,len){h.write(n.toString(8).padStart(len-1,'0')+'\0',offset,len,'ascii');}
  oct(mode,100,8);oct(0,108,8);oct(0,116,8);oct(data.length,124,12);oct(0,136,12);
  h.fill(32,148,156);h.write(type,156,1);h.write('ustar\0',257,6);h.write('00',263,2);
  h.write(h.reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148,8);
  return Buffer.concat([h,data,Buffer.alloc((512-data.length%512)%512)]);
}
const manifest=entry('package/package.json',JSON.stringify({name:'fixture',version:'1.0.0',scripts:{install:'exit 1'}}));
const archive=(...rows)=>gzipSync(Buffer.concat([manifest,...rows,Buffer.alloc(1024)]));
const sha512=b=>createHash('sha512').update(b).digest('hex');
test('phase 323 verified payload capture and private staging never execute package scripts',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-test-'));
  try{
    const bytes=archive(entry('package/lib/run.js','export {};','0',0o755),entry('package/empty/','','5',0o755),entry('package/zero',''));
    const pin=sha512(bytes),r=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
    const capture=captureVerifiedPackagePayloads(bytes,pin,'fixture','1.0.0');
    assert.equal(capture.report.digest,r.digest);assert.equal(capture.payloads.length,3);
    const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',r.digest,parent);
    const a=stage(),b=stage();
    assert.notEqual(a.directory,b.directory);assert.equal(a.digest,b.digest);
    assert.equal(a.fileCount,3);assert.equal(a.objectCount,6);
    assert.equal(readFileSync(join(a.directory,'package/lib/run.js'),'utf8'),'export {};');
    assert.equal(lstatSync(join(a.directory,'package/lib/run.js')).mode&0o777,0o600);
    assert.equal(lstatSync(join(a.directory,'package/empty')).mode&0o777,0o700);
    assert.equal(readFileSync(join(a.directory,'package/zero')).length,0);
    assert.equal(a.execution,'NOT_PERFORMED');assert.equal(a.authorization,'DENY');
    const count=readdirSync(parent).length;
    assert.throws(()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0','0'.repeat(64),parent),/contents commitment mismatch/);
    const bad=archive(entry('package/../escape','x'));
    assert.throws(()=>stageVerifiedPackageArchive(bad,sha512(bad),'fixture','1.0.0',r.digest,parent),/Invalid package archive path/);
    assert.equal(readdirSync(parent).length,count);
    const shared=join(parent,'shared');mkdirSync(shared);chmodSync(shared,0o777);
    assert.throws(()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',r.digest,shared),/privately controlled/);
    const alias=join(parent,'alias');symlinkSync(a.directory,alias);
    assert.throws(()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',r.digest,alias),/privately controlled/);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 344 staged package identities persist across both content passes',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-continuity-'));
  const bytes=archive(entry('package/lib/run.js','export {};')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realMkdtemp=fs.mkdtempSync,realOpenDir=fs.opendirSync;
  try{
    const original=stage();
    function mutateAtSecondPass(mutate){
      let root,visits=0;
      fs.mkdtempSync=function(prefix,...options){
        const directory=realMkdtemp(prefix,...options);
        if(prefix===join(parent,'palaco-package-review-'))root=directory;
        return directory;
      };
      fs.opendirSync=function(path,...options){
        if(path===root&&++visits===2)mutate(join(root,'package/lib/run.js'));
        return realOpenDir(path,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(stage,/Staged package identity changed between passes/);
        assert.equal(visits,2);
        assert.equal(readFileSync(join(root,'package/lib/run.js'),'utf8'),'export {};');
      }finally{
        fs.mkdtempSync=realMkdtemp;fs.opendirSync=realOpenDir;syncBuiltinESMExports();
      }
    }
    mutateAtSecondPass(file=>{
      const before=lstatSync(file),old=file+'.original';
      fs.renameSync(file,old);fs.writeFileSync(file,readFileSync(old),{mode:0o600});rmSync(old);
      assert.notEqual(lstatSync(file).ino,before.ino);
    });
    mutateAtSecondPass(file=>{
      const before=lstatSync(file);
      fs.utimesSync(file,before.atime,new Date(before.mtimeMs-10000));
      assert.notEqual(lstatSync(file).mtimeMs,before.mtimeMs);
    });
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 345 final identity reconciliation detects late changes to already-read files',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-final-'));
  const bytes=archive(entry('package/a','first'),entry('package/z','last')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realOpen=fs.openSync,realMkdtemp=fs.mkdtempSync,realOpenDir=fs.opendirSync;
  try{
    const original=stage();
    let root,lastReads=0,firstReads=0,mutated=false;
    fs.mkdtempSync=function(prefix,...options){
      const directory=realMkdtemp(prefix,...options);
      if(prefix===join(parent,'palaco-package-review-'))root=directory;
      return directory;
    };
    fs.opendirSync=function(path,...options){
      const handle=realOpenDir(path,...options);
      if(!root||path!==join(root,'package'))return handle;
      // Order only the small controlled test fixture, not production enumeration.
      const entries=[];
      for(let entry;(entry=handle.readSync())!==null;)entries.push(entry);
      entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
      let index=0;
      return {readSync:()=>entries[index++]??null,closeSync:()=>handle.closeSync()};
    };
    fs.openSync=function(path,flags,...options){
      if(root&&typeof flags==='number'&&(flags&fs.constants.O_NOFOLLOW)!==0&&
        (flags&(fs.constants.O_WRONLY|fs.constants.O_RDWR))===fs.constants.O_RDONLY){
        if(path===join(root,'package/a'))firstReads++;
        if(path===join(root,'package/z')&&++lastReads===2){
          assert.equal(firstReads,2);
          const earlier=join(root,'package/a'),before=lstatSync(earlier);
          fs.utimesSync(earlier,before.atime,new Date(before.mtimeMs-10000));
          mutated=true;
        }
      }
      return realOpen(path,flags,...options);
    };
    syncBuiltinESMExports();
    try{
      assert.throws(stage,/Staged package identity changed after verification/);
      assert.equal(mutated,true);
      assert.equal(lastReads,2);
      assert.equal(readFileSync(join(root,'package/a'),'utf8'),'first');
    }finally{
      fs.openSync=realOpen;fs.mkdtempSync=realMkdtemp;fs.opendirSync=realOpenDir;
      syncBuiltinESMExports();
    }
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 346 staged tree directory enumeration is bounded and closes handles on failure',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-enumeration-'));
  const bytes=archive(entry('package/a','first')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realOpenDir=fs.opendirSync;
  try{
    const original=stage();
    function observe(kind){
      let opens=0,closes=0,reads=0,root;
      fs.opendirSync=function(path,options){
        assert.equal(options.bufferSize,32);
        const handle=realOpenDir(path,options);opens++;
        if(!root)root=path;
        let first;
        return {
          readSync(){
            reads++;
            if(path===root){
              if(kind==='failure')throw Error('fixture enumeration failure');
              if(kind==='extra')return {name:'unexpected'};
              if(kind==='duplicate')return first??(first=handle.readSync());
            }
            return handle.readSync();
          },
          closeSync(){closes++;handle.closeSync();}
        };
      };
      syncBuiltinESMExports();
      try{
        if(kind==='stable')assert.equal(stage().digest,original.digest);
        else assert.throws(stage,kind==='failure'?/fixture enumeration failure/:/Unexpected staged package entry/);
        assert.equal(opens,closes);
        return {opens,reads};
      }finally{fs.opendirSync=realOpenDir;syncBuiltinESMExports();}
    }
    assert.deepEqual(observe('extra'),{opens:1,reads:1});
    assert.deepEqual(observe('failure'),{opens:1,reads:1});
    const duplicate=observe('duplicate');
    assert.equal(duplicate.opens,2);
    assert.ok(duplicate.reads<=5);
    assert.equal(observe('stable').opens,4);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 347 written package identities bind the first content verification',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-created-'));
  const bytes=archive(entry('package/lib/run.js','export {};')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realMkdtemp=fs.mkdtempSync,realOpenDir=fs.opendirSync;
  try{
    const original=stage();
    function mutateBeforeFirstPass(mutate){
      let root,visits=0;
      fs.mkdtempSync=function(prefix,...options){
        const directory=realMkdtemp(prefix,...options);
        if(prefix===join(parent,'palaco-package-review-'))root=directory;
        return directory;
      };
      fs.opendirSync=function(path,...options){
        if(path===root&&++visits===1)mutate(root);
        return realOpenDir(path,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(stage,/Staged package creation identity changed/);
        assert.equal(visits,1);
        assert.equal(readFileSync(join(root,'package/lib/run.js'),'utf8'),'export {};');
      }finally{
        fs.mkdtempSync=realMkdtemp;fs.opendirSync=realOpenDir;syncBuiltinESMExports();
      }
    }
    mutateBeforeFirstPass(root=>{
      const file=join(root,'package/lib/run.js'),old=file+'.original';
      const identity=lstatSync(file);
      fs.renameSync(file,old);fs.writeFileSync(file,readFileSync(old),{mode:0o600});rmSync(old);
      assert.notEqual(lstatSync(file).ino,identity.ino);
    });
    mutateBeforeFirstPass(root=>{
      const file=join(root,'package/lib/run.js'),identity=lstatSync(file);
      fs.utimesSync(file,identity.atime,new Date(identity.mtimeMs-10000));
    });
    mutateBeforeFirstPass(root=>{
      const dir=join(root,'package/lib'),old=dir+'.original',identity=lstatSync(dir);
      fs.renameSync(dir,old);mkdirSync(dir,{mode:0o700});
      fs.renameSync(join(old,'run.js'),join(dir,'run.js'));rmSync(old,{recursive:true});
      assert.notEqual(lstatSync(dir).ino,identity.ino);
    });
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 348 exclusive empty file identity is checked before payload writes',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-prewrite-'));
  const bytes=archive(entry('package/a','payload')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realOpen=fs.openSync,realChmod=fs.fchmodSync,realWrite=fs.writeFileSync;
  try{
    const original=stage();
    function mutate(kind,diagnostic){
      let file,descriptor,alias,writes=0;
      fs.openSync=function(path,flags,...options){
        const fd=realOpen(path,flags,...options);
        if(typeof path==='string'&&path.endsWith('/package/a')&&typeof flags==='number'&&
          (flags&fs.constants.O_EXCL)!==0){
          file=path;descriptor=fd;alias=file+'.original';
          if(kind==='replace'){
            fs.renameSync(file,alias);
            const replacement=realOpen(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600);
            fs.closeSync(replacement);
          }
          if(kind==='hardlink')fs.linkSync(file,alias);
          if(kind==='nonempty')realWrite(fd,'unexpected');
        }
        return fd;
      };
      fs.fchmodSync=function(fd,mode){
        realChmod(fd,mode);
        if(fd===descriptor&&kind==='after-chmod'){
          fs.renameSync(file,alias);
          const replacement=realOpen(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600);
          fs.closeSync(replacement);
        }
      };
      fs.writeFileSync=function(target,...options){
        if(target===descriptor)writes++;
        return realWrite(target,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(stage,diagnostic);
        assert.ok(file);assert.equal(writes,0);
        assert.equal(lstatSync(file).size,kind==='nonempty'?10:0);
        if(kind!=='nonempty')assert.equal(lstatSync(alias).size,0);
      }finally{
        fs.openSync=realOpen;fs.fchmodSync=realChmod;fs.writeFileSync=realWrite;
        syncBuiltinESMExports();
      }
    }
    mutate('replace',/Unsafe newly opened package file/);
    mutate('hardlink',/Unsafe newly opened package file/);
    mutate('nonempty',/Unsafe newly opened package file/);
    mutate('after-chmod',/Newly opened package file changed before write/);
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 349 original staging ancestors bind payload writes',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-ancestors-'));
  const bytes=archive(entry('package/a','payload')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=(dir=parent)=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,dir);
  const realOpen=fs.openSync,realWrite=fs.writeFileSync;
  try{
    const original=stage();
    for(const dir of [parent+'/',parent+'/.'])
      assert.throws(()=>stage(dir),/Noncanonical package staging parent/);
    function mutate(kind){
      let file,descriptor,writes=0,changed=false;
      fs.openSync=function(path,flags,...options){
        if(typeof path==='string'&&path.endsWith('/package/a')&&typeof flags==='number'&&
          (flags&fs.constants.O_EXCL)!==0){
          file=path;
          const pkg=path.slice(0,-2),root=pkg.slice(0,-8);
          if(kind==='mode')chmodSync(pkg,0o750);
          if(kind==='package'){
            fs.renameSync(pkg,pkg+'.original');mkdirSync(pkg,{mode:0o700});
          }
          if(kind==='root'){
            fs.renameSync(root,root+'.original');mkdirSync(root,{mode:0o700});mkdirSync(pkg,{mode:0o700});
          }
          changed=true;
          descriptor=realOpen(path,flags,...options);return descriptor;
        }
        return realOpen(path,flags,...options);
      };
      fs.writeFileSync=function(target,...options){
        if(target===descriptor)writes++;
        return realWrite(target,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(stage,/Package staging write ancestor changed/);
        assert.equal(changed,true);assert.equal(writes,0);assert.equal(lstatSync(file).size,0);
      }finally{fs.openSync=realOpen;fs.writeFileSync=realWrite;syncBuiltinESMExports();}
    }
    for(const kind of ['mode','package','root'])mutate(kind);
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});

test('phase 351 directory synchronization binds original directory descriptors',{skip:process.platform!=='linux'},()=>{
  const parent=mkdtempSync(join(tmpdir(),'palaco-stage-sync-'));
  const bytes=archive(entry('package/a','payload')),pin=sha512(bytes);
  const report=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
  const stage=()=>stageVerifiedPackageArchive(bytes,pin,'fixture','1.0.0',report.digest,parent);
  const realOpen=fs.openSync,realSync=fs.fsyncSync,realClose=fs.closeSync;
  try{
    const original=stage();
    function mutate(kind,diagnostic,expectedSyncs){
      let dir,descriptor,syncs=0,closes=0;
      fs.openSync=function(path,flags,...options){
        if(typeof path==='string'&&path.endsWith('/package')&&typeof flags==='number'&&
          (flags&fs.constants.O_DIRECTORY)!==0){
          dir=path;
          if(kind==='replace'){
            fs.renameSync(dir,dir+'.original');mkdirSync(dir,{mode:0o700});
          }
          descriptor=realOpen(path,flags,...options);return descriptor;
        }
        return realOpen(path,flags,...options);
      };
      fs.fsyncSync=function(fd){
        if(fd===descriptor){
          syncs++;
          realSync(fd);
          if(kind==='mode')chmodSync(dir,0o750);
          return;
        }
        return realSync(fd);
      };
      fs.closeSync=function(fd){
        if(fd===descriptor)closes++;
        return realClose(fd);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(stage,diagnostic);
        assert.ok(dir);assert.equal(syncs,expectedSyncs);assert.equal(closes,1);
      }finally{
        fs.openSync=realOpen;fs.fsyncSync=realSync;fs.closeSync=realClose;
        syncBuiltinESMExports();
      }
    }
    mutate('replace',/Package directory descriptor changed before synchronization/,0);
    mutate('mode',/Package directory changed during synchronization/,1);
    assert.equal(stage().digest,original.digest);
  }finally{rmSync(parent,{recursive:true,force:true});}
});
