import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync,symlinkSync,linkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {inspectNativeLibrary,verifyNativeLibraryInventory} from '../scripts/native-library-integrity-verification.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 315 pinned native header identity and inventory without loading machine code',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-native-')),pkg='a'.repeat(64);
  try{
    // Deliberately synthetic header fixtures: not executable or loadable libraries.
    const elf=Buffer.alloc(64);Buffer.from([127,69,76,70,2,1,1]).copy(elf);
    elf.writeUInt16LE(3,16);elf.writeUInt16LE(62,18);elf.writeUInt32LE(1,20);elf.writeUInt16LE(64,52);
    const pe=Buffer.alloc(256);pe.writeUInt16LE(0x5a4d,0);pe.writeUInt32LE(64,60);
    pe.writeUInt32LE(0x4550,64);pe.writeUInt16LE(0xaa64,68);pe.writeUInt16LE(112,84);
    pe.writeUInt16LE(0x2000,86);pe.writeUInt16LE(0x20b,88);
    const mach=Buffer.alloc(32);mach.writeUInt32LE(0xfeedfacf,0);mach.writeUInt32LE(0x0100000c,4);mach.writeUInt32LE(8,12);
    const cases=[['elf',elf,'linux','x64','ELF64_SHARED_OBJECT'],['pe',pe,'win32','arm64','PE32_PLUS_DLL'],['mach',mach,'darwin','arm64','MACHO64_DYLIB_OR_BUNDLE']];
    const rows=[],digests=[];
    for(const [id,bytes,platform,arch,format] of cases){
      const path=join(root,id+'.node');writeFileSync(path,bytes);
      const args=[path,bytes.length,sha(bytes),platform,arch,pkg],report=inspectNativeLibrary(...args);
      assert.equal(report.format,format);assert.equal(report.execution,'NOT_PERFORMED');assert.equal(report.packageDerivation,'UNVERIFIED');
      assert.equal(report.digest,inspectNativeLibrary(...args).digest);
      assert.throws(()=>inspectNativeLibrary(path,bytes.length,sha(bytes),platform,arch==='x64'?'arm64':'x64',pkg),/header mismatch/);
      assert.throws(()=>inspectNativeLibrary(path,bytes.length,'0'.repeat(64),platform,arch,pkg),/digest mismatch/);
      assert.throws(()=>inspectNativeLibrary(path,bytes.length+1,sha(bytes),platform,arch,pkg),/file type or size mismatch/);
      rows.push([id,...args.slice(0,5)]);digests.push([id,report.digest]);
    }
    const pin=sha('PALACO-BOOK1-NATIVE-INVENTORY-V1\0'+JSON.stringify([1,pkg,digests.sort((a,b)=>a[0]<b[0]?-1:1)]));
    const report=verifyNativeLibraryInventory(pkg,rows,pin);
    assert.equal(report.count,3);assert.equal(report.authorization,'DENY');
    assert.equal(verifyNativeLibraryInventory(pkg,[...rows].reverse(),pin).digest,pin);
    assert.throws(()=>verifyNativeLibraryInventory(pkg,[rows[0],rows[0]],pin),/Invalid native library identity/);
    assert.throws(()=>verifyNativeLibraryInventory(pkg,rows,'0'.repeat(64)),/inventory commitment mismatch/);
    assert.throws(()=>verifyNativeLibraryInventory(pkg,new Proxy(rows,{}),pin),/Invalid native inventory/);
    const path=rows[0][1],copy=join(root,'copy.node');symlinkSync(path,copy);
    assert.throws(()=>inspectNativeLibrary(copy,elf.length,sha(elf),'linux','x64',pkg),/file type or size mismatch/);
    rmSync(copy);linkSync(path,copy);
    assert.throws(()=>inspectNativeLibrary(path,elf.length,sha(elf),'linux','x64',pkg),/file type or size mismatch/);
    rmSync(copy);const bad=Buffer.from(elf);bad[0]=0;writeFileSync(path,bad);
    assert.throws(()=>inspectNativeLibrary(path,bad.length,sha(bad),'linux','x64',pkg),/ELF header mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
