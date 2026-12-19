import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,mkdirSync,symlinkSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {captureNativeAttestationFile} from '../scripts/provider-native-ci-attestation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 301 bounded native attestation capture rejects unsafe files and incorrect pins',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-native-capture-'));
  try{
    const path=join(root,'artifact'),bytes=Buffer.from([0,255,13,10]),pin=sha(bytes);
    writeFileSync(path,bytes);
    assert.deepEqual(captureNativeAttestationFile(path,pin,4),bytes);
    assert.throws(()=>captureNativeAttestationFile(path,pin,3),/Invalid native attestation file/);
    assert.throws(()=>captureNativeAttestationFile(path,'0'.repeat(64),4),/digest mismatch/);
    assert.throws(()=>captureNativeAttestationFile(path,pin,0),/Invalid native attestation limit/);
    assert.throws(()=>captureNativeAttestationFile(path,pin,128*1024*1024+1),/Invalid native attestation limit/);
    assert.throws(()=>captureNativeAttestationFile('relative',pin,4),/Invalid native attestation path/);
    assert.throws(()=>captureNativeAttestationFile(path+'\0',pin,4),/Invalid native attestation path/);
    const link=join(root,'link');symlinkSync(path,link);
    assert.throws(()=>captureNativeAttestationFile(link,pin,4),/Invalid native attestation file/);
    const dir=join(root,'dir');mkdirSync(dir);
    assert.throws(()=>captureNativeAttestationFile(dir,pin,4096),/Invalid native attestation file/);
    writeFileSync(path,Buffer.alloc(0));
    assert.throws(()=>captureNativeAttestationFile(path,sha(''),4),/Invalid native attestation file/);
    writeFileSync(path,Buffer.alloc(5));
    assert.throws(()=>captureNativeAttestationFile(path,pin,4),/Invalid native attestation file/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
