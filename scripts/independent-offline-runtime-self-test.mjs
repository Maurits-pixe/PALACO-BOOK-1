// Phase 306: local known-answer tests for the executing Node crypto provider.
// No network, application activation or claim of measured runtime identity.
import {createHash,createPrivateKey,createPublicKey,sign,verify,timingSafeEqual} from 'node:crypto';
import {simulateOfflineInstallation} from './offline-installation-simulation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const SEED='9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const PUB='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const SIG='e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
function requireCheck(ok,label){if(!ok)throw Error('Runtime self-test failed: '+label);return label;}
export function runOfflineRuntimeSelfTest(){
  const major=Number(process.versions.node.split('.')[0]);
  if(!Number.isSafeInteger(major)||major<22||!['linux','win32','darwin'].includes(process.platform)||
    !['x64','arm64'].includes(process.arch))throw Error('Unsupported self-test runtime');
  const checks=[];
  checks.push(requireCheck(sha('')==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','SHA256_EMPTY'));
  checks.push(requireCheck(sha('abc')==='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad','SHA256_ABC'));
  const empty=Buffer.alloc(0),expected=Buffer.from(SIG,'hex');
  // RFC 8032 test vector 1, public test key only; never use for operational signing.
  const key=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+SEED,'hex'),format:'der',type:'pkcs8'});
  const pub=createPublicKey({key:Buffer.from('302a300506032b6570032100'+PUB,'hex'),format:'der',type:'spki'});
  checks.push(requireCheck(createPublicKey(key).export({format:'der',type:'spki'}).equals(pub.export({format:'der',type:'spki'})),'ED25519_PUBLIC_KEY'));
  checks.push(requireCheck(timingSafeEqual(sign(null,empty,key),expected),'ED25519_SIGN_VECTOR'));
  checks.push(requireCheck(verify(null,empty,pub,expected),'ED25519_VERIFY_VECTOR'));
  checks.push(requireCheck(!verify(null,Buffer.from([1]),pub,expected),'ED25519_CHANGED_MESSAGE'));
  const corrupt=Buffer.from(expected);corrupt[0]^=1;
  checks.push(requireCheck(!verify(null,empty,pub,corrupt),'ED25519_CHANGED_SIGNATURE'));
  const binary=Buffer.from([0,255,128,13,10]);
  checks.push(requireCheck(Buffer.from(binary.toString('base64'),'base64').equals(binary),'BINARY_ROUNDTRIP'));
  const encoded=JSON.stringify([1,process.versions.node,process.versions.openssl,process.platform,process.arch,checks]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-RUNTIME-SELFTEST-V1\0'+encoded),
    checks:Object.freeze(checks),node:process.versions.node,openssl:process.versions.openssl,platform:process.platform,arch:process.arch,
    status:'KNOWN_ANSWER_TESTS_PASSED',runtimeIdentity:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    applicationExecution:'NOT_PERFORMED',networkIsolation:'NOT_ENFORCED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Replays actual archive verification, not a caller-provided report.
export function verifyOfflineRuntimeSelfTest(expectedPin){
  if(typeof expectedPin!=='string'||!/^[0-9a-f]{64}$/.test(expectedPin))throw Error('Invalid self-test pin');
  const report=runOfflineRuntimeSelfTest();
  if(report.digest!==expectedPin)throw Error('Runtime self-test commitment mismatch');return report;
}
export function reviewOfflineRuntimeAndArchive(expectedSelfTestPin,...archiveInputs){
  const before=verifyOfflineRuntimeSelfTest(expectedSelfTestPin);
  const archive=simulateOfflineInstallation(...archiveInputs);
  const after=verifyOfflineRuntimeSelfTest(expectedSelfTestPin);
  if(before.encoded!==after.encoded)throw Error('Runtime self-test changed');
  const encoded=JSON.stringify([1,before.digest,archive.digest,'REVIEW_ONLY','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-RUNTIME-ARCHIVE-REVIEW-V1\0'+encoded),
    runtimeSelfTestDigest:before.digest,installationSimulationDigest:archive.digest,archiveDigest:archive.archiveDigest,
    status:'REVIEW_ONLY',runtimeIdentity:'UNVERIFIED',dependencyClosure:'UNVERIFIED',
    applicationExecution:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
