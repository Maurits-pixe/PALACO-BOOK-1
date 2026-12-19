// Phase 275: independently rerun the fixed crash test in a bounded subprocess.
// A trusted checkout and runtime are prerequisites; this is not a sandbox.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {verifySemanticCrashEvidence,encodeSemanticCrashReport} from './semantic-crash-evidence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const testFile=fileURLToPath(new URL('../tests/controlled-crash-fault-injection.test.mjs',import.meta.url));
const root=fileURLToPath(new URL('../',import.meta.url));
const marker='PHASE_263_CRASH_REPORT_BASE64 ';
const domain='PALACO-BOOK1-CRASH-REPORT-V1\n';
// Parser alone is not evidence of actual execution.
export function parseReproducedCrashReport(stdout){
  if(typeof stdout!=='string'||stdout.length>131072)throw Error('Crash reproduction output limit');
  const lines=stdout.split(/\r?\n/),matches=lines.filter(line=>line.startsWith('# '+marker));
  if(matches.length!==1)throw Error('Missing or duplicate crash reproduction report');
  const encoded=matches[0].slice(2+marker.length);
  if(encoded.length>8192||! /^[A-Za-z0-9+/]+={0,2}$/.test(encoded)||encoded.length%4!==0)
    throw Error('Invalid crash reproduction base64');
  const bytes=Buffer.from(encoded,'base64'),report=bytes.toString('utf8');
  if(bytes.toString('base64')!==encoded||!Buffer.from(report).equals(bytes)||report.length>4096||!report.startsWith(domain))
    throw Error('Invalid crash reproduction encoding');
  const parsed=JSON.parse(report.slice(domain.length));
  if(!Array.isArray(parsed)||parsed.length!==3||parsed[0]!==1||encodeSemanticCrashReport(parsed[1])!==report)
    throw Error('Noncanonical crash reproduction report');
  if(!lines.includes('# tests 1')||!lines.includes('# pass 1')||!lines.includes('# fail 0')||
    !lines.includes('# cancelled 0')||!lines.includes('# skipped 0')||!lines.includes('# todo 0'))
    throw Error('Incomplete crash reproduction test outcome');
  return report;
}
export function reproduceCrashReport(){
  if(process.platform!=='linux')throw Error('Unsupported crash reproduction platform');
  const run=spawnSync(process.execPath,['--test','--test-reporter=tap',testFile],{
    cwd:root,env:{PATH:'/usr/bin:/bin'},encoding:'utf8',timeout:30000,killSignal:'SIGKILL',maxBuffer:131072});
  if(run.error||run.status!==0||run.signal)throw Error('Crash reproduction process failed');
  const report=parseReproducedCrashReport(run.stdout);
  return Object.freeze({report,reportDigest:sha(report),execution:'LOCAL_SUBPROCESS_REPRODUCED',
    sourceCommitBinding:'UNVERIFIED',organizationalIndependence:'UNVERIFIED',powerLossDurability:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// The original attestation is reverified before and after the reproduction.
// The local checkout may differ from the original CI commit; do not claim equivalence.
export function verifyIndependentCrashReproduction(report,...attestationInputs){
  const original=verifySemanticCrashEvidence(report,...attestationInputs);
  const local=reproduceCrashReport();
  if(local.report!==report||local.reportDigest!==original.artifactDigest)throw Error('Crash reproduction content mismatch');
  const again=verifySemanticCrashEvidence(report,...attestationInputs);
  if(again.digest!==original.digest)throw Error('Crash attestation changed during reproduction');
  return Object.freeze({digest:sha('PALACO-BOOK1-CRASH-REPRODUCTION-V1\0'+JSON.stringify([1,original.digest,local.reportDigest])),
    attestationDigest:original.digest,originalCommit:original.commit,reportDigest:local.reportDigest,
    execution:local.execution,sourceCommitBinding:local.sourceCommitBinding,
    organizationalIndependence:'UNVERIFIED',powerLossDurability:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
