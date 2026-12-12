// Phase 249: isolated process measurements of actual snapshot verification.
// Measurements are observations, not OS-enforced CPU/RSS limits or certification.
import { spawnSync } from 'node:child_process';
const worker=new URL('./evidence-snapshot-verification.mjs',import.meta.url).href;
const source=`
import {verifyEvidenceSnapshot} from ${JSON.stringify(worker)};
import {performance} from 'node:perf_hooks';
const [evidence,issuance,digest]=process.argv.slice(1);
const started=performance.now(),cpu=process.cpuUsage();
const result=verifyEvidenceSnapshot(evidence,issuance,digest);
const usage=process.cpuUsage(cpu);
const report={digest:result.digest,fileCount:result.fileCount,bytesReadBudget:result.bytesReadBudget,
  elapsedMs:Math.ceil(performance.now()-started),cpuMicros:usage.user+usage.system,
  peakRssKiB:process.resourceUsage().maxRSS,node:process.version,platform:process.platform,arch:process.arch};
process.stdout.write(JSON.stringify(report));
`;
const LIMITS=Object.freeze({wallMs:10000,elapsedMs:8000,cpuMicros:8000000,peakRssKiB:262144});
function validCount(v){return Number.isSafeInteger(v)&&v>=0;}
export function measureSnapshotVerification(evidenceDirectory,issuanceDirectory,trustedDigest){
  if(typeof evidenceDirectory!=='string'||typeof issuanceDirectory!=='string'||!evidenceDirectory.length||!issuanceDirectory.length||
    evidenceDirectory.length>4096||issuanceDirectory.length>4096||evidenceDirectory.includes('\0')||issuanceDirectory.includes('\0')||
    typeof trustedDigest!=='string'||!/^[0-9a-f]{64}$/.test(trustedDigest))throw new Error('Invalid measurement input');
  const start=process.hrtime.bigint();
  const run=spawnSync(process.execPath,['--max-old-space-size=128','--input-type=module','-e',source,'--',evidenceDirectory,issuanceDirectory,trustedDigest],
    {encoding:'utf8',timeout:LIMITS.wallMs,maxBuffer:16384,killSignal:'SIGKILL',env:{PATH:process.env.PATH??''}});
  const wallMs=Number((process.hrtime.bigint()-start+999999n)/1000000n);
  if(run.error||run.status!==0||run.signal)throw new Error('Measurement worker failed');
  const report=JSON.parse(run.stdout);
  if(!report||report.digest!==trustedDigest||!['fileCount','bytesReadBudget','elapsedMs','cpuMicros','peakRssKiB'].every(k=>validCount(report[k]))||
    report.fileCount>30000||report.bytesReadBudget>64*1024*1024||
    report.node!==process.version||report.platform!==process.platform||report.arch!==process.arch)
    throw new Error('Invalid measurement report');
  if(wallMs>LIMITS.wallMs||report.elapsedMs>LIMITS.elapsedMs||report.cpuMicros>LIMITS.cpuMicros||
    report.peakRssKiB>LIMITS.peakRssKiB)throw new Error('Measured resource budget exceeded');
  return Object.freeze({...report,wallMs,limits:LIMITS,measurement:'OBSERVED_IN_ISOLATED_CHILD',
    hardResourceIsolation:'UNVERIFIED',platformCertification:'NOT_CERTIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
