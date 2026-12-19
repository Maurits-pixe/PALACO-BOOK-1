// Phase 239: conservative aggregate verification budget, not measured runtime.
import { validateAuditResourceBudget } from './constitutional-evidence-audit.mjs';
import { types } from 'node:util';
const MAX_BYTES=64*1024*1024;
const MAX_SIGNATURES=2048;
function count(n,max){
  if(!Number.isSafeInteger(n)||n<0||n>max)throw new Error('Invalid aggregate resource count');
  return n;
}
export function validateAggregateResourceBudget(incidents,bundles,spent,passes=1){
  count(incidents,10000);count(bundles,10000);count(spent,10000);count(passes,2);
  if(passes<1)throw new Error('Invalid aggregate pass count');
  const reads=validateAuditResourceBudget(incidents,bundles,spent)*passes;
  // Each full-state replay reads the historical chain, selected incident and spent marker.
  // Reserve full maximum file sizes, including one extra byte for bounded reads.
  const bytes=passes*((2*incidents+bundles*(incidents+1))*601+
    (spent+bundles)*256+bundles*700001+2*700000+2*50000+12000000);
  const signatures=passes*(bundles+4);
  if(reads>100000||bytes>MAX_BYTES||signatures>MAX_SIGNATURES)
    throw new Error('Aggregate verification resource budget exceeded');
  return Object.freeze({reads,bytes,signatures,passes,limits:Object.freeze({reads:100000,bytes:MAX_BYTES,signatures:MAX_SIGNATURES}),
    measurement:'CONSERVATIVE_ESTIMATE',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function validateAggregateInventoryBudget(history,bundles,spent,passes=1){
  for(const list of [history,bundles,spent])
    if(types.isProxy(list)||!Array.isArray(list))throw new Error('Invalid aggregate inventory');
  return validateAggregateResourceBudget(history.length,bundles.length,spent.length,passes);
}
