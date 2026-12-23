// AXP hosted badges v1. Pure contract helpers, no network or registry access.
export const origin = 'https://badges.axp.dev'
export const tiers = {
  compatible: ['AXP', 'Compatible', '69767f'],
  bronze: ['AXP', 'Bronze', 'ab673d'],
  silver: ['AXP', 'Silver', '98989b'],
  gold: ['AXP Native', 'Gold', 'b98d3b'],
  platinum: ['AXP Native', 'Platinum', '83a6bc']
}
function fail(status) { throw Object.assign(new Error(String(status)), { status }) }
const slug = '[a-z0-9][a-z0-9_-]{0,99}'
const pathPattern = new RegExp('^/('+slug+')/('+slug+')(?:/([^/]+))?[.](svg|json)$')
const versionPattern = /^v?[0-9]+[.][0-9]+[.][0-9]+(?:-[A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)*)?(?:[+][A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)*)?$/
export function parse(target) {
  const [path, query, ...extra] = target.split('?')
  if (extra.length || /[%#\\\s]/.test(target)) fail(400)
  const [,org,app,segment,ext] = pathPattern.exec(path) || []
  if (!org || (ext === 'json' && segment)) fail(404)
  let kind = ext === 'json' ? 'json' : 'lustre', version = null
  if (segment) {
    if (['score','compact','seal'].includes(segment)) kind = segment
    else if (segment.length <= 128 && versionPattern.test(segment)) version = segment
    else fail(404)
  }
  if (query !== undefined) {
    if (kind === 'json' && query === 'format=shields') kind = 'shields'
    else if (!(['compact','score'].includes(kind) && /^theme=(light|dark)$/.test(query))) fail(400)
  }
  return {org, app, kind, version, theme: query === 'theme=dark' ? 'dark' : 'light'}
}
// Caller supplies the registry's exact selected record, or null if absent.
export function resolve(req, record) {
  if (!record || req.app !== record.app || req.org !== record.org ||
      (req.version !== null && req.version !== record.version)) fail(404)
  if (['expired','revoked','superseded'].includes(record.status)) fail(410)
  if (record.status !== 'active') fail(404)
  const {tier,score} = record
  if (!Object.hasOwn(tiers,tier) || (score === null ? tier !== 'compatible' :
      !Number.isInteger(score) || score < 0 || score > 100)) fail(503)
  const [label,message,color] = tiers[tier]
  if (record.valid_until) {
    const exp = Date.parse(record.valid_until)
    if (!Number.isFinite(exp)) fail(503)
    if (exp < Date.now()) fail(410)
  } else if (record.verification_status === 'verified') {
    fail(503)
  }
  const hasProvenance = record.provenance && typeof record.provenance.issuer === 'string' &&
    record.provenance.issuer.length > 0 && typeof record.provenance.workflow === 'string' &&
    record.provenance.workflow.length > 0 && typeof record.provenance.run_id === 'string' &&
    record.provenance.run_id.length > 0 &&
    typeof record.provenance.signature_digest === 'string' &&
    /^sha256:[0-9a-f]{64}$/.test(record.provenance.signature_digest)
  const hasCommit = typeof record.commit_sha === 'string' && /^[0-9a-f]{40}$/.test(record.commit_sha)
  if (record.verification_status === 'verified' && (!hasProvenance || !hasCommit)) fail(503)
  const selfAssessed = record.verification_status !== 'verified'
  const file = 'axp-'+tier+'.svg'
  switch (req.kind) {
    case 'lustre': return selfAssessed ? {file:'lustre/'+file,selfAssessed:true,overlayLabel:'SELF-ASSESSED'} : 'lustre/'+file
    case 'seal': return selfAssessed ? {file:'seals/'+file,selfAssessed:true,overlayLabel:'SELF-ASSESSED'} : 'seals/'+file
    case 'compact': return selfAssessed ? {file:'compact/'+req.theme+'/'+file,selfAssessed:true,overlayLabel:'SELF-ASSESSED'} : 'compact/'+req.theme+'/'+file
    case 'score':
      if (score === null) fail(404)
      return selfAssessed
        ? {label,message:score+'/100',theme:req.theme,tier,selfAssessed:true,overlayLabel:'SELF-ASSESSED'}
        : {label,message:score+'/100',theme:req.theme,tier}
    case 'shields': return selfAssessed
      ? {schemaVersion:1,label,message:message+' (Self-Assessed)',color,style:'flat'}
      : {schemaVersion:1,label,message,color,style:'flat'}
    case 'json': {
      const {org,app,version,assessedAt,reportUrl} = record
      const out = {schemaVersion:1,org,app,version,tier,label,message,score,assessedAt,reportUrl}
      for (const k of ['standard_version','protocol_version','commit_sha','verification_status',
        'app_surfaces','capabilities','dimensions','invariants','valid_until','provenance','enforced_by']) {
        if (record[k] !== undefined) out[k] = record[k]
      }
      return out
    }
    default: fail(404)
  }
}
