// Role-based entry control for the pulse bench work-order cabinet.
//
// The CLI is a local forensic workbench. When no role is asserted (the
// original trusted cabinet entry used by the baseline commands and the
// acceptance script), every command stays available and its output shape is
// unchanged. Once a role is asserted with --as/--role (or PULSE_ROLE), the
// entry enforces least privilege:
//
//   maintainer 普通维修员 : ticket status and sign-off identifier lookup only;
//                          no raw run records, no artifact bytes, no signing.
//   signer     签核技师   : full evidence review plus work-order attachment and
//                          human sign-off.
//   reviewer   独立复核员 : full evidence review plus independent verification
//                          records; never signs.

export const ROLE_MAINTAINER = 'maintainer';
export const ROLE_SIGNER = 'signer';
export const ROLE_REVIEWER = 'reviewer';

export const ROLE_IDS = Object.freeze([ROLE_MAINTAINER, ROLE_SIGNER, ROLE_REVIEWER]);

export class AccessDeniedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AccessDeniedError';
    this.code = 'ACCESS_DENIED';
  }
}

const ROLE_ALIASES = new Map([
  ['maintainer', ROLE_MAINTAINER],
  ['maintenance', ROLE_MAINTAINER],
  ['maintenance-worker', ROLE_MAINTAINER],
  ['worker', ROLE_MAINTAINER],
  ['repairer', ROLE_MAINTAINER],
  ['普通维修员', ROLE_MAINTAINER],
  ['维修员', ROLE_MAINTAINER],
  ['signer', ROLE_SIGNER],
  ['signing-technician', ROLE_SIGNER],
  ['approver', ROLE_SIGNER],
  ['technician', ROLE_SIGNER],
  ['技师', ROLE_SIGNER],
  ['签核员', ROLE_SIGNER],
  ['签核技师', ROLE_SIGNER],
  ['reviewer', ROLE_REVIEWER],
  ['review', ROLE_REVIEWER],
  ['inspector', ROLE_REVIEWER],
  ['verifier', ROLE_REVIEWER],
  ['auditor', ROLE_REVIEWER],
  ['复核员', ROLE_REVIEWER],
  ['复核技师', ROLE_REVIEWER],
  ['查验员', ROLE_REVIEWER],
  ['独立复核员', ROLE_REVIEWER],
]);

export const ROLES = Object.freeze({
  [ROLE_MAINTAINER]: Object.freeze({
    id: ROLE_MAINTAINER,
    label: '普通维修员',
    permissions: Object.freeze(new Set(['ticket:read', 'signoff:read', 'worklist:read'])),
    rawRunRecords: false,
    artifactBytes: false,
    ticketWrite: false,
    sign: false,
    verify: false,
  }),
  [ROLE_SIGNER]: Object.freeze({
    id: ROLE_SIGNER,
    label: '签核技师',
    permissions: Object.freeze(new Set([
      'ticket:read', 'signoff:read', 'worklist:read',
      'evidence:read', 'evidence:capture', 'ticket:write', 'sign:create',
    ])),
    rawRunRecords: true,
    artifactBytes: true,
    ticketWrite: true,
    sign: true,
    verify: false,
  }),
  [ROLE_REVIEWER]: Object.freeze({
    id: ROLE_REVIEWER,
    label: '独立复核员',
    permissions: Object.freeze(new Set([
      'ticket:read', 'signoff:read', 'worklist:read',
      'evidence:read', 'verify:create',
    ])),
    rawRunRecords: true,
    artifactBytes: true,
    ticketWrite: false,
    sign: false,
    verify: true,
  }),
});

// Canonical option names understood by every work-order entry.
const VALUE_OPTIONS = new Set([
  '--as', '--role', '-r', '--actor-role',
  '--operator', '--op', '--user', '--actor', '--signer', '--reviewer', '--by', '-u',
  '--title', '--slot', '--kind', '--label', '--note',
]);

const OPTION_CANONICAL = new Map([
  ['--as', 'role'], ['--role', 'role'], ['-r', 'role'], ['--actor-role', 'role'],
  ['--operator', 'operator'], ['--op', 'operator'], ['--user', 'operator'],
  ['--actor', 'operator'], ['--signer', 'operator'], ['--reviewer', 'operator'],
  ['--by', 'operator'], ['-u', 'operator'],
  ['--title', 'title'], ['--slot', 'slot'], ['--kind', 'kind'],
  ['--label', 'label'], ['--note', 'note'],
]);

export function normalizeRole(value) {
  if (value == null) return null;
  const key = String(value).trim().toLowerCase();
  const resolved = ROLE_ALIASES.get(key) ?? ROLE_ALIASES.get(String(value).trim());
  if (!resolved) {
    throw new Error(`unknown role "${value}"; expected one of ${ROLE_IDS.join(', ')} (aliases: worker/signer/reviewer)`);
  }
  return resolved;
}

export function validateOperator(operator) {
  if (typeof operator !== 'string' || !operator.trim()) {
    throw new Error('an accountable operator identity is required: pass --operator <name> or set PULSE_OPERATOR');
  }
  const name = operator.trim();
  if (name.length > 40 || /[\u0000-\u001f\u007f]/.test(name)) {
    throw new Error('operator identity must be 1..40 printable characters');
  }
  return name;
}

// Split `--option value` / `--option=value` tokens out of argv so the
// positional arity checks stay exact regardless of flag placement.
export function parseInvocationArgs(args) {
  const positionals = [];
  const options = {};
  for (let index = 0; index < args.length; index++) {
    const token = args[index];
    if (typeof token !== 'string') {
      positionals.push(token);
      continue;
    }
    const equals = token.startsWith('--') ? token.indexOf('=') : -1;
    if (equals !== -1) {
      const key = token.slice(0, equals);
      if (!VALUE_OPTIONS.has(key)) throw new Error(`unknown option: ${key}`);
      options[OPTION_CANONICAL.get(key)] = token.slice(equals + 1);
      continue;
    }
    if (VALUE_OPTIONS.has(token)) {
      const value = args[index + 1];
      if (value === undefined || (typeof value === 'string' && value.startsWith('--') && VALUE_OPTIONS.has(value))) {
        throw new Error(`option ${token} requires a value`);
      }
      options[OPTION_CANONICAL.get(token)] = String(value);
      index++;
      continue;
    }
    if (token.startsWith('--')) {
      throw new Error(`unknown option: ${token}`);
    }
    positionals.push(token);
  }
  return { positionals, options };
}

export function resolveContext({ args = [], context = {}, env = process.env } = {}) {
  const parsed = parseInvocationArgs(args);
  const roleRaw = context.role ?? parsed.options.role ?? env.PULSE_ROLE ?? env.PULSE_ACTOR_ROLE ?? null;
  const role = roleRaw == null || roleRaw === '' ? null : normalizeRole(roleRaw);
  const operatorRaw = context.operator ?? parsed.options.operator ??
    env.PULSE_OPERATOR ?? env.PULSE_USER ?? env.PULSE_ACTOR ?? null;
  const operator = operatorRaw == null || operatorRaw === '' ? null : String(operatorRaw);
  return { role, operator, options: parsed.options, positionals: parsed.positionals };
}

export function roleView(role) {
  if (role == null) {
    return {
      role: null,
      label: '本地受信柜机',
      rawRunRecords: true,
      artifactBytes: true,
      ticketWrite: true,
      sign: true,
      verify: true,
      trustedLocal: true,
    };
  }
  const definition = ROLES[role];
  return {
    role: definition.id,
    label: definition.label,
    rawRunRecords: definition.rawRunRecords,
    artifactBytes: definition.artifactBytes,
    ticketWrite: definition.ticketWrite,
    sign: definition.sign,
    verify: definition.verify,
    trustedLocal: false,
  };
}

export function authorize(context, permission, action) {
  if (!context || context.role == null) return; // trusted local entry keeps legacy behavior
  const definition = ROLES[context.role];
  if (!definition.permissions.has(permission)) {
    const required = permission;
    throw new AccessDeniedError(
      `权限不足：角色 "${definition.id}"（${definition.label}）不能执行 ${action}，` +
      `该操作需要 ${required}。请使用具备复核权限的 --as signer 或 --as reviewer，` +
      `普通维修员只能查询工单签核与待核状态（permission denied for role ${definition.id}: ${action} requires ${required}）`,
    );
  }
}

export function commandPermission(command, values = []) {
  switch (command) {
    case 'help':
      return null;
    case 'capture':
      return 'evidence:capture';
    case 'review':
    case 'evidence':
    case 'windows':
    case 'compare':
    case 'audit':
      return 'evidence:read';
    case 'worklist':
      return 'worklist:read';
    case 'ticket':
    case 'workorder':
      return values[0] === 'init' || values[0] === 'attach' ? 'ticket:write' : 'ticket:read';
    case 'sign-brief':
    case 'brief':
      return 'evidence:read';
    case 'sign':
    case 'sign-off':
    case 'approve':
      return 'sign:create';
    case 'signoff':
      return 'signoff:read';
    case 'verify':
    case 'check':
    case 'inspect':
      return 'verify:create';
    default:
      return null; // unknown commands are rejected by the dispatcher with HELP
  }
}
