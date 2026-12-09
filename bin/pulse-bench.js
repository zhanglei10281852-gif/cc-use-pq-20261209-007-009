import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { captureBench, profiles } from '../acquisition/capture.js';
import { assess } from '../review/assessment.js';
import { readCase, sealCase, validateCaseId } from '../archive/vault.js';
import { observationWindows } from '../images/bytes.js';
import { compareCases } from '../review/comparison.js';
import { auditArchive } from '../archive/audit.js';
import { loadWorklist, reviewWorklist } from '../review/worklist.js';
import {
  resolveContext, authorize, commandPermission, roleView,
  initTicket, attachVersion, buildTicketStatus,
  signBrief, signVersion, getSignoff, listSignoffs, verifyVersion,
  publicSignoff,
} from '../workorder/index.js';

const HELP = [
  'Pulse bench evidence',
  '  pulse-bench capture <reference|mixed|interrupted> <archive-directory> <case-id>',
  '  pulse-bench review <archive-directory> <case-id>',
  '  pulse-bench evidence <archive-directory> <case-id>',
  '  pulse-bench windows <archive-directory> <case-id> <probe|reference>',
  '  pulse-bench compare <archive-directory> <reference-case> <candidate-case>',
  '  pulse-bench worklist <archive-directory> <worklist.json>',
  '  pulse-bench audit <archive-directory>',
  '',
  'Work-order sign-off and independent verification:',
  '  pulse-bench ticket init <archive-directory> <TICKET> [--title text] [--operator name]',
  '  pulse-bench ticket attach <archive-directory> <TICKET> <case-id> [--slot original|candidate|other] [--kind release|attempt] [--label text] [--operator name]',
  '  pulse-bench ticket status <archive-directory> <TICKET>',
  '  pulse-bench sign-brief <archive-directory> <TICKET> <case-id>',
  '  pulse-bench sign <archive-directory> <TICKET> <case-id> [--operator name] [--note text]',
  '  pulse-bench signoff show <archive-directory> <SIGN-ID>',
  '  pulse-bench signoff list <archive-directory> <TICKET>',
  '  pulse-bench verify <archive-directory> <TICKET> <SIGN-ID|case-id> [--operator name] [--note text]',
  '',
  'Roles (asserted per invocation, or via PULSE_ROLE / PULSE_OPERATOR):',
  '  --as maintainer   ordinary maintenance worker: ticket status only; raw run',
  '                     records, artifact bytes and signing are refused',
  '  --as signer        signing technician: opens the review cabinet, reads every',
  '                     evidence view, attaches versions and creates sign-offs',
  '  --as reviewer     independent reviewer: reads every evidence view and records',
  '                     independent re-verification; cannot sign',
  '  Without --as the local trusted cabinet entry keeps the original behavior.',
].join('\n');

function writeJson(write, value) {
  write(JSON.stringify(value, null, 2) + '\n');
}

function requireCount(args, count) {
  if (args.length !== count) throw new Error(HELP);
}

function overview(entry) {
  const capture = entry.capture;
  return {
    caseId: entry.caseId,
    digest: entry.digest,
    profile: capture.profile,
    startedAt: capture.startedAt,
    durationMs: capture.durationMs,
    process: capture.exit,
    stderr: capture.stderr.toString('utf8'),
    traceBytes: capture.stdout.length,
    inventory: capture.images.map(({ name, buildId, sha256 }) => ({ name, buildId, sha256 })),
  };
}

export async function main(args, write = chunk => process.stdout.write(chunk), contextInput = {}) {
  const context = resolveContext({ args, context: contextInput, env: process.env });
  const { positionals: values, options } = context;
  const [command, ...rest] = values;
  if (!command || command === 'help' || command === '--help') {
    requireCount(rest, 0);
    write(HELP + '\n');
    return;
  }

  const permission = commandPermission(command, rest);
  authorize(context, permission, command === 'ticket' ? `ticket ${rest[0] ?? ''}` : command);

  if (command === 'capture') {
    requireCount(rest, 3);
    const [profile, directory, id] = rest;
    if (!profiles.includes(profile)) throw new Error('unknown profile: ' + profile);
    validateCaseId(id);
    const capture = await captureBench(profile);
    const entry = await sealCase(directory, id, capture);
    writeJson(write, { ...entry, assessment: assess(capture) });
    return;
  }

  if (command === 'compare') {
    requireCount(rest, 3);
    const [directory, reference, candidate] = rest;
    const entries = await Promise.all([readCase(directory, reference), readCase(directory, candidate)]);
    writeJson(write, compareCases(...entries));
    return;
  }
  if (command === 'windows') {
    requireCount(rest, 3);
    const [directory, id, role] = rest;
    const entry = await readCase(directory, id);
    const report = assess(entry.capture);
    writeJson(write, {
      caseId: id,
      digest: entry.digest,
      session: report.session,
      windows: observationWindows(report, entry.capture, role),
    });
    return;
  }
  if (command === 'worklist') {
    requireCount(rest, 2);
    const [directory, file] = rest;
    const orders = await loadWorklist(file);
    writeJson(write, await reviewWorklist(directory, orders));
    return;
  }
  if (command === 'audit') {
    requireCount(rest, 1);
    writeJson(write, await auditArchive(rest[0]));
    return;
  }

  if (command === 'ticket' || command === 'workorder') {
    const [action, ...ticketArgs] = rest;
    if (action === 'init') {
      requireCount(ticketArgs, 2);
      const [directory, ticket] = ticketArgs;
      const result = await initTicket(directory, ticket, { operator: context.operator, title: options.title });
      writeJson(write, {
        command: 'ticket init',
        ticket: result.ledger.ticket,
        created: result.created,
        title: result.ledger.title,
        ledger: {
          createdAt: result.ledger.createdAt,
          createdBy: result.ledger.createdBy,
          versions: result.ledger.versions.length,
          signoffs: result.ledger.signoffs.length,
          checks: result.ledger.checks.length,
        },
      });
      return;
    }
    if (action === 'attach') {
      requireCount(ticketArgs, 3);
      const [directory, ticket, caseId] = ticketArgs;
      const result = await attachVersion(directory, ticket, caseId, {
        slot: options.slot ?? 'other',
        kind: options.kind ?? 'release',
        label: options.label ?? null,
        operator: context.operator,
      });
      writeJson(write, {
        command: 'ticket attach',
        ticket,
        attached: result.attached,
        version: result.version,
        analysis: {
          admissible: result.analysis.admissible,
          disposition: result.analysis.disposition,
          sessionState: result.analysis.sessionState,
          gaps: result.analysis.gaps,
        },
      });
      return;
    }
    if (action === 'status') {
      requireCount(ticketArgs, 2);
      const [directory, ticket] = ticketArgs;
      writeJson(write, await buildTicketStatus(directory, ticket, { role: context.role }));
      return;
    }
    throw new Error(HELP);
  }

  if (command === 'sign-brief' || command === 'brief') {
    requireCount(rest, 3);
    const [directory, ticket, caseId] = rest;
    writeJson(write, await signBrief(directory, ticket, caseId));
    return;
  }

  if (command === 'sign' || command === 'sign-off' || command === 'approve') {
    requireCount(rest, 3);
    const [directory, ticket, caseId] = rest;
    const result = await signVersion(directory, ticket, caseId, {
      operator: context.operator,
      note: options.note ?? null,
    });
    writeJson(write, {
      command: 'sign',
      created: result.created,
      signId: result.signId,
      certDigest: result.certDigest,
      signoff: result.signoff,
    });
    return;
  }

  if (command === 'signoff') {
    const [action, ...recordArgs] = rest;
    if (action === 'show') {
      requireCount(recordArgs, 2);
      const [directory, signId] = recordArgs;
      const record = await getSignoff(directory, signId);
      const view = roleView(context.role);
      writeJson(write, context.role === 'maintainer'
        ? { command: 'signoff show', role: 'maintainer', signId, certDigest: record.digest, signoff: publicSignoff(record.body) }
        : { command: 'signoff show', role: view.role ?? 'trusted-local', certDigest: record.digest, signoff: record.body });
      return;
    }
    if (action === 'list') {
      requireCount(recordArgs, 2);
      const [directory, ticket] = recordArgs;
      writeJson(write, await listSignoffs(directory, ticket));
      return;
    }
    throw new Error(HELP);
  }

  if (command === 'verify' || command === 'check' || command === 'inspect') {
    requireCount(rest, 3);
    const [directory, ticket, target] = rest;
    const result = await verifyVersion(directory, ticket, target, {
      operator: context.operator,
      note: options.note ?? null,
    });
    writeJson(write, {
      command: 'verify',
      created: result.created,
      checkId: result.checkId,
      checkDigest: result.checkDigest,
      result: result.result,
      check: result.check,
    });
    return;
  }

  if (command !== 'review' && command !== 'evidence') throw new Error(HELP);
  requireCount(rest, 2);
  const [directory, id] = rest;
  const entry = await readCase(directory, id);
  if (command === 'evidence') {
    writeJson(write, overview(entry));
  } else {
    writeJson(write, {
      caseId: entry.caseId,
      digest: entry.digest,
      assessment: assess(entry.capture),
    });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  }
}
