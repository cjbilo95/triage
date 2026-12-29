import type { IncidentPacket, SanitizedEvent } from '../types';

export interface FixOption {
  id: string;
  label: string;
  bestWhen: string;
  steps: string[];
  avoidMistake: string;
  doneWhen: string;
  copyLabel?: string;
  copyHint?: string;
  copyText?: string;
  actionLabel?: string;
  actionType?: 'filter_logs' | 'open_context';
  actionValue?: string;
}

export interface AdvisoryTaskOutput {
  title: string;
  summary: string;
  details: string[];
  fixOptions: FixOption[];
  actionLabel?: string;
  actionType?: 'filter_logs' | 'open_context';
  actionValue?: string;
  advisoryNote?: string;
}

export function runAdvisoryTask(
  stepText: string,
  packet: IncidentPacket,
  allEvents: SanitizedEvent[],
  contextRows: Array<Record<string, string>>
): AdvisoryTaskOutput {
  const lower = stepText.toLowerCase();
  const users = packet.matched_users.join(', ');
  const firstUser = packet.matched_users[0] ?? 'team';
  const primaryIp = packet.matched_ips[0] ?? 'unknown IP';
  const primarySubnet = packet.matched_subnets[0] ?? primaryIp;
  const apps = packet.matched_resources.join(', ') || 'affected app';
  const ctx = contextRows.find((r) => (r.user_id ?? '').toLowerCase() === firstUser.toLowerCase());
  const firstUnknownDevice = packet.events.find((ev) => {
    if (ev.role !== 'trigger') return false;
    const row = contextRows.find((r) => (r.user_id ?? '').toLowerCase() === ev.user_id.toLowerCase());
    const trusted = (row?.known_device_ids ?? '').split('|').map((s) => s.trim());
    return ev.device_id && !trusted.includes(ev.device_id);
  })?.device_id;

  // 1. Check logs / IdP history for matching IP, subnet, or successful logins
  if (
    lower.includes('idp') ||
    lower.includes('log') ||
    lower.includes('successful') ||
    lower.includes('rate-limit') ||
    lower.includes('blocking') ||
    lower.includes('post-login') ||
    lower.includes('subnet') ||
    lower.includes('source ip')
  ) {
    const ipSet = new Set(packet.matched_ips);
    const subnetSet = new Set(packet.matched_subnets);
    const userSet = new Set(packet.matched_users);

    const matchingIpEvents = allEvents.filter(
      (ev) => ipSet.has(ev.source_ip) || subnetSet.has(ev.subnet)
    );
    const successesFromIp = matchingIpEvents.filter((ev) => ev.auth_result === 'success');
    const failuresFromIp = matchingIpEvents.filter(
      (ev) => ev.auth_result === 'failure' || ev.mfa_status === 'failed'
    );
    const postLoginUserEvents = allEvents.filter(
      (ev) => userSet.has(ev.user_id) && ev.timestamp >= packet.window_start
    );

    return {
      title: 'Log history check complete',
      summary: `Scanned ${allEvents.length} loaded events for ${
        packet.matched_ips.join(', ') || 'this packet'
      }: found ${failuresFromIp.length} failed and ${successesFromIp.length} successful sign-ins from the same IP/network.`,
      details: [
        successesFromIp.length > 0
          ? `Successful logins from flagged IP/subnet: ${successesFromIp
              .map((e) => `${e.event_id} (${e.user_id} at ${e.timestamp})`)
              .join('; ')}`
          : 'No successful logins observed from the flagged IP/subnet in this log window.',
        `Follow-on activity for affected user(s) since ${packet.window_start}: ${postLoginUserEvents.length} event(s).`,
      ],
      fixOptions: [
        {
          id: 'block-ip',
          label: 'Block or slow down this IP',
          bestWhen:
            'An outside internet address tried many wrong passwords and does not belong to your office.',
          steps: [
            `Open the "Known People" page on the left and make sure "${primaryIp}" is NOT listed as an office VPN address.`,
            `If it is an outside address, copy the request note below and send it to your IT or network team (or open your firewall/login settings if you have access).`,
            `Ask to temporarily slow down or block just "${primaryIp}" for 1 to 3 days. Start with only that single address before blocking a wider group ("${primarySubnet}").`,
            `Check back in a few hours to make sure real coworkers can still sign in normally.`,
          ],
          avoidMistake: `Never block an office VPN or shared building address — doing that can lock out dozens of coworkers at once. Always check Known People first.`,
          doneWhen: `IT confirms the temporary block or slowdown is active and normal staff logins still work.`,
          copyLabel: 'Copy request for IT',
          copyHint: 'Send this to your IT or network team (no edits needed):',
          copyText: `Temporary IP block request (Alert ${packet.packet_id})\n- Address to block/slow down: ${primaryIp}\n- Wider network range (only if needed): ${primarySubnet}\n- App affected: ${apps}\n- Why: ${failuresFromIp.length} failed sign-in attempts between ${packet.window_start} and ${packet.window_end} UTC.\n- Suggested length: 24–72 hours (please confirm it is not an office VPN first).`,
        },
        {
          id: 'reset-targeted',
          label: 'Check passwords & 2-step login',
          bestWhen:
            'You want to protect the affected accounts in case someone got in or used a weak password.',
          steps: [
            `Click "Open logs" below to see whether any person actually signed in successfully from "${primaryIp}".`,
            `Open your company's login dashboard (such as Okta or Microsoft Entra — ask IT if you don't manage it) and look up each person listed below: ${users}.`,
            `Make sure 2-step verification (a phone prompt or authenticator code) is turned ON for every person on that list.`,
            `Only ask a person to reset their password if they had a successful login from "${primaryIp}" or tell you they recognize a problem.`,
          ],
          avoidMistake: `Do not reset everyone's password all at once unless someone actually broke in — that disrupts work unnecessarily and causes a flood of helpdesk calls.`,
          doneWhen: `You have confirmed 2-step verification is on for each account and noted any account that needs a password reset.`,
          copyLabel: 'Copy list of accounts',
          copyHint: 'Keep this list handy when checking your login dashboard:',
          copyText: `Accounts to check (Alert ${packet.packet_id})\nPeople: ${users}\nOutside address: ${primaryIp}\nTime window (UTC): ${packet.window_start} – ${packet.window_end}\nGoal: Confirm 2-step verification is ON and check for any successful login from ${primaryIp}.`,
        },
        {
          id: 'monitor-only',
          label: 'Keep watching (do not block)',
          bestWhen:
            'You already confirmed this was caused by planned IT work, a test, or a known office VPN issue.',
          steps: [
            `Ask the IT team for the ticket number or schedule entry that explains these failed attempts.`,
            `Do NOT block "${primaryIp}" or lock any accounts, so employees can keep working.`,
            `Write the ticket number in your notes using the template below.`,
            `Look at the logs again in about 6 hours to make sure the failed attempts have stopped.`,
          ],
          avoidMistake: `Never choose "keep watching" just to skip the check — only use it after someone actually confirms the planned work or VPN issue.`,
          doneWhen: `You have saved the confirming ticket number and set a reminder to re-check in 6 hours.`,
          copyLabel: 'Copy monitoring note',
          copyHint: 'Paste this note into your ticket or log (replace the brackets):',
          copyText: `Monitoring note (Alert ${packet.packet_id})\nConfirmed reason: [paste ticket number or IT contact name]\nAddress watched: ${primaryIp}\nDecision: No block applied yet. Re-check logs at [time in 6 hours].`,
        },
      ],
      actionLabel: `Open logs for ${primaryIp}`,
      actionType: 'filter_logs',
      actionValue: primaryIp || firstUser,
      advisoryNote: 'Nothing is blocked automatically. Read the warning box before asking IT to make changes.',
    };
  }

  // 2. Review roles, privileged accounts, managed devices, VPN IPs, or user-agent fingerprints
  if (
    lower.includes('privileged') ||
    lower.includes('role') ||
    lower.includes('device') ||
    lower.includes('vpn') ||
    lower.includes('fingerprint') ||
    lower.includes('user-agent') ||
    lower.includes('managed')
  ) {
    const matchedRows = packet.matched_users.map((uid) =>
      contextRows.find((r) => (r.user_id ?? '').toLowerCase() === uid.toLowerCase())
    );
    const privileged = matchedRows.filter(
      (r) => r && /admin|finance|security|controller|exec/i.test(`${r.role ?? ''} ${r.notes ?? ''}`)
    );

    const deviceLines: string[] = [];
    for (const ev of packet.events) {
      if (ev.role !== 'trigger') continue;
      const row = contextRows.find((r) => (r.user_id ?? '').toLowerCase() === ev.user_id.toLowerCase());
      const trustedDevices = (row?.known_device_ids ?? '').split('|').map((s) => s.trim()).filter(Boolean);
      const knownVpns = (row?.known_vpn_exit_ips ?? '').split('|').map((s) => s.trim()).filter(Boolean);
      deviceLines.push(
        `${ev.event_id} (${ev.user_id}): device '${ev.device_id}' is ${
          trustedDevices.includes(ev.device_id) ? 'TRUSTED' : 'UNRECOGNIZED'
        }; IP '${ev.source_ip}' is ${
          knownVpns.includes(ev.source_ip) ? 'KNOWN OFFICE VPN' : 'EXTERNAL / UNKNOWN'
        }.`
      );
    }

    return {
      title: 'Account & device check complete',
      summary: `Checked ${packet.matched_users.length} account(s) against known_context.csv. Found ${privileged.length} privileged or high-value role(s).`,
      details: [
        privileged.length > 0
          ? `High-value roles: ${privileged.map((r) => `${r?.user_id} (${r?.role})`).join(', ')}`
          : 'No admin or high-value finance roles matched in this packet.',
        ...deviceLines.slice(0, 3),
      ],
      fixOptions: [
        {
          id: 'remove-device',
          label: 'Remove unknown device',
          bestWhen:
            'The employee told you they do NOT recognize this new laptop or phone.',
          steps: [
            `Ask your IT admin (or open your company's login dashboard) to search for "${firstUser}".`,
            `Go to the employee's list of 2-step login devices (phones, tablets, or security keys).`,
            `Double-check the exact device name: remove ONLY "${firstUnknownDevice || 'the unrecognized device'}" — leave their normal work device alone if it is verified.`,
            `Sign the account out of all open sessions, then have the employee create a brand-new password.`,
          ],
          avoidMistake: `Do not delete the employee's account or remove their real phone by mistake — match the exact device ID ("${firstUnknownDevice || 'check the table below'}") before clicking remove.`,
          doneWhen: `The unknown device no longer appears on the profile, old sessions are signed out, and the password has been changed.`,
          copyLabel: 'Copy removal checklist',
          copyHint: 'Send this to whoever manages your login dashboard:',
          copyText: `Unknown device removal request (Alert ${packet.packet_id})\n- Person: ${firstUser}\n- Device to remove: ${firstUnknownDevice || '[check Activity timeline]'}\n- App involved: ${apps}\n- Steps: Remove only the device above, sign out all open sessions, and require a fresh password.`,
        },
        {
          id: 'verify-replacement',
          label: 'Approve a new work device',
          bestWhen:
            'The employee recently received a new laptop or phone through your IT department.',
          steps: [
            `Click "Open profile" below to check which devices are already approved for "${firstUser}".`,
            `Call or message the employee on a trusted channel (like phone or in person) to confirm they really signed in at ${packet.window_start} UTC.`,
            `Ask IT for the hardware replacement ticket matching "${firstUnknownDevice || 'this new device'}".`,
            `Once both match, ask your team to add the new device ID to the Known People list so you don't get false alerts next time.`,
          ],
          avoidMistake: `Never approve a device just because someone says "I got a new phone" over email — verify by voice or an IT ticket so you aren't tricked by an imposter.`,
          doneWhen: `The employee confirmed the sign-in, an IT ticket matches, and the new device ID is recorded.`,
          actionLabel: `Open profile for ${firstUser}`,
          actionType: 'open_context',
          actionValue: firstUser,
        },
        {
          id: 'tighten-policy',
          label: 'Limit app to trusted devices',
          bestWhen:
            'A sensitive work app (like admin or finance tools) should only allow company laptops or office VPN.',
          steps: [
            `Open a request with your IT/login admin team to review who can sign in to "${apps}".`,
            `Ask them to require either a company-owned device or your office VPN before letting people open "${apps}".`,
            `Request "watch-only / test mode" first for a few days — this logs who would be blocked without actually locking anyone out.`,
            `Once everyone confirms normal staff aren't blocked, turn the rule on for real.`,
          ],
          avoidMistake: `Never turn on a strict device rule right away without test mode — it can accidentally block remote workers or executives in the middle of the day.`,
          doneWhen: `IT confirms the rule is running in test mode with a date scheduled to review the results.`,
          copyLabel: 'Copy policy request',
          copyHint: 'Share this with your IT admin team:',
          copyText: `App sign-in safety request (Alert ${packet.packet_id})\n- App: ${apps}\n- Goal: Require company-managed devices or office VPN.\n- Important: Please start in report-only / test mode first so normal staff aren't locked out.`,
        },
      ],
      actionLabel: `View profile for ${firstUser}`,
      actionType: 'open_context',
      actionValue: firstUser,
      advisoryNote: 'Advisory only — double-check device names before asking IT to remove anything.',
    };
  }

  // 3. Manual remediation / session revocation / password & MFA reset plan
  if (
    lower.includes('revoke') ||
    lower.includes('reset') ||
    lower.includes('remediat') ||
    lower.includes('plan') ||
    lower.includes('lock') ||
    lower.includes('password') ||
    lower.includes('mfa')
  ) {
    const recoveryPlan = [
      `MANUAL ACCOUNT RECOVERY PLAN — Alert ${packet.packet_id}`,
      `(Get approval from your security lead before starting)`,
      ``,
      `Account(s): ${users}`,
      `Outside IP(s): ${packet.matched_ips.join(', ') || 'None'}`,
      `Affected app(s): ${apps}`,
      `Time window (UTC): ${packet.window_start} – ${packet.window_end}`,
      ``,
      `Step 1: Save a copy of the sign-in logs BEFORE changing anything.`,
      `Step 2: Sign the account out of all open sessions on ${apps}.`,
      `Step 3: Reset the password and remove any unknown 2-step device (${firstUnknownDevice || '[check device list]'}).`,
      `Step 4: Ask IT to check for new email forwarding rules, connected apps, or keys added after ${packet.window_start}.`,
    ].join('\n');

    return {
      title: 'Response options ready',
      summary: `Choose the safest response for ${users} — each option walks you through the steps so nothing gets missed.`,
      details: [
        `Affected app(s): ${apps}`,
        `Flagged source IP(s): ${packet.matched_ips.join(', ') || 'None'}`,
      ],
      fixOptions: [
        {
          id: 'full-recovery',
          label: 'Full account recovery',
          bestWhen:
            'It looks very likely someone else got into the account (unknown location plus a changed 2-step login or device).',
          steps: [
            `FIRST, save or export the recent sign-in logs from "${apps}" — do this before resetting anything so you keep proof of what happened.`,
            `Tell your security lead (or manager) before locking the account, using the copyable plan below.`,
            `Have IT sign the account out of ALL open sessions, change the password, and remove any unknown 2-step device ("${firstUnknownDevice || 'check the device list'}").`,
            `Ask IT to check whether anyone added sneaky email auto-forwarding rules, connected apps, or extra login keys after ${packet.window_start} UTC.`,
          ],
          avoidMistake: `Do NOT just change the password and stop there — if an attacker already has an open login session, they can stay inside until all active sessions are signed out.`,
          doneWhen: `Logs are saved, old sessions are signed out, password & 2-step login are updated, and email/app settings are checked.`,
          copyLabel: 'Copy recovery plan',
          copyHint: 'Share this step-by-step plan with your IT team or security lead:',
          copyText: recoveryPlan,
        },
        {
          id: 'temp-pause',
          label: 'Temporarily pause sign-in',
          bestWhen:
            'You are unsure yet and want to keep the account safe while you call the employee.',
          steps: [
            `Ask your IT admin to temporarily "suspend" or "pause" sign-in for ${users}.`,
            `Double-check that they choose PAUSE / SUSPEND — NOT delete — so all emails and files stay intact.`,
            `Call the employee (or their manager) to ask whether they recognize the activity from "${primaryIp}".`,
            `If they say YES it was them, turn sign-in back on. If they say NO, switch to the "Full account recovery" tab above.`,
          ],
          avoidMistake: `Never delete the account while investigating — deleting can permanently erase work files and remove clues the security team needs.`,
          doneWhen: `Sign-in is paused safely, you have spoken with the employee, and you know whether to restore or recover the account.`,
          copyLabel: 'Copy pause note',
          copyHint: 'Paste this into your ticket before pausing access:',
          copyText: `Temporary sign-in pause (Alert ${packet.packet_id})\nPerson: ${users}\nAction: Pause/suspend sign-in temporarily (DO NOT DELETE).\nReason: Checking unusual activity from ${primaryIp} around ${packet.window_start} UTC.\nNext step: Restore after employee confirms, or escalate to full recovery.`,
        },
        {
          id: 'escalate-ir',
          label: 'Hand off to security lead',
          bestWhen:
            'The account belongs to an admin, finance, or executive — or you are not sure what to do next.',
          steps: [
            `Open the "Report & Tests" tab in the left menu and save/copy the summary report.`,
            `Copy the short hand-off message below and send it to your security lead or senior IT contact.`,
            `Include the alert ID (${packet.packet_id}), the person (${users}), and the exact time window (${packet.window_start} – ${packet.window_end} UTC).`,
            `Wait for their okay before pausing accounts or changing company firewall rules.`,
          ],
          avoidMistake: `Never feel pressured to lock an admin or executive account on your own — asking your security lead first prevents costly outages.`,
          doneWhen: `Your security lead confirms they received the alert ID and tells you what to do next.`,
          copyLabel: 'Copy hand-off message',
          copyHint: 'Paste this into chat or email to your security lead:',
          copyText: `Need review — Alert ${packet.packet_id}\nPerson(s): ${users}\nOutside IP: ${primaryIp}\nApp(s): ${apps}\nTime (UTC): ${packet.window_start} – ${packet.window_end}\nQuestion: Can you please review and approve whether we should pause access or start recovery?`,
        },
      ],
      advisoryNote: 'Advisory only — no accounts were paused, locked, or changed by this app.',
    };
  }

  // 4. Out-of-band verification, on-call/calendar/ticket check, or missing context
  const messageDraft = [
    `Subject: Quick security check on sign-in activity (Alert ${packet.packet_id})`,
    ``,
    `Hi ${ctx?.full_name || firstUser},`,
    ``,
    `We spotted a sign-in for ${users} between ${packet.window_start} and ${packet.window_end} (UTC) that looked different from usual:`,
    `- Internet address: ${primaryIp}`,
    `- App: ${apps}`,
    ``,
    `Could you please reply by phone or through our normal company chat (not by forwarding a link) to confirm whether this was you? If you were traveling, on call, or working on a ticket, please share that too.`,
  ].join('\n');

  return {
    title: 'Verification options ready',
    summary: `Pick the easiest way to double-check the missing details for ${users} before you decide anything.`,
    details: [
      `On-call schedules, travel approvals, and IT tickets are not connected in v1, so check them manually.`,
    ],
    fixOptions: [
      {
        id: 'verify-person',
        label: 'Ask the employee directly',
        bestWhen:
          'This is the fastest and safest way to find out if the sign-in was really them.',
        steps: [
          `Use a separate, trusted way to reach them (call their phone number from the company directory, or walk over in person).`,
          `Read them three simple facts: the app ("${apps}"), the date/time (${packet.window_start} UTC), and the internet address ("${primaryIp}").`,
          `Wait for a clear YES or NO. Do not guess based on "maybe".`,
          `If YES, write down their reason and close the alert. If NO (or they don't know), move to "Full account recovery" immediately.`,
        ],
        avoidMistake: `Never ask "was this you?" by replying to a suspicious email or calling a phone number listed inside an alert — always look up their real number in your company directory.`,
        doneWhen: `You got a clear YES or NO directly from the real employee and wrote it in your notes.`,
        copyLabel: 'Copy message draft',
        copyHint: 'Send this only over a trusted company channel (never share passwords):',
        copyText: messageDraft,
      },
      {
        id: 'check-calendar',
        label: 'Check on-call & tickets',
        bestWhen:
          'Someone signed in after normal work hours, and you want to see if they were scheduled to work.',
        steps: [
          `Open your team's on-call schedule or shift calendar and look at ${packet.window_start} UTC.`,
          `Check your IT helpdesk or change calendar for any active outage or planned maintenance ticket at that same time.`,
          `Write down the exact ticket number or on-call shift name you find (don't just assume someone was on call).`,
          `If nothing matches, use the "Ask the employee directly" tab above to double-check.`,
        ],
        avoidMistake: `Never assume an after-hours admin login is fine just because the person works in IT — always confirm with a real schedule entry or ticket number.`,
        doneWhen: `You found a matching ticket/shift number (and saved it), or moved on to confirm directly with the employee.`,
      },
      {
        id: 'update-context',
        label: 'Fill in missing profile info',
        bestWhen:
          'The warning says we do not know this person’s time zone, job role, or trusted device yet.',
        steps: [
          `Click "Open profile" below to see which details are blank or marked missing for ${firstUser}.`,
          `Look up the true answer from HR or IT (do NOT guess a person's time zone or role).`,
          `Go to "Known People" → "Edit CSV", fill in the missing field carefully without deleting commas, and save.`,
          `Click "Check Logs" again so future alerts have the complete picture.`,
        ],
        avoidMistake: `When editing the CSV list, do not delete any commas between columns or guess a missing time zone — a missing value is safer than a wrong one.`,
        doneWhen: `The profile shows the confirmed details with no missing-field warning.`,
        actionLabel: `Open profile for ${firstUser}`,
        actionType: 'open_context',
        actionValue: firstUser,
      },
    ],
    advisoryNote: 'Advisory only — no email, chat message, or ticket is sent automatically.',
  };
}
