import {
  ArrowRight,
  Building2,
  Clock,
  Globe,
  Laptop,
  Network,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { IncidentPacket, SanitizedEvent } from '../types';

interface PersonProfileCardProps {
  person: Record<string, string>;
  events: SanitizedEvent[];
  packets: IncidentPacket[];
  onClose: () => void;
  onViewLogs: (userId: string) => void;
  onOpenPacket: (packetId: string) => void;
}

function formatRole(raw: string): string {
  if (!raw) return 'Team member';
  return raw
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

function getInitials(name: string, userId: string): string {
  const source = name.trim() || userId.replace(/[._-]/g, ' ');
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  return source.slice(0, 2).toUpperCase();
}

export function PersonProfileCard({
  person,
  events,
  packets,
  onClose,
  onViewLogs,
  onOpenPacket,
}: PersonProfileCardProps) {
  const userId = person.user_id || '';
  const fullName = person.full_name || userId;
  const userEvents = events.filter((ev) => ev.user_id.toLowerCase() === userId.toLowerCase());
  const failedCount = userEvents.filter(
    (ev) => ev.auth_result === 'failure' || ev.mfa_status === 'failed'
  ).length;
  const successCount = userEvents.filter((ev) => ev.auth_result === 'success').length;
  const apps = Array.from(new Set(userEvents.map((ev) => ev.resource).filter(Boolean)));
  const relatedPackets = packets.filter((pkt) =>
    pkt.matched_users.some((u) => u.toLowerCase() === userId.toLowerCase())
  );

  const devices = (person.known_device_ids || '')
    .split('|')
    .map((d) => d.trim())
    .filter(Boolean);
  const vpns = (person.known_vpn_exit_ips || '')
    .split('|')
    .map((ip) => ip.trim())
    .filter(Boolean);

  return (
    <section
      aria-label={`Work profile for ${fullName}`}
      className="bg-white border border-orange-200 rounded-xl shadow-xs overflow-hidden"
    >
      {/* Top gradient profile header */}
      <div className="px-6 py-5 bg-gradient-to-r from-[#fff7ed] via-[#ffedd5] to-[#fef3c7] border-b border-orange-200/80 flex items-start justify-between gap-4">
        <div className="flex items-center gap-4 min-w-0">
          <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500 to-amber-500 text-white font-display font-semibold text-base flex items-center justify-center shrink-0 shadow-xs">
            {getInitials(fullName, userId)}
          </div>
          <div className="min-w-0">
            <h3 className="text-lg font-semibold text-stone-900 font-display truncate">
              {fullName}
            </h3>
            <div className="mt-0.5 text-xs text-stone-700 flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-medium text-orange-800">{formatRole(person.role)}</span>
              {person.department && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1">
                    <Building2 className="w-3 h-3 text-orange-600" />
                    {person.department}
                  </span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span className="font-mono text-stone-600">{userId}</span>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Close work profile"
          className="p-1.5 rounded-lg text-stone-600 hover:text-stone-900 hover:bg-white/70 active:scale-95 transition-all duration-150 shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Body details */}
      <div className="p-6 grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Work baseline */}
        <div className="lg:col-span-2 grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-stone-500">
              <Clock className="w-3.5 h-3.5 text-orange-500" />
              <span>Home time zone</span>
            </div>
            <div
              className={`text-sm font-mono ${
                person.home_timezone ? 'text-stone-900' : 'text-amber-700 font-semibold'
              }`}
            >
              {person.home_timezone || 'Missing (cannot verify work hours)'}
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-stone-500">
              <Globe className="w-3.5 h-3.5 text-orange-500" />
              <span>Home country</span>
            </div>
            <div className="text-sm text-stone-900">{person.home_country || 'Unknown'}</div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-stone-500">
              <Laptop className="w-3.5 h-3.5 text-orange-500" />
              <span>Trusted devices</span>
            </div>
            <div className="text-xs font-mono text-stone-800 leading-relaxed">
              {devices.length > 0 ? devices.join(', ') : 'None listed'}
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-stone-500">
              <Network className="w-3.5 h-3.5 text-orange-500" />
              <span>Office VPN IPs</span>
            </div>
            <div className="text-xs font-mono text-stone-800 leading-relaxed">
              {vpns.length > 0 ? vpns.join(', ') : 'None listed'}
            </div>
          </div>

          {person.notes && (
            <div className="sm:col-span-2 pt-3 border-t border-orange-100">
              <div className="text-xs font-medium text-stone-500 mb-1">Directory note</div>
              <p className="text-sm text-stone-700 leading-relaxed">{person.notes}</p>
            </div>
          )}
        </div>

        {/* Live activity summary */}
        <div className="space-y-4 lg:pl-6 lg:border-l lg:border-orange-100">
          <div>
            <div className="text-xs font-medium text-stone-500">Activity in loaded logs</div>
            <div className="mt-1.5 text-sm text-stone-900 tabular-nums">
              <span className="font-semibold text-base font-display">{userEvents.length}</span>{' '}
              <span className="text-stone-600">
                sign-in {userEvents.length === 1 ? 'event' : 'events'}
              </span>
            </div>
            <div className="mt-1 text-xs text-stone-600 tabular-nums">
              <span className="text-emerald-700 font-medium">{successCount} succeeded</span>
              <span className="mx-1.5 text-stone-300">·</span>
              <span className={failedCount > 0 ? 'text-rose-700 font-medium' : 'text-stone-500'}>
                {failedCount} failed
              </span>
            </div>
            {apps.length > 0 && (
              <div className="mt-2 text-xs text-stone-600">
                Apps: <span className="font-mono text-stone-800">{apps.join(', ')}</span>
              </div>
            )}
          </div>

          {relatedPackets.length > 0 ? (
            <div className="pt-3 border-t border-orange-100 space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-rose-700">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>
                  In {relatedPackets.length} flagged{' '}
                  {relatedPackets.length === 1 ? 'alert' : 'alerts'}
                </span>
              </div>
              <div className="space-y-1.5">
                {relatedPackets.map((pkt) => (
                  <button
                    key={pkt.packet_id}
                    type="button"
                    onClick={() => onOpenPacket(pkt.packet_id)}
                    className="w-full inline-flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-orange-600 hover:bg-orange-700 active:scale-[0.98] text-white text-xs font-semibold transition-all duration-150"
                  >
                    <span className="font-mono">{pkt.packet_id}</span>
                    <span className="inline-flex items-center gap-1">
                      Open alert
                      <ArrowRight className="w-3.5 h-3.5" />
                    </span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="pt-3 border-t border-orange-100 text-xs text-emerald-700 font-medium">
              No flagged alerts for this person.
            </div>
          )}

          {userEvents.length > 0 && (
            <button
              type="button"
              onClick={() => onViewLogs(userId)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-orange-50 hover:bg-orange-100 border border-orange-200 text-orange-900 text-xs font-medium active:scale-[0.98] transition-all duration-150"
            >
              <span>View their sign-in logs</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
