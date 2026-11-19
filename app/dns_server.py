"""UDP authoritative DNS server for svc.test., backed by the snapshot holder.

Each request captures the current Snapshot and the challenge view once and
resolves its entire alias chain against them, so a response never mixes data
from two versions or two challenge states. Publishing or registering a
challenge never blocks or interrupts serving: the swap is a reference
assignment and old snapshots stay alive for in-flight queries."""

from dnslib import A, CNAME, QTYPE, RCODE, RR, TXT
from dnslib.server import BaseResolver, DNSServer

from .zone import resolve, resolve_challenge


class ZoneResolver(BaseResolver):
    def __init__(self, get_snapshot, get_challenges=None):
        self._get_snapshot = get_snapshot
        self._get_challenges = get_challenges

    def resolve(self, request, handler):
        reply = request.reply()
        qname = str(request.q.qname).lower()
        try:
            qtype = QTYPE[request.q.qtype]
        except KeyError:
            qtype = "UNKNOWN"

        snapshot = self._get_snapshot()  # captured once: single version per answer
        challenge_view = self._get_challenges() if self._get_challenges else None

        rcode, answers = None, []
        if challenge_view is not None:
            # ACME DNS-01 names are served from committed challenge state, not
            # from the published zone version.
            challenge_answers = resolve_challenge(challenge_view, qname, qtype)
            if challenge_answers:
                answers = [(name, "TXT", value, ttl) for name, value, ttl in challenge_answers]
                rcode = "NOERROR"
                if qtype == "ANY" and snapshot is not None:
                    # an ANY query also reports published data at the name, but
                    # never a CNAME: committed state forbids CNAME and TXT
                    # coexisting, so a stale in-flight snapshot must not leak one
                    zone_rcode, zone_answers = resolve(snapshot, qname, qtype)
                    if zone_rcode == "NOERROR" and not any(
                        rtype == "CNAME" for _n, rtype, _v, _t in zone_answers
                    ):
                        answers = zone_answers + answers
            elif challenge_view.has(qname):
                # the name exists only because of active challenges: other
                # qtypes are NODATA, never NXDOMAIN
                rcode = "NOERROR"

        if rcode is None:
            if snapshot is None:
                reply.header.rcode = RCODE.SERVFAIL  # nothing published yet
                return reply
            rcode, answers = resolve(snapshot, qname, qtype)

        reply.header.rcode = getattr(RCODE, rcode)
        if rcode in ("NOERROR", "NXDOMAIN"):
            reply.header.aa = 1
        for name, rtype, value, ttl in answers:
            if rtype == "CNAME":
                rdata = CNAME(value)
            elif rtype == "TXT":
                rdata = TXT([value.encode("utf-8")])
            else:
                rdata = A(value)
            reply.add_answer(
                RR(rname=name, rtype=getattr(QTYPE, rtype), rclass=1, ttl=ttl, rdata=rdata)
            )
        return reply


def start_dns_server(get_snapshot, host, port, get_challenges=None):
    server = DNSServer(
        ZoneResolver(get_snapshot, get_challenges),
        port=port,
        address=host,
        tcp=False,
    )
    server.start_thread()  # dnslib marks the thread as daemon
    return server
