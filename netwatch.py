"""Pure network-watch rules (no database, no network) so they can be unit-tested on their own."""

SURGE_FACTOR = 5            # recent upload must be this many times the usual level...
SURGE_MIN_BPS = 1_000_000   # ...and at least 1 MB/s, so a quiet server's tiny numbers never trigger
SURGE_MIN_BUCKETS = 12      # an hour of 5-minute history before judging


def surge(recent_bps: float | None, buckets: list[float]) -> tuple[bool, float | None]:
    """(is_surge, usual level). The usual level is the p90 of earlier 5-minute averages."""
    if recent_bps is None or len(buckets) < SURGE_MIN_BUCKETS:
        return False, None
    s = sorted(buckets)
    usual = s[int(0.9 * (len(s) - 1))]
    return recent_bps >= max(SURGE_FACTOR * usual, SURGE_MIN_BPS), usual


def outage_cause(gateway: list[bool]) -> str:
    """Where the break was, judged by whether the router kept answering during the outage."""
    if not gateway:
        return ""
    if all(gateway):
        return "공유기는 계속 응답했어요 → 인터넷 회선(통신사) 쪽 문제로 보여요."
    if not any(gateway):
        return "공유기도 응답이 없었어요 → 이 서버의 와이파이 또는 공유기 문제로 보여요."
    return "공유기 응답이 불안정했어요 → 와이파이 신호나 공유기를 의심해 보세요."


class CentralWatch:
    """Tracks this server's own internet loss. Alerts cannot leave during an outage, so the report is made on
    recovery. A single failed check is ignored (one blip is not an outage)."""

    def __init__(self):
        self.fails = 0
        self.down_since: float | None = None
        self.gateway: list[bool] = []          # router replies seen while the internet was unreachable
        self.started, self.cause = 0.0, ""     # of the outage observe() last reported

    def observe(self, ok: bool, now: float, gateway: bool | None = None) -> int | None:
        """Minutes the outage lasted, once it has ended; otherwise None."""
        if not ok:
            if gateway is not None:
                self.gateway.append(gateway)
            self.fails += 1
            if self.down_since is None:
                self.down_since = now
            return None
        minutes = max(1, round((now - self.down_since) / 60)) if self.down_since is not None and self.fails >= 2 else None
        if minutes:
            self.started, self.cause = self.down_since, outage_cause(self.gateway)
        self.fails, self.down_since, self.gateway = 0, None, []
        return minutes
