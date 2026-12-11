package io.github.begdebekir.burp.writeproof;

/**
 * The outcome of testing one state-changing request with one attacker identity.
 * The verdict is decided by reading the resource back as the owner, not by comparing the attacker's response, so
 * {@link #APPLIED_DESPITE_ERROR} and {@link #NOT_APPLIED_BUT_2XX} — the two cases a response-comparing tool gets
 * wrong — are reported explicitly.
 */
public enum Verdict {
    /** The attacker's write changed the resource (confirmed by reading it back) and the attacker got a 2xx response. */
    APPLIED("APPLIED", 5),
    /** The attacker's write changed the resource although the server answered 4xx/5xx or redirected to login. */
    APPLIED_DESPITE_ERROR("APPLIED DESPITE ERROR", 6),
    /** The resource did not change. */
    NOT_APPLIED("NOT APPLIED", 1),
    /** The resource did not change, yet the attacker got a 2xx response (a response-only check would misreport this). */
    NOT_APPLIED_BUT_2XX("NOT APPLIED (2xx response)", 2),
    /** The read-back could not prove or disprove the change (no reliable read-back). */
    UNVERIFIABLE("UNVERIFIABLE", 0);

    public final String label;
    /** Higher = more interesting; used to pick the worst verdict across identities. */
    public final int rank;

    Verdict(String label, int rank) {
        this.label = label;
        this.rank = rank;
    }

    public boolean isFinding() {
        return this == APPLIED || this == APPLIED_DESPITE_ERROR;
    }
}
