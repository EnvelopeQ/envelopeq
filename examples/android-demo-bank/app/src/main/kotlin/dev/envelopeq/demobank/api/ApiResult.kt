package dev.envelopeq.demobank.api

/**
 * Outcome of one demo API call. Errors carry a status and a short code, never a body,
 * so a result is safe to show on screen or write to a log.
 */
public sealed interface ApiResult<out T> {
    /** The call returned 2xx and the body parsed into [value]. */
    public data class Success<out T>(
        val value: T,
    ) : ApiResult<T>

    /**
     * The server answered with a non-2xx [status]. [code] is the `code` field of its JSON error if
     * that is 1 to 64 letters, digits or `_`; otherwise (no JSON, other text, body too large) null.
     */
    public data class HttpError(
        val status: Int,
        val code: String?,
    ) : ApiResult<Nothing>

    /** The call did not complete (connection refused or dropped, timeout). [kind] is the exception class name. */
    public data class NetworkError(
        val kind: String,
    ) : ApiResult<Nothing>

    /** The server answered 2xx with a body that does not match the contract or is too large. */
    public data class MalformedResponse(
        val status: Int,
    ) : ApiResult<Nothing>
}
