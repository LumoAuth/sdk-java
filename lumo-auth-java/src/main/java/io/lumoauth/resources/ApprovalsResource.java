package io.lumoauth.resources;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.lumoauth.Routes;
import io.lumoauth.TraceContext;
import io.lumoauth.errors.LumoAuthApiException;
import io.lumoauth.errors.LumoAuthApprovalDeniedException;
import io.lumoauth.errors.LumoAuthApprovalNotDeliveredException;
import io.lumoauth.errors.LumoAuthApprovalTimeoutException;
import io.lumoauth.errors.LumoAuthNetworkException;
import io.lumoauth.errors.LumoAuthValidationException;
import io.lumoauth.internal.ApiRequest;
import io.lumoauth.internal.HttpTransport;
import io.lumoauth.internal.Json;
import io.lumoauth.model.ApprovalRedemption;
import io.lumoauth.model.ApprovalRedemptionRequest;
import io.lumoauth.model.ApprovalRequest;
import io.lumoauth.model.ApprovalResult;
import io.lumoauth.model.WaitOptions;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Push-approval-for-agent-actions.
 *
 * <p>The headline call is {@link #require}: when an agent is about to do
 * something irreversible, it asks first, a push lands on the user's phone with
 * the context, and the call returns only when a person approved and LumoAuth
 * counted one use of the approval. Every other
 * outcome is an exception, so the action behind the call does not run.
 * {@link #requestAndWait} is the call for code that wants the outcome as a value.
 */
public final class ApprovalsResource {

    private final HttpTransport http;

    public ApprovalsResource(HttpTransport http) {
        this.http = http;
    }

    /**
     * Opens an approval request and returns immediately with the pending approval, whose token identifies it.
     * A portal test token is refused with 403 {@code test_token_not_accepted}.
     *
     * <p>When the user has no enrolled push device, LumoAuth answers 202 {@code email_fallback_sent} and emails
     * the user a notice that has no approval link. LumoAuth gives the same answer when the user does not exist.
     * This method then returns a result whose {@link ApprovalResult#emailFallbackSent()} is true and whose token
     * is null. Nobody can approve that request, so tell the user to check their email or enrol a device.
     *
     * @throws LumoAuthValidationException before any request for an empty task ID or reason; and when
     *         the answer has no approval token
     * @throws LumoAuthApprovalNotDeliveredException with reason {@code no_enrolled_device} when LumoAuth answers
     *         428: the user has no device and the email notice could not be sent
     */
    public ApprovalResult create(ApprovalRequest params) {
        if (params == null) {
            throw new LumoAuthValidationException("an approval request is required");
        }
        // toBody validates, so a request with an empty field never leaves the process.
        ApiRequest request = ApiRequest.json(params.toBody());
        Routes.Route route = http.resolve(Routes.APPROVALS_CREATE, null);
        HttpResponse<byte[]> response = http.sendRaw(route.method(), route.path(), request);
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            LumoAuthApiException e = HttpTransport.errorFromResponse(response);
            if (status == 428) {
                throw new LumoAuthApprovalNotDeliveredException(
                    LumoAuthApprovalNotDeliveredException.REASON_NO_ENROLLED_DEVICE,
                    e.bodyField("task_id").orElse(null),
                    e.bodyField("message").orElse(e.getMessage()),
                    e);
            }
            throw e;
        }
        ApprovalResult result = decode(response.body(), route.path());
        if (status == 202 || result != null && result.emailFallbackSent()) {
            // No approval exists: there is nothing to poll, whatever else the body says.
            return result == null
                ? new ApprovalResult(ApprovalResult.STATUS_EMAIL_FALLBACK_SENT, null, params.taskId(), null, null, null, null, null, null)
                : new ApprovalResult(ApprovalResult.STATUS_EMAIL_FALLBACK_SENT, null, result.taskId(), result.impact(),
                    result.reason(), result.expiresAt(), result.respondedAt(), result.approvedBy(), result.message());
        }
        if (result == null || result.token() == null || result.token().isEmpty()) {
            throw new LumoAuthValidationException("the server did not return an approval_token");
        }
        return result;
    }

    /** The current state of an approval. Read-only, so safe to expose to a polling frontend. */
    public ApprovalResult status(String approvalToken) {
        if (approvalToken == null || approvalToken.isBlank()) {
            throw new LumoAuthValidationException("an approval token is required");
        }
        HttpResponse<byte[]> response = http.callRaw(Routes.APPROVALS_STATUS, Map.of("token", approvalToken), null);
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw HttpTransport.errorFromResponse(response);
        }
        ApprovalResult result = decode(response.body(), "approvals.status");
        if (result == null) {
            throw new LumoAuthValidationException("the approval status endpoint returned no body");
        }
        return result.token() == null || result.token().isEmpty() ? result.withToken(approvalToken) : result;
    }

    /**
     * Redeems one use of an approved request. Call it right before the action, and run the action only
     * when it returns. The SDK sends the request once and never repeats it, because a second request
     * spends a second use.
     *
     * @throws LumoAuthValidationException     before any request for an empty token or an empty value
     * @throws LumoAuthApiException            LumoAuth refused: {@code code()} is {@code not_approved},
     *                                         {@code call_mismatch}, {@code amount_mismatch}, {@code grant_used},
     *                                         {@code grant_not_active}, {@code limit_exceeded},
     *                                         {@code call_required} or {@code amount_required}
     * @throws LumoAuthApprovalDeniedException the answer does not say that the use was recorded
     */
    public ApprovalRedemption redeem(String approvalToken, ApprovalRedemptionRequest facts) {
        if (approvalToken == null || approvalToken.isBlank()) {
            throw new LumoAuthValidationException("an approval token is required");
        }
        Map<String, Object> body = (facts == null ? ApprovalRedemptionRequest.empty() : facts).toBody();
        HttpResponse<byte[]> response = http.callRaw(Routes.APPROVALS_REDEEM, Map.of("token", approvalToken), ApiRequest.json(body));
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw HttpTransport.errorFromResponse(response);
        }
        JsonNode node;
        try {
            node = response.body() == null || response.body().length == 0 ? null : Json.parse(response.body(), "approvals.redeem");
        } catch (RuntimeException e) {
            node = null;
        }
        JsonNode redeemed = node == null || !node.isObject() ? null : node.get("redeemed");
        // Only HTTP 200 with the JSON boolean true is a recorded use. Text, a number and a missing member are not.
        if (response.statusCode() != 200 || redeemed == null || !redeemed.isBoolean() || !redeemed.booleanValue()) {
            throw new LumoAuthApprovalDeniedException(
                "LumoAuth did not confirm the redemption of the approval: do not run the action", null);
        }
        return Json.convert(node, ApprovalRedemption.class, "approvals.redeem");
    }

    /** {@link #redeem(String, ApprovalRedemptionRequest)} for an approval that states no facts. */
    public ApprovalRedemption redeem(String approvalToken) {
        return redeem(approvalToken, null);
    }

    /**
     * Decodes an approval answer. A {@code status} that is not a JSON string reads as no status: it is
     * never turned into text that could compare equal to a known status.
     */
    private static ApprovalResult decode(byte[] body, String context) {
        if (body == null || body.length == 0 || new String(body, java.nio.charset.StandardCharsets.UTF_8).isBlank()) {
            return null;
        }
        JsonNode node = Json.parse(body, context);
        if (node == null || !node.isObject()) {
            throw new LumoAuthValidationException("could not decode the response from " + context + ": not a JSON object");
        }
        JsonNode status = node.get("status");
        if (status != null && !status.isTextual()) {
            ObjectNode copy = ((ObjectNode) node).deepCopy();
            copy.remove("status");
            node = copy;
        }
        return Json.convert(node, ApprovalResult.class, context);
    }

    /**
     * Polls an approval until it leaves pending or the deadline passes, returning
     * the last observed state. A still-pending result means the wait timed out,
     * not that the request was denied. The caller must check the status:
     * {@link ApprovalResult#approved()} is true only for the exact status {@code approved}.
     */
    @SuppressWarnings("try")
    public ApprovalResult waitFor(String approvalToken, WaitOptions options) {
        try (TraceContext.Scope scope = TraceContext.Scope.open()) {
            return poll(approvalToken, options, false);
        }
    }

    /** {@link #waitFor} with the default polling parameters. */
    public ApprovalResult waitFor(String approvalToken) {
        return waitFor(approvalToken, null);
    }

    private ApprovalResult poll(String approvalToken, WaitOptions options, boolean interruptEndsTheWait) {
        WaitOptions opts = (options == null ? WaitOptions.APPROVAL_DEFAULTS : options).orDefaults(WaitOptions.APPROVAL_DEFAULTS);
        Instant deadline = Instant.now().plus(opts.timeout());
        ApprovalResult last = ApprovalResult.pending(approvalToken);
        while (Instant.now().isBefore(deadline)) {
            try {
                Thread.sleep(opts.pollInterval().toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                if (interruptEndsTheWait) {
                    throw new LumoAuthApprovalTimeoutException(last,
                        "the wait for the approval was interrupted before the person answered", e);
                }
                throw new LumoAuthNetworkException("approval polling interrupted", e);
            }
            last = status(approvalToken);
            if (!last.pending()) {
                return last;
            }
        }
        return last;
    }

    /**
     * Opens an approval request, blocks until a person decides, and redeems one use of the approval.
     * It returns only an approved result whose use LumoAuth counted. Every other outcome is an
     * exception, so the code after the call runs only after an approval, and once:
     *
     * <pre>{@code
     * ApprovalResult approval = lumo.approvals().require(
     *     ApprovalRequest.builder("wire-001", "Wire $4,500 to vendor INV-7741", "ada@acme.com")
     *         .impact(ApprovalImpact.HIGH)
     *         .call("send_wire", Map.of("vendor", "INV-7741", "amount", "4500.00", "currency", "USD"))
     *         .build());
     * // Reached only after an approval of this call. approval.redemption() is the counted use.
     * }</pre>
     *
     * With {@code call(name, arguments)} the approval counts for that call only. The redemption sends
     * the digest of the call, else the amount and the currency of the request's facts, else nothing.
     * {@code ApprovalRequest.Builder.redeem(false)} switches the redemption off, for an approval with
     * more than one use and for code that runs the action in another process.
     *
     * <ul>
     *   <li>{@link LumoAuthApiException} from the redemption: LumoAuth refused the use, for example with
     *       the code {@code grant_used} or {@code call_mismatch}. The method does not ask for a new
     *       approval by itself.</li>
     *   <li>{@link LumoAuthApprovalDeniedException}: the person denied, or the request ended with a status
     *       that is not {@code approved} (for example {@code cancelled}, a status that this SDK version does
     *       not know, or no status). An unknown status is never read as approval.</li>
     *   <li>{@link LumoAuthApprovalTimeoutException}: the request expired, the wait ended while the request
     *       was still pending, or the waiting thread was interrupted. {@code approval().status()} tells
     *       them apart.</li>
     *   <li>{@link LumoAuthApprovalNotDeliveredException}: the prompt reached no push device (reason
     *       {@code email_fallback_sent} for 202, {@code no_enrolled_device} for 428). The method does not poll.</li>
     *   <li>{@link LumoAuthValidationException}: an empty field (before any request), or an answer without
     *       an approval token.</li>
     *   <li>{@link LumoAuthApiException} and {@link LumoAuthNetworkException}: a call failed. A failed call
     *       is never retried into a result.</li>
     * </ul>
     *
     * The denial and the timeout carry the last state for the audit. To get the outcome as a value, call
     * {@link #requestAndWait}.
     */
    public ApprovalResult require(ApprovalRequest params) {
        return require(params, null);
    }

    public ApprovalResult require(ApprovalRequest params, WaitOptions options) {
        return require(params, options, null);
    }

    /**
     * {@link #require(ApprovalRequest, WaitOptions)} with a function that gets the created request before
     * the wait starts. Use it to show {@link ApprovalResult#approvalUrl()} to the person who answers.
     */
    @SuppressWarnings("try")
    public ApprovalResult require(ApprovalRequest params, WaitOptions options, Consumer<ApprovalResult> onCreated) {
        try (TraceContext.Scope scope = TraceContext.Scope.open()) {
            ApprovalResult result = createAndPoll(params, options, onCreated);
            if (result.approved()) {
                if (!params.redeem()) {
                    return result;
                }
                // One use is counted before the caller gets the approval. A refused or failed redemption
                // throws, and the action does not run.
                return result.withRedemption(redeem(result.token(), redemptionFor(params)));
            }
            if (result.denied()) {
                throw new LumoAuthApprovalDeniedException(result);
            }
            if (result.expired()) {
                throw new LumoAuthApprovalTimeoutException(result, "the approval request expired before the person answered", null);
            }
            if (result.pending()) {
                throw new LumoAuthApprovalTimeoutException(result);
            }
            throw new LumoAuthApprovalDeniedException(result,
                "the approval was not given: LumoAuth answered with " + describe(result.status()));
        }
    }

    /**
     * Opens an approval request, waits for the answer and returns the outcome as a value:
     * {@code approved}, {@code denied}, {@code expired}, or {@code pending} when the wait ended first.
     * <b>Check the result before you act</b>: {@link ApprovalResult#approved()} is true only for an approval.
     *
     * <pre>{@code
     * ApprovalResult outcome = lumo.approvals().requestAndWait(request);
     * if (!outcome.approved()) { return "Not approved: " + outcome.status(); }
     * }</pre>
     *
     * It throws as {@link #require} does when there is no outcome to return: the prompt reached no device,
     * a call failed, or the answer cannot be read. A status that this SDK version does not know is a
     * {@link LumoAuthValidationException}, never a value that the caller would have to interpret.
     */
    public ApprovalResult requestAndWait(ApprovalRequest params) {
        return requestAndWait(params, null);
    }

    public ApprovalResult requestAndWait(ApprovalRequest params, WaitOptions options) {
        return requestAndWait(params, options, null);
    }

    /**
     * {@link #requestAndWait(ApprovalRequest, WaitOptions)} with a function that gets the created request
     * before the wait starts. This call never redeems: call {@link #redeem} right before the action.
     */
    @SuppressWarnings("try")
    public ApprovalResult requestAndWait(ApprovalRequest params, WaitOptions options, Consumer<ApprovalResult> onCreated) {
        try (TraceContext.Scope scope = TraceContext.Scope.open()) {
            ApprovalResult result = createAndPoll(params, options, onCreated);
            if (result.approved() || result.denied() || result.expired() || result.pending()) {
                return result;
            }
            throw new LumoAuthValidationException(
                "could not read the outcome of the approval: LumoAuth answered with " + describe(result.status()));
        }
    }

    private ApprovalResult createAndPoll(ApprovalRequest params, WaitOptions options, Consumer<ApprovalResult> onCreated) {
        ApprovalResult created = create(params);
        if (created.emailFallbackSent()) {
            throw new LumoAuthApprovalNotDeliveredException(
                LumoAuthApprovalNotDeliveredException.REASON_EMAIL_FALLBACK_SENT, created.taskId(), created.message());
        }
        if (onCreated != null) {
            onCreated.accept(created);
        }
        WaitOptions defaults = defaultWait(params.expiresIn());
        return poll(created.token(), options == null ? defaults : options.orDefaults(defaults), true);
    }

    /** The wait for a request that stays open for this many seconds. LumoAuth raises a value below 60 to 60. */
    static WaitOptions defaultWait(Integer expiresIn) {
        return expiresIn == null ? WaitOptions.APPROVAL_DEFAULTS
            : WaitOptions.of(WaitOptions.APPROVAL_DEFAULTS.pollInterval(), Duration.ofSeconds(Math.max(expiresIn, 60) + 5L));
    }

    /**
     * What {@code require} redeems: the digest of the call when the request is bound to one, else the
     * amount and the currency that the caller stated as facts, else nothing.
     */
    private static ApprovalRedemptionRequest redemptionFor(ApprovalRequest params) {
        String digest = params.callSha256();
        if (digest != null) {
            return ApprovalRedemptionRequest.forCall(digest);
        }
        Map<String, Object> facts = params.authorizationDetails();
        if (facts != null && facts.get("amount") instanceof String amount && !amount.isBlank()) {
            return ApprovalRedemptionRequest.forAmount(amount, facts.get("currency") instanceof String currency ? currency : null);
        }
        return ApprovalRedemptionRequest.empty();
    }

    /** A status for an error message: quoted, cut to 40 characters, without control characters. */
    private static String describe(String status) {
        if (status == null) {
            return "no status";
        }
        String text = status.replaceAll("\\p{Cntrl}", "?");
        return "the status \"" + (text.length() > 40 ? text.substring(0, 40) + "..." : text) + "\"";
    }
}
