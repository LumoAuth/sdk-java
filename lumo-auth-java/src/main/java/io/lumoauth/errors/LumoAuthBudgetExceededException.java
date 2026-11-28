package io.lumoauth.errors;

import io.lumoauth.model.AgentBudget;

import java.time.Duration;

/**
 * The agent's budget policy blocks the action. It is a {@link LumoAuthRateLimitException}, so code that
 * catches the rate-limit error keeps working.
 *
 * <ul>
 *   <li>LumoAuth refused the call: a 429 answer with the body code {@code budget_exceeded}. Every metered
 *       call of an agent (Ask, token, JIT, attestation) is refused this way while a limit of its budget is
 *       reached. {@link #retryAfter()} is the time until the spent window starts again, {@link #code()} is
 *       {@code budget_exceeded}, and {@link #budget()} is null: read the budget with
 *       {@code agent.budget()}.</li>
 *   <li>{@code agent.checkBudget()} found the budget spent, without a request: {@link #statusCode()} is 0,
 *       {@link #code()} is {@link ErrorCodes#BUDGET_EXCEEDED} and {@link #budget()} is the policy that did.</li>
 * </ul>
 */
public class LumoAuthBudgetExceededException extends LumoAuthRateLimitException {

    /** The body code of LumoAuth's refusal for a spent agent budget. */
    public static final String BODY_CODE = "budget_exceeded";

    private final transient AgentBudget budget;

    /** A spent budget that the SDK found locally. */
    public LumoAuthBudgetExceededException(AgentBudget budget) {
        super(0, ErrorCodes.BUDGET_EXCEEDED, "agent budget exceeded", null, null);
        this.budget = budget;
    }

    /** LumoAuth's answer with the body code {@code budget_exceeded}. */
    public LumoAuthBudgetExceededException(int statusCode, String code, String message, Object body, Duration retryAfter) {
        super(statusCode, code, message, body, retryAfter);
        this.budget = null;
    }

    /** The policy that blocked the action, when the SDK checked it locally; null for a refusal by LumoAuth. */
    public AgentBudget budget() {
        return budget;
    }
}
